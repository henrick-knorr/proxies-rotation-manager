(() => {
  const $ = (id) => document.getElementById(id);
  const state = { token: sessionStorage.getItem("prm_admin_token") || "", groups: [], selected: "", proxies: [] };
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const fmt = (value) => value ? new Date(value).toLocaleString() : "—";
  const api = async (path, options = {}) => {
    const response = await fetch(path, { ...options, headers: { "Authorization": "Bearer " + state.token, ...(options.body ? {"Content-Type":"application/json"} : {}), ...(options.headers || {}) } });
    if (response.status === 204) return null;
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || "Request failed (" + response.status + ")");
    return data;
  };
  const notify = (message, error = false) => { $("notice").textContent = message; $("notice").className = "notice" + (error ? " error" : ""); $("notice").style.display = "block"; };
  const hideNotice = () => { $("notice").style.display = "none"; };
  const modal = (title, body, submitLabel, action) => {
    $("modal-title").textContent = title; $("modal-body").innerHTML = body; $("modal-submit").textContent = submitLabel;
    $("modal").showModal();
    $("modal-form").onsubmit = async (event) => { if (event.submitter?.value === "cancel") return; event.preventDefault(); try { const close = await action(); if (close !== false) $("modal").close(); } catch (error) { notify(error.message, true); } };
  };
  const load = async () => {
    hideNotice();
    try {
      state.groups = await api("/api/v1/groups");
      $("login").hidden = true; $("app").hidden = false;
      renderGroups();
      if (!state.selected || !state.groups.some(g => g.id === state.selected)) state.selected = state.groups[0]?.id || "";
      await Promise.all([loadGateway(), loadAudit()]);
      if (state.selected) await loadGroup();
      else { $("group-title").textContent = "No groups yet"; $("group-summary").textContent = "Create a group to begin adding upstream proxies."; $("proxy-rows").innerHTML = '<tr><td colspan="6" class="muted">No groups configured.</td></tr>'; }
      renderOverview();
    } catch (error) {
      if (/unauthorized/i.test(error.message)) { sessionStorage.removeItem("prm_admin_token"); state.token = ""; $("app").hidden = true; $("login").hidden = false; $("login-error").textContent = "Token rejected. Check ADMIN_API_TOKEN."; }
      else notify(error.message, true);
    }
  };
  const renderOverview = () => {
    const enabled = state.groups.filter(g => g.enabled).length;
    $("overview").innerHTML = [
      ["Groups", state.groups.length], ["Enabled groups", enabled], ["Rotation mode", "Per group"], ["Gateway", "Single endpoint"]
    ].map(([label,value]) => '<div class="stat"><span>'+esc(label)+'</span><strong>'+esc(value)+'</strong></div>').join("");
  };
  const renderGroups = () => {
    $("groups").innerHTML = state.groups.map(g => '<button class="group-item '+(g.id===state.selected?'selected':'')+'" data-group="'+esc(g.id)+'"><strong>'+esc(g.name)+'</strong><span>'+esc(g.rotation_strategy)+' · '+(g.enabled?'enabled':'disabled')+'</span></button>').join("") || '<p class="muted">No groups created.</p>';
    $("groups").querySelectorAll("[data-group]").forEach(button => button.onclick = async () => { state.selected = button.dataset.group; renderGroups(); await loadGroup(); });
  };
  const loadGroup = async () => {
    const group = state.groups.find(g => g.id === state.selected); if (!group) return;
    $("group-title").textContent = group.name;
    $("group-summary").textContent = group.description || "No description";
    $("toggle-group").disabled = false; $("toggle-group").textContent = group.enabled ? "Disable group" : "Enable group";
    ["add-proxy","import-proxies","load-usage","load-health"].forEach(id => $(id).disabled = false);
    const [proxies, stats] = await Promise.all([api("/api/v1/groups/"+encodeURIComponent(group.id)+"/proxies"), api("/api/v1/groups/"+encodeURIComponent(group.id)+"/stats")]);
    state.proxies = proxies;
    $("group-summary").textContent = (group.description ? group.description+" · " : "") + group.rotation_strategy+" rotation · "+(group.enabled?"enabled":"disabled")+" · "+(stats.proxies_total ?? proxies.length)+" proxies · "+(stats.credentials_enabled ?? 0)+" active credentials";
    $("proxy-rows").innerHTML = proxies.map(p => '<tr><td>'+esc(p.host)+':'+esc(p.port)+'</td><td>'+esc(p.protocol)+'</td><td><span class="pill '+(p.health_state==="healthy"?"ok":p.health_state==="quarantined"||p.health_state==="unhealthy"?"warn":"muted")+'">'+esc(p.health_state)+'</span></td><td>'+ (p.enabled?'Yes':'No')+'</td><td>'+esc(p.weight)+'</td><td><button class="secondary small" data-test="'+esc(p.id)+'">Test</button> <button class="secondary small" data-enable="'+esc(p.id)+'">'+(p.enabled?'Disable':'Enable')+'</button></td></tr>').join("") || '<tr><td colspan="6" class="muted">No upstream proxies in this group.</td></tr>';
    $("proxy-rows").querySelectorAll("[data-test]").forEach(b => b.onclick = () => testProxy(b.dataset.test));
    $("proxy-rows").querySelectorAll("[data-enable]").forEach(b => b.onclick = () => toggleProxy(b.dataset.enable));
    await Promise.all([loadUsage(),loadHealth()]);
  };
  const toggleProxy = async id => { const p=state.proxies.find(x=>x.id===id); if(!p)return; await api("/api/v1/proxies/"+id,{method:"PATCH",body:JSON.stringify({enabled:!p.enabled})}); notify("Proxy status updated."); await loadGroup(); };
  const testProxy = async id => { try { const r=await api("/api/v1/proxies/"+id+"/test",{method:"POST",body:"{}"}); notify("Test "+(r.reachable&&r.negotiated?"passed":"failed")+" · "+(r.egress||r.failure_category||"No egress")+" · "+r.latency_ms+" ms"); } catch(e){notify(e.message,true);} };
  const loadUsage = async () => { if(!state.selected)return; const r=await api("/api/v1/groups/"+state.selected+"/usage?hours=24"); $("usage").innerHTML='<div class="mini-list">'+r.proxies.map(p=>'<div class="mini-row"><span>'+esc(p.host)+':'+esc(p.port)+'</span><span>'+p.connected+' ok / '+p.failed+' failed</span></div>').join("")+'</div>' || '<p class="muted">No usage recorded.</p>'; };
  const loadHealth = async () => { if(!state.selected)return; const r=await api("/api/v1/groups/"+state.selected+"/health"); $("health").innerHTML='<div class="mini-list">'+r.proxies.map(p=>'<div class="mini-row"><span>'+esc(p.proxy_id.slice(0,8))+' · '+esc(p.state)+'</span><span>'+esc(p.failure_category||"—")+'</span></div>').join("")+'</div>' || '<p class="muted">No health records.</p>'; };
  const loadGateway = async () => { const r=await api("/api/v1/gateway/status"); $("gateway-pill").textContent=r.paused?"Gateway paused":"Gateway accepting"; $("gateway-pill").className="pill "+(r.paused?"warn":"ok"); $("gateway-detail").textContent=(r.paused?"Admission is paused. ":"New sessions are accepted. ")+r.active_connections+" active client connections."; };
  const loadAudit = async () => { const r=await api("/api/v1/audit?limit=12"); $("audit").innerHTML='<div class="mini-list">'+r.events.map(e=>'<div class="mini-row"><span>'+esc(e.action)+' · '+esc(e.target_id)+'</span><span>'+fmt(e.occurred_at)+' · '+esc(e.summary?.http_status ?? "—")+'</span></div>').join("")+'</div>' || '<p class="muted">No audit events yet.</p>'; };
  $("login-form").onsubmit = async e => { e.preventDefault(); state.token=$("token").value.trim(); try { await api("/api/v1/groups"); sessionStorage.setItem("prm_admin_token",state.token); $("login-error").textContent=""; await load(); } catch(err){$("login-error").textContent=err.message;} };
  $("refresh").onclick = load;
  $("new-group").onclick = () => modal("Create group",'<label>Group name<input name="name" required maxlength="120"></label><label>Description<input name="description" maxlength="500"></label>',"Create",async()=>{const f=new FormData($("modal-form"));const g=await api("/api/v1/groups",{method:"POST",body:JSON.stringify({name:f.get("name"),description:f.get("description")})});state.selected=g.id;notify("Group created.");await load();});
  $("add-proxy").onclick = () => modal("Add upstream proxy",'<p>Use a proxy URI. Supported schemes: socks5://, http://, https://. Credentials are encrypted before persistence.</p><label>Proxy URI<input name="uri" required placeholder="socks5://user:password@host:1080"></label>',"Add proxy",async()=>{const uri=new FormData($("modal-form")).get("uri");await api("/api/v1/groups/"+state.selected+"/proxies",{method:"POST",body:JSON.stringify({uri})});notify("Upstream proxy added.");await loadGroup();});
  $("import-proxies").onclick = () => { let previewToken = ""; modal("Bulk import proxies",'<p>Paste one proxy URI per line. Preview validates and detects duplicates before the one-time commit.</p><label>Proxy URI list<textarea name="lines" required placeholder="socks5://user:pass@host:1080&#10;http://host:8080"></textarea></label><div id="preview-result"></div>',"Preview",async()=>{if(previewToken){await api("/api/v1/groups/"+state.selected+"/proxies/import",{method:"POST",body:JSON.stringify({preview_token:previewToken})});notify("Import committed.");await loadGroup();return true;}const lines=new FormData($("modal-form")).get("lines").split(/\r?\n/);const preview=await api("/api/v1/groups/"+state.selected+"/proxies/import/preview",{method:"POST",body:JSON.stringify({lines})});$("preview-result").textContent=preview.valid+" valid · "+preview.invalid+" invalid · "+preview.duplicates+" duplicates";if(preview.preview_token&&preview.valid>0){previewToken=preview.preview_token;$("modal-submit").textContent="Commit "+preview.valid+" proxies";return false;} $("modal-submit").disabled=true;return false;}); };
  $("toggle-group").onclick = async()=>{const g=state.groups.find(x=>x.id===state.selected);await api("/api/v1/groups/"+g.id,{method:"PATCH",body:JSON.stringify({enabled:!g.enabled})});notify("Group status updated.");await load();};
  $("load-usage").onclick=loadUsage;$("load-health").onclick=loadHealth;$("load-audit").onclick=loadAudit;
  $("pause").onclick=async()=>{await api("/api/v1/gateway/pause",{method:"POST",body:"{}"});await loadGateway();notify("Gateway paused; existing tunnels remain connected.");};
  $("resume").onclick=async()=>{await api("/api/v1/gateway/resume",{method:"POST",body:"{}"});await loadGateway();notify("Gateway resumed.");};
  $("drain").onclick=async()=>{if(!confirm("Pause new sessions and close remaining client sockets after up to 20 seconds?"))return;try{await api("/api/v1/gateway/drain",{method:"POST",body:JSON.stringify({timeout_seconds:20})});notify("Gateway drained and remains paused.");}catch(e){notify(e.message,true);}await loadGateway();};
  $("modal").addEventListener("close",()=>{$("modal-submit").disabled=false;});
  if(state.token){$("token").value=state.token;load();}
})();