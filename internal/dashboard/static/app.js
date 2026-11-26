(() => {
  const $ = (id) => document.getElementById(id);
  const state = { token: sessionStorage.getItem("prm_admin_token") || "", groups: [], selected: "", proxies: [] };
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const fmt = (value) => value ? new Date(value).toLocaleString() : "—";
  const parseCSV = input => {
    const rows=[];let row=[],field="",quoted=false;
    for(let i=0;i<input.length;i++){const ch=input[i];if(quoted){if(ch==='"'&&input[i+1]==='"'){field+='"';i++;}else if(ch==='"'){quoted=false;}else{field+=ch;}}else if(ch==='"'&&field===""){quoted=true;}else if(ch===","){row.push(field);field="";}else if(ch==="\n"||ch==="\r"){if(ch==="\r"&&input[i+1]==="\n")i++;row.push(field);rows.push(row);row=[];field="";}else{field+=ch;}}
    if(quoted)throw new Error("CSV contains an unterminated quoted field.");
    if(field!==""||row.length){row.push(field);rows.push(row);}
    return rows;
  };
  const parseImportInput = input => {
    const trimmed=input.trim();if(!trimmed)return [];
    const first=trimmed.split(/\r?\n/,1)[0];
    const headerFields=first.split(",").map(x=>x.trim().toLowerCase());
    const looksLikeCSVHeader=headerFields.some(x=>["uri","protocol","host","port"].includes(x));
    if(!looksLikeCSVHeader)return input.split(/\r?\n/);
    const rows=parseCSV(input);if(rows.length<2)throw new Error("CSV must include a header row and at least one data row.");
    const headers=rows[0].map(x=>x.trim().toLowerCase());
    const uriIndex=headers.indexOf("uri"),protocolIndex=headers.indexOf("protocol"),hostIndex=headers.indexOf("host"),portIndex=headers.indexOf("port"),userIndex=headers.indexOf("username"),passIndex=headers.indexOf("password");
    if(uriIndex<0&&(protocolIndex<0||hostIndex<0||portIndex<0))throw new Error("CSV headers must contain uri or protocol,host,port (optional username,password).");
    return rows.slice(1).filter(row=>row.some(x=>x.trim()!=="")).map(row=>{
      if(uriIndex>=0)return (row[uriIndex]||"").trim()||"invalid-empty-uri";
      const rawProtocol=(row[protocolIndex]||"socks5").trim().toLowerCase();
      const protocol=rawProtocol.endsWith("://")?rawProtocol.slice(0,-3):rawProtocol;
      const host=(row[hostIndex]||"").trim(),port=(row[portIndex]||"").trim(),username=(row[userIndex]||"").trim(),password=(row[passIndex]||"").trim();
      if(!host||!port)return "invalid-csv-row";
      const scheme=["socks5","http","https"].includes(protocol)?protocol:"invalid";
      const auth=username?encodeURIComponent(username)+":"+encodeURIComponent(password)+"@":"";
      const target=host.includes(":")&&!host.startsWith("[")?"["+host+"]":host;
      return scheme+"://"+auth+target+":"+port;
    });
  };
  const api = async (path, options = {}) => {
    const response = await fetch(path, { ...options, headers: { "Authorization": "Bearer " + state.token, ...(options.body ? {"Content-Type":"application/json"} : {}), ...(options.headers || {}) } });
    if (response.status === 204) return null;
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || "Request failed (" + response.status + ")");
    return data;
  };
  const notify = (message, error = false) => { $("notice").textContent = message; $("notice").className = "notice show" + (error ? " error" : ""); };
  const hideNotice = () => { $("notice").className = "notice"; };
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
      await Promise.all([loadGateway(), loadAudit(), loadTunnels()]);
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
    const [proxies, stats, credentials, policy] = await Promise.all([api("/api/v1/groups/"+encodeURIComponent(group.id)+"/proxies"), api("/api/v1/groups/"+encodeURIComponent(group.id)+"/stats"), api("/api/v1/groups/"+encodeURIComponent(group.id)+"/credentials"), api("/api/v1/groups/"+encodeURIComponent(group.id)+"/policy")]);
    state.proxies = proxies;
    $("group-summary").textContent = (group.description ? group.description+" · " : "") + group.rotation_strategy+" rotation · "+(group.enabled?"enabled":"disabled")+" · "+(stats.proxies_total ?? proxies.length)+" proxies · "+(stats.credentials_enabled ?? 0)+" active credentials";
    $("credentials").innerHTML = credentials.map(x => '<div class="mini-row"><span>'+esc(x.username)+' · '+esc(x.label||"")+' <span class="pill '+(x.enabled?'ok':'muted')+'">'+(x.enabled?'enabled':'disabled')+'</span></span><span><button class="secondary small" data-rotate-credential="'+esc(x.id)+'">Rotate</button> <button class="secondary small" data-toggle-credential="'+esc(x.id)+'">'+(x.enabled?'Disable':'Enable')+'</button> <button class="danger small" data-delete-credential="'+esc(x.id)+'">Revoke</button></span></div>').join("") || '<p class="muted">No inbound credentials.</p>';
    $("new-credential").disabled = false;
    $("credentials").querySelectorAll("[data-rotate-credential]").forEach(b=>b.onclick=()=>rotateCredential(b.dataset.rotateCredential));
    $("credentials").querySelectorAll("[data-toggle-credential]").forEach(b=>b.onclick=()=>toggleCredential(b.dataset.toggleCredential,credentials));
    $("credentials").querySelectorAll("[data-delete-credential]").forEach(b=>b.onclick=()=>deleteCredential(b.dataset.deleteCredential));
    $("policy").innerHTML = '<div class="mini-list"><div class="mini-row"><span>Strategy</span><strong>'+esc(policy.strategy)+'</strong></div><div class="mini-row"><span>Max connections</span><strong>'+esc(policy.max_connections)+'</strong></div><div class="mini-row"><span>Connect timeout</span><strong>'+esc(policy.connect_timeout_seconds)+'s</strong></div><div class="mini-row"><span>Max attempts</span><strong>'+esc(policy.max_attempts)+'</strong></div><div class="mini-row"><span>Health interval</span><strong>'+esc(policy.health_interval_seconds)+'s</strong></div><div class="mini-row"><span>Failure threshold</span><strong>'+esc(policy.failure_threshold)+'</strong></div></div>';
    $("edit-policy").disabled = false;
    $("proxy-rows").innerHTML = proxies.map(p => '<tr><td>'+esc(p.host)+':'+esc(p.port)+'</td><td>'+esc(p.protocol)+'</td><td><span class="pill '+(p.health_state==="healthy"?"ok":p.health_state==="quarantined"||p.health_state==="unhealthy"?"warn":"muted")+'">'+esc(p.health_state)+'</span></td><td>'+ (p.enabled?'Yes':'No')+'</td><td>'+esc(p.weight)+'</td><td><button class="secondary small" data-test="'+esc(p.id)+'">Test</button> <button class="secondary small" data-edit-proxy="'+esc(p.id)+'">Edit</button> <button class="secondary small" data-enable="'+esc(p.id)+'">'+(p.enabled?'Disable':'Enable')+'</button> <button class="danger small" data-delete-proxy="'+esc(p.id)+'">Delete</button></td></tr>').join("") || '<tr><td colspan="6" class="muted">No upstream proxies in this group.</td></tr>';
    $("proxy-rows").querySelectorAll("[data-test]").forEach(b => b.onclick = () => testProxy(b.dataset.test));
    $("proxy-rows").querySelectorAll("[data-edit-proxy]").forEach(b => b.onclick = () => editProxy(b.dataset.editProxy));
    $("proxy-rows").querySelectorAll("[data-delete-proxy]").forEach(b => b.onclick = () => deleteProxy(b.dataset.deleteProxy));
    $("proxy-rows").querySelectorAll("[data-enable]").forEach(b => b.onclick = () => toggleProxy(b.dataset.enable));
    await Promise.all([loadUsage(),loadHealth()]);
  };
  const editProxy = id => { const p=state.proxies.find(x=>x.id===id);if(!p)return;modal("Edit upstream proxy",'<p>Leave URI, tags, or metadata blank to preserve existing values. A replacement URI updates encrypted upstream credentials when supplied.</p><label>Replacement proxy URI (optional)<input name="uri" placeholder="socks5://user:password@host:1080"></label><div class="field-grid"><label>Enabled<select name="enabled"><option value="true">Enabled</option><option value="false">Disabled</option></select></label><label>Weight<input name="weight" type="number" min="0" max="1000000" value="'+esc(p.weight)+'"></label><label>Max connections<input name="max_connections" type="number" min="0" max="1000000" value="'+esc(p.max_connections)+'"></label><label>Tags (comma separated, optional)<input name="tags" placeholder="residential, us-east"></label><label>Provider (optional)<input name="provider"></label><label>Region (optional)<input name="region"></label></div><label>Notes (optional)<input name="notes"></label>',"Save proxy",async()=>{const form=new FormData($("modal-form"));const payload={enabled:form.get("enabled")==="true",weight:Number(form.get("weight")),max_connections:Number(form.get("max_connections"))};for(const key of ["uri","provider","region","notes"])if(String(form.get(key)||"").trim())payload[key]=String(form.get(key)).trim();if(String(form.get("tags")||"").trim())payload.tags=String(form.get("tags")).split(",").map(x=>x.trim()).filter(Boolean);await api("/api/v1/proxies/"+id,{method:"PATCH",body:JSON.stringify(payload)});notify("Proxy updated.");await loadGroup();});$("modal-form").elements.enabled.value=String(p.enabled);};
  const deleteProxy = async id => {const p=state.proxies.find(x=>x.id===id);if(!p||!confirm("Delete upstream "+p.host+":"+p.port+" from this group?"))return;await api("/api/v1/proxies/"+id,{method:"DELETE"});notify("Proxy deleted.");await loadGroup();};
  const toggleProxy = async id => { const p=state.proxies.find(x=>x.id===id); if(!p)return; await api("/api/v1/proxies/"+id,{method:"PATCH",body:JSON.stringify({enabled:!p.enabled})}); notify("Proxy status updated."); await loadGroup(); };
  const testProxy = async id => { try { const r=await api("/api/v1/proxies/"+id+"/test",{method:"POST",body:"{}"}); notify("Test "+(r.reachable&&r.negotiated?"passed":"failed")+" · "+(r.egress||r.failure_category||"No egress")+" · "+r.latency_ms+" ms"); } catch(e){notify(e.message,true);} };
  const showSecret = (title, secret) => modal(title,'<p>This secret is shown once. Copy it now and store it in your password manager. It will not be retrievable later.</p><label>Generated password<input readonly value="'+esc(secret)+'"></label>',"Done",async()=>true);
  const createCredential = () => { let done=false; modal("Create inbound credential",'<p>Credentials authenticate clients to this group. Leave password blank to generate a strong random secret.</p><label>Username<input name="username" required maxlength="120"></label><label>Label<input name="label" maxlength="120"></label><label>Password (optional)<input name="password" type="password" minlength="12" autocomplete="new-password"></label>',"Create",async()=>{if(done)return true;const f=new FormData($("modal-form"));const result=await api("/api/v1/groups/"+state.selected+"/credentials",{method:"POST",body:JSON.stringify({username:f.get("username"),label:f.get("label"),password:f.get("password")})});$("modal-title").textContent="Credential created · copy password";$("modal-body").innerHTML='<p>This password is returned once and cannot be recovered.</p><label>Username<input readonly value="'+esc(result.username)+'"></label><label>Password<input readonly value="'+esc(result.password)+'"></label>'; $("modal-submit").textContent="Done";done=true;await loadGroup();return false;}); };
  const rotateCredential = id => { let done=false; modal("Rotate credential secret",'<p>Rotating immediately invalidates the previous password.</p>',"Rotate secret",async()=>{if(done)return true;const result=await api("/api/v1/credentials/"+id+"/rotate-secret",{method:"POST",body:"{}"});$("modal-title").textContent="New credential password · copy now";$("modal-body").innerHTML='<p>The previous password is invalidated. This new password is shown once.</p><label>New password<input readonly value="'+esc(result.password)+'"></label>'; $("modal-submit").textContent="Done";done=true;return false;}); };
  const toggleCredential = async(id,credentials)=>{const item=credentials.find(x=>x.id===id);if(!item)return;await api("/api/v1/credentials/"+id,{method:"PATCH",body:JSON.stringify({enabled:!item.enabled})});notify("Credential status updated.");await loadGroup();};
  const deleteCredential = async id=>{if(!confirm("Revoke this inbound credential immediately?"))return;await api("/api/v1/credentials/"+id,{method:"DELETE"});notify("Credential revoked.");await loadGroup();};
  const editPolicy = async()=>{const p=await api("/api/v1/groups/"+state.selected+"/policy");modal("Edit group rotation policy",'<div class="field-grid"><label>Strategy<select name="strategy"><option>round_robin</option><option>random</option><option>weighted</option><option>least_connections</option><option>least_used</option><option>sticky</option></select></label><label>Max connections<input name="max_connections" type="number" min="0" max="1000000"></label><label>Sticky TTL (seconds)<input name="sticky_ttl_seconds" type="number" min="1" max="86400"></label><label>Least-used window (seconds)<input name="least_used_window_seconds" type="number" min="60" max="604800"></label><label>Connect timeout (seconds)<input name="connect_timeout_seconds" type="number" min="1" max="120"></label><label>Max attempts<input name="max_attempts" type="number" min="1" max="10"></label><label>Health interval (seconds)<input name="health_interval_seconds" type="number" min="5" max="86400"></label><label>Health timeout (seconds)<input name="health_timeout_seconds" type="number" min="1" max="60"></label><label>Failure threshold<input name="failure_threshold" type="number" min="1" max="20"></label><label>Recovery cooldown (seconds)<input name="recovery_cooldown_seconds" type="number" min="5" max="86400"></label><label>Recovery successes<input name="recovery_successes" type="number" min="1" max="10"></label></div>',"Save policy",async()=>{const f=new FormData($("modal-form"));const payload={};for(const [key,value] of f.entries())payload[key]=key==="strategy"?value:Number(value);await api("/api/v1/groups/"+state.selected+"/policy",{method:"PUT",body:JSON.stringify(payload)});notify("Group policy saved and runtime update requested.");await loadGroup();});const form=$("modal-form");form.elements.strategy.value=p.strategy;for(const key of ["max_connections","sticky_ttl_seconds","least_used_window_seconds","connect_timeout_seconds","max_attempts","health_interval_seconds","health_timeout_seconds","failure_threshold","recovery_cooldown_seconds","recovery_successes"])form.elements[key].value=p[key];};
  const loadUsage = async () => {
    if(!state.selected)return;
    const r=await api("/api/v1/groups/"+state.selected+"/usage?hours=24");
    const summary='<p class="muted">Failover chains: '+r.failover_chains+' · recovered on retry: '+r.recovered_failover_chains+'</p>';
    $("usage").innerHTML=summary+(r.proxies.length?'<div class="table-wrap"><table><thead><tr><th>Proxy</th><th>OK / failed</th><th>Retries</th><th>Avg</th><th>p50</th><th>p95</th><th>Samples</th></tr></thead><tbody>'+r.proxies.map(p=>'<tr><td>'+esc(p.host)+':'+esc(p.port)+'</td><td>'+p.connected+' / '+p.failed+'</td><td>'+p.retry_attempts+'</td><td>'+Number(p.average_latency_ms).toFixed(1)+' ms</td><td>'+p.p50_latency_ms+' ms</td><td>'+p.p95_latency_ms+' ms</td><td>'+p.latency_samples+'</td></tr>').join("")+'</tbody></table></div>':'<p class="muted">No usage recorded.</p>');
    const events=r.recent_events.slice(0,8);
    $("usage-events").innerHTML=events.length?'<div class="mini-list">'+events.map(e=>'<div class="mini-row"><span>'+esc(e.proxy_id.slice(0,8))+' · '+esc(e.result)+(e.failure_category?' · '+esc(e.failure_category):"")+'</span><span>Attempt '+e.attempt_number+' · chain '+esc((e.attempt_chain_id||"—").slice(0,8))+' · '+e.duration_ms+' ms · '+fmt(e.at)+'</span></div>').join("")+'</div>':'<p class="muted">No recent connection attempts.</p>';
  };
  const loadHealth = async () => { if(!state.selected)return; const r=await api("/api/v1/groups/"+state.selected+"/health"); $("health").innerHTML='<div class="mini-list">'+r.proxies.map(p=>'<div class="mini-row"><span>'+esc(p.proxy_id.slice(0,8))+' · '+esc(p.state)+'</span><span>'+esc(p.failure_category||"—")+'</span></div>').join("")+'</div>' || '<p class="muted">No health records.</p>'; };
  const loadGateway = async () => { const r=await api("/api/v1/gateway/status"); $("gateway-pill").textContent=r.paused?"Gateway paused":"Gateway accepting"; $("gateway-pill").className="pill "+(r.paused?"warn":"ok"); $("gateway-detail").textContent=(r.paused?"Admission is paused. ":"New sessions are accepted. ")+r.active_connections+" active client connections."; };
  const loadTunnels = async () => {
    const result = await api("/api/v1/gateway/tunnels");
    $("tunnel-summary").textContent = result.count+" established CONNECT tunnel"+(result.count===1?"":"s")+" · refreshes every 15 seconds";
    $("tunnel-rows").innerHTML = result.tunnels.length ? result.tunnels.map(t=>'<tr><td><code>'+esc(t.group_id.slice(0,8))+'</code></td><td>'+esc(t.client_address||"—")+'</td><td>'+esc(t.destination)+'</td><td>'+esc(t.upstream_address||"—")+'</td><td>'+fmt(t.connected_at)+'</td><td>'+Math.floor(t.duration_seconds)+'s</td><td>'+Number(t.establishment_latency_ms).toFixed(1)+' ms</td></tr>').join("") : '<tr><td colspan="7" class="muted">No established tunnels.</td></tr>';
  };
  const loadAudit = async () => { const r=await api("/api/v1/audit?limit=12"); $("audit").innerHTML='<div class="mini-list">'+r.events.map(e=>'<div class="mini-row"><span>'+esc(e.action)+' · '+esc(e.target_id)+'</span><span>'+fmt(e.occurred_at)+' · '+esc(e.summary?.http_status ?? "—")+'</span></div>').join("")+'</div>' || '<p class="muted">No audit events yet.</p>'; };
  $("login-form").onsubmit = async e => { e.preventDefault(); state.token=$("token").value.trim(); try { await api("/api/v1/groups"); sessionStorage.setItem("prm_admin_token",state.token); $("login-error").textContent=""; await load(); } catch(err){$("login-error").textContent=err.message;} };
  $("refresh").onclick = load;
  $("diagnostics").onclick = async()=>{try{const data=await api("/api/v1/diagnostics");const blob=new Blob([JSON.stringify(data,null,2)],{type:"application/json"});const url=URL.createObjectURL(blob);const link=document.createElement("a");link.href=url;link.download="proxy-rotation-diagnostics-"+new Date().toISOString().replace(/[:.]/g,"-")+".json";document.body.appendChild(link);link.click();link.remove();URL.revokeObjectURL(url);notify("Secret-redacted diagnostic bundle downloaded.");}catch(e){notify(e.message,true);}};
  $("new-group").onclick = () => modal("Create group",'<label>Group name<input name="name" required maxlength="120"></label><label>Description<input name="description" maxlength="500"></label>',"Create",async()=>{const f=new FormData($("modal-form"));const g=await api("/api/v1/groups",{method:"POST",body:JSON.stringify({name:f.get("name"),description:f.get("description")})});state.selected=g.id;notify("Group created.");await load();});
  $("add-proxy").onclick = () => modal("Add upstream proxy",'<p>Use a proxy URI. Supported schemes: socks5://, http://, https://. Credentials are encrypted before persistence.</p><label>Proxy URI<input name="uri" required placeholder="socks5://user:password@host:1080"></label>',"Add proxy",async()=>{const uri=new FormData($("modal-form")).get("uri");await api("/api/v1/groups/"+state.selected+"/proxies",{method:"POST",body:JSON.stringify({uri})});notify("Upstream proxy added.");await loadGroup();});
  $("import-proxies").onclick = () => { let previewToken = "";let importLines=[];let eligible=[];modal("Bulk import proxies",'<p>Paste proxy URIs one per line, or CSV with a header row containing <code>uri</code> or <code>protocol,host,port</code> and optional <code>username,password</code>. Select rows to create or update.</p><label class="check-row"><input id="import-update-existing" type="checkbox"> Update matching endpoints (replace upstream username/password; preserve proxy settings)</label><label>Proxy URI list or CSV<textarea name="lines" required placeholder="socks5://user:pass@host:1080&#10;http://host:8080"></textarea></label><div id="preview-result"></div>',"Preview",async()=>{if(previewToken){const selected=[...$("preview-result").querySelectorAll("[data-import-line]:checked")].map(x=>Number(x.dataset.importLine));if(!selected.length)throw new Error("Select at least one valid row to commit.");let token=previewToken;if(selected.length!==eligible.length){const chosen=selected.map(line=>importLines[line-1]);const revised=await api("/api/v1/groups/"+state.selected+"/proxies/import/preview",{method:"POST",body:JSON.stringify({lines:chosen,update_existing:$("import-update-existing").checked})});if(!revised.preview_token||!revised.valid)throw new Error("Selected rows are no longer importable. Preview the batch again.");token=revised.preview_token;}await api("/api/v1/groups/"+state.selected+"/proxies/import",{method:"POST",body:JSON.stringify({preview_token:token})});notify("Selected proxy rows imported.");await loadGroup();return true;}importLines=parseImportInput(new FormData($("modal-form")).get("lines"));if(!importLines.length||importLines.length>500)throw new Error("Provide between 1 and 500 URI or CSV rows.");const preview=await api("/api/v1/groups/"+state.selected+"/proxies/import/preview",{method:"POST",body:JSON.stringify({lines:importLines,update_existing:$("import-update-existing").checked})});eligible=preview.rows.filter(row=>row.valid&&!row.duplicate);$("preview-result").innerHTML='<p>'+(preview.created??preview.valid)+' create · '+(preview.updated??0)+' update · '+preview.invalid+' invalid · '+preview.duplicates+' skipped. Check rows to commit:</p><div class="import-rows">'+preview.rows.map(row=>'<label class="import-row">'+(row.valid&&!row.duplicate?'<input type="checkbox" data-import-line="'+row.line+'" checked>':'<span class="muted">—</span>')+'<span>Line '+row.line+' · '+esc(row.action||"invalid")+' · '+esc(row.protocol||"")+' · '+esc(row.host||row.error||"")+(row.port?":"+esc(row.port):"")+(row.proxy_id?' · existing '+esc(row.proxy_id.slice(0,8)):"")+(row.duplicate?' · skipped duplicate':"")+'</span></label>').join("")+'</div>';if(preview.preview_token&&eligible.length){previewToken=preview.preview_token;$("modal-submit").textContent="Commit selected "+eligible.length+" proxies";return false;} $("modal-submit").disabled=true;return false;}); };
  $("new-credential").onclick=createCredential;
  $("edit-policy").onclick=editPolicy;
  $("toggle-group").onclick = async()=>{const g=state.groups.find(x=>x.id===state.selected);await api("/api/v1/groups/"+g.id,{method:"PATCH",body:JSON.stringify({enabled:!g.enabled})});notify("Group status updated.");await load();};
  $("load-usage").onclick=loadUsage;$("load-health").onclick=loadHealth;$("load-audit").onclick=loadAudit;$("load-tunnels").onclick=()=>loadTunnels().catch(e=>notify(e.message,true));
  $("pause").onclick=async()=>{await api("/api/v1/gateway/pause",{method:"POST",body:"{}"});await loadGateway();notify("Gateway paused; existing tunnels remain connected.");};
  $("resume").onclick=async()=>{await api("/api/v1/gateway/resume",{method:"POST",body:"{}"});await loadGateway();notify("Gateway resumed.");};
  $("drain").onclick=async()=>{if(!confirm("Pause new sessions and close remaining client sockets after up to 20 seconds?"))return;try{await api("/api/v1/gateway/drain",{method:"POST",body:JSON.stringify({timeout_seconds:20})});notify("Gateway drained and remains paused.");}catch(e){notify(e.message,true);}await loadGateway();};
  $("modal").addEventListener("close",()=>{$("modal-submit").disabled=false;});
  setInterval(()=>{if(state.token&&!document.hidden&&!$("app").hidden)loadTunnels().catch(()=>{});},15000);
  if(state.token){$("token").value=state.token;load();}
})();