package api

import (
	"context"
	"database/sql"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"strconv"
	"sync"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/dashboard"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/security"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/socks5"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/storage"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/upstream"
)

type groupResponse struct {
	ID string `json:"id"`
	Name string `json:"name"`
	Description string `json:"description"`
	Enabled bool `json:"enabled"`
	RotationStrategy string `json:"rotation_strategy"`
	StickyTTLSeconds int64 `json:"sticky_ttl_seconds"`
	LeastUsedWindowSeconds int64 `json:"least_used_window_seconds"`
	MaxConnections int `json:"max_connections"`
	ConnectTimeoutSeconds int64 `json:"connect_timeout_seconds"`
	MaxAttempts int `json:"max_attempts"`
	HealthIntervalSeconds int64 `json:"health_interval_seconds"`
	HealthTimeoutSeconds int64 `json:"health_timeout_seconds"`
	FailureThreshold int `json:"failure_threshold"`
	RecoveryCooldownSeconds int64 `json:"recovery_cooldown_seconds"`
	RecoverySuccesses int `json:"recovery_successes"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func toGroupResponse(g storage.Group) groupResponse {
	return groupResponse{
		ID:g.ID,Name:g.Name,Description:g.Description,Enabled:g.Enabled,RotationStrategy:g.RotationStrategy,
		StickyTTLSeconds:int64(g.StickyTTL.Seconds()),LeastUsedWindowSeconds:int64(g.LeastUsedWindow.Seconds()),
		MaxConnections:g.MaxConnections,ConnectTimeoutSeconds:int64(g.ConnectTimeout.Seconds()),MaxAttempts:g.MaxAttempts,
		HealthIntervalSeconds:int64(g.HealthInterval.Seconds()),HealthTimeoutSeconds:int64(g.HealthTimeout.Seconds()),
		FailureThreshold:g.FailureThreshold,RecoveryCooldownSeconds:int64(g.RecoveryCooldown.Seconds()),
		RecoverySuccesses:g.RecoverySuccesses,CreatedAt:g.CreatedAt,UpdatedAt:g.UpdatedAt,
	}
}

type importPreview struct {
	groupID string
	records []storage.ProxyRecord
	updates []storage.ProxyImportUpdate
	expiresAt time.Time
}

type Server struct {
	store *storage.Store
	adminToken string
	policyUpdated func(context.Context,string) error
	importMu sync.Mutex
	importPreviews map[string]importPreview
	proxyTester interface { ProbeEgress(context.Context, upstream.Proxy, string) upstream.ProbeResult }
	probeTarget string
	gatewayControl interface { Status() socks5.GatewayStatus; ActiveTunnels() []socks5.ActiveTunnel; Pause() socks5.GatewayStatus; Resume() socks5.GatewayStatus; Drain(context.Context) (socks5.GatewayStatus,error) }
}

func NewServer(store *storage.Store,adminToken string)(*Server,error) {
	if store==nil{return nil,errors.New("API storage is required")}
	if len(adminToken)<32{return nil,errors.New("admin API token must contain at least 32 characters")}
	return &Server{store:store,adminToken:adminToken,importPreviews:make(map[string]importPreview)},nil
}

func (s *Server) SetGatewayControl(control interface { Status() socks5.GatewayStatus; ActiveTunnels() []socks5.ActiveTunnel; Pause() socks5.GatewayStatus; Resume() socks5.GatewayStatus; Drain(context.Context) (socks5.GatewayStatus,error) }) { s.gatewayControl = control }

func (s *Server) SetPolicyUpdatedHook(hook func(context.Context,string)error) { s.policyUpdated=hook }

// SetProxyTester wires the real upstream dialer and an operator-approved CONNECT target.
func (s *Server) SetProxyTester(tester interface { ProbeEgress(context.Context, upstream.Proxy, string) upstream.ProbeResult }, target string) {
	s.proxyTester = tester
	s.probeTarget = strings.TrimSpace(target)
}

func (s *Server) Handler()http.Handler {
	mux:=http.NewServeMux()
	mux.HandleFunc("GET /healthz",s.healthz)
	mux.Handle("GET /api/v1/groups",s.protect(http.HandlerFunc(s.listGroups)))
	mux.Handle("POST /api/v1/groups",s.protect(http.HandlerFunc(s.createGroup)))
	mux.Handle("GET /api/v1/groups/{id}",s.protect(http.HandlerFunc(s.getGroup)))
	mux.Handle("PATCH /api/v1/groups/{id}",s.protect(http.HandlerFunc(s.updateGroup)))
	mux.Handle("GET /api/v1/groups/{id}/credentials",s.protect(http.HandlerFunc(s.listCredentials)))
	mux.Handle("POST /api/v1/groups/{id}/credentials",s.protect(http.HandlerFunc(s.createCredential)))
	mux.Handle("POST /api/v1/credentials/{id}/rotate-secret",s.protect(http.HandlerFunc(s.rotateCredentialSecret)))
	mux.Handle("PATCH /api/v1/credentials/{id}",s.protect(http.HandlerFunc(s.updateCredential)))
	mux.Handle("DELETE /api/v1/credentials/{id}",s.protect(http.HandlerFunc(s.deleteCredential)))
	mux.Handle("GET /api/v1/groups/{id}/proxies",s.protect(http.HandlerFunc(s.listProxies)))
	mux.Handle("POST /api/v1/groups/{id}/proxies",s.protect(http.HandlerFunc(s.createProxy)))
	mux.Handle("POST /api/v1/groups/{id}/proxies/import",s.protect(http.HandlerFunc(s.commitProxyImport)))
	mux.Handle("POST /api/v1/groups/{id}/proxies/import/preview",s.protect(http.HandlerFunc(s.previewProxyImport)))
	mux.Handle("PATCH /api/v1/proxies/{id}",s.protect(http.HandlerFunc(s.updateProxy)))
	mux.Handle("DELETE /api/v1/proxies/{id}",s.protect(http.HandlerFunc(s.deleteProxy)))
	mux.Handle("POST /api/v1/proxies/{id}/test",s.protect(http.HandlerFunc(s.testProxyConnection)))
	mux.Handle("GET /api/v1/groups/{id}/stats",s.protect(http.HandlerFunc(s.groupStats)))
	mux.Handle("GET /api/v1/groups/{id}/usage",s.protect(http.HandlerFunc(s.groupUsage)))
	mux.Handle("GET /api/v1/groups/{id}/health",s.protect(http.HandlerFunc(s.groupHealth)))
	mux.Handle("GET /api/v1/groups/{id}/policy",s.protect(http.HandlerFunc(s.getPolicy)))
	mux.Handle("PUT /api/v1/groups/{id}/policy",s.protect(http.HandlerFunc(s.updatePolicy)))
	mux.Handle("GET /api/v1/audit", s.protect(http.HandlerFunc(s.listAuditEvents)))
	mux.Handle("GET /api/v1/diagnostics",s.protect(http.HandlerFunc(s.diagnosticBundle)))
	mux.Handle("GET /api/v1/gateway/status",s.protect(http.HandlerFunc(s.gatewayStatus)))
	mux.Handle("GET /api/v1/gateway/tunnels",s.protect(http.HandlerFunc(s.gatewayTunnels)))
	mux.Handle("POST /api/v1/gateway/pause",s.protect(http.HandlerFunc(s.pauseGateway)))
	mux.Handle("POST /api/v1/gateway/resume",s.protect(http.HandlerFunc(s.resumeGateway)))
	mux.Handle("POST /api/v1/gateway/drain",s.protect(http.HandlerFunc(s.drainGateway)))
	mux.Handle("/", dashboard.Handler())
	return securityHeaders(s.auditMutations(mux))
}

func (s *Server) protect(next http.Handler)http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		const prefix="Bearer "
		header:=r.Header.Get("Authorization")
		if !strings.HasPrefix(header,prefix){writeError(w,http.StatusUnauthorized,"unauthorized");return}
		provided:=strings.TrimSpace(strings.TrimPrefix(header,prefix))
		if subtle.ConstantTimeCompare([]byte(provided),[]byte(s.adminToken))!=1{writeError(w,http.StatusUnauthorized,"unauthorized");return}
		next.ServeHTTP(w,r)
	})
}

func securityHeaders(next http.Handler)http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		w.Header().Set("X-Content-Type-Options","nosniff")
		w.Header().Set("X-Frame-Options","DENY")
		w.Header().Set("Referrer-Policy","no-referrer")
		w.Header().Set("Content-Security-Policy","default-src 'self' blob:; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("Permissions-Policy","camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cache-Control","no-store")
		next.ServeHTTP(w,r)
	})
}

func (s *Server) healthz(w http.ResponseWriter,r *http.Request) {
	ctx,cancel:=context.WithTimeout(r.Context(),time.Second)
	defer cancel()
	if err:=s.store.DB().PingContext(ctx);err!=nil{
		writeError(w,http.StatusServiceUnavailable,"storage unavailable")
		return
	}
	writeJSON(w,http.StatusOK,map[string]string{"status":"ok"})
}

func (s *Server) listGroups(w http.ResponseWriter,r *http.Request) {
	groups,err:=s.store.ListGroups(r.Context())
	if err!=nil{writeError(w,http.StatusInternalServerError,"could not list groups");return}
	responses:=make([]groupResponse,0,len(groups))
	for _,group:=range groups{responses=append(responses,toGroupResponse(group))}
	writeJSON(w,http.StatusOK,responses)
}

func (s *Server) createGroup(w http.ResponseWriter,r *http.Request) {
	var request struct{Name string `json:"name"`;Description string `json:"description"`}
	if !decodeJSON(w,r,&request){return}
	group,err:=s.store.CreateGroup(r.Context(),request.Name,request.Description)
	if err!=nil{writeError(w,http.StatusBadRequest,"could not create group");return}
	writeJSON(w,http.StatusCreated,toGroupResponse(group))
}

func (s *Server) getGroup(w http.ResponseWriter,r *http.Request) {
	group,err:=s.store.GetGroup(r.Context(),r.PathValue("id"))
	if err!=nil{writeError(w,http.StatusNotFound,"group not found");return}
	writeJSON(w,http.StatusOK,toGroupResponse(group))
}

func (s *Server) updateGroup(w http.ResponseWriter,r *http.Request) {
	var request struct{Enabled *bool `json:"enabled"`}
	if !decodeJSON(w,r,&request){return}
	if request.Enabled==nil{writeError(w,http.StatusBadRequest,"enabled is required");return}
	if err:=s.store.SetGroupEnabled(r.Context(),r.PathValue("id"),*request.Enabled);err!=nil{writeError(w,http.StatusNotFound,"group not found");return}
	writeJSON(w,http.StatusOK,map[string]bool{"enabled":*request.Enabled})
}

func (s *Server) createCredential(w http.ResponseWriter,r *http.Request) {
	var request struct{
		Username string `json:"username"`
		Password string `json:"password"`
		Label string `json:"label"`
	}
	if !decodeJSON(w,r,&request){return}
	password:=request.Password
	if password==""{
		raw:=make([]byte,32)
		if _,err:=rand.Read(raw);err!=nil{writeError(w,http.StatusInternalServerError,"could not generate credential");return}
		password=base64.RawURLEncoding.EncodeToString(raw)
	}
	hash,err:=security.HashPassword(password)
	if err!=nil{writeError(w,http.StatusBadRequest,"password must be at least 12 bytes");return}
	credential,err:=s.store.CreateCredential(r.Context(),r.PathValue("id"),request.Username,hash,request.Label)
	if err!=nil{writeError(w,http.StatusBadRequest,"could not create credential");return}
	// The plaintext password is returned exactly once. It is never persisted.
	writeJSON(w,http.StatusCreated,map[string]any{
		"id":credential.ID,"group_id":credential.GroupID,"username":credential.Username,
		"label":credential.Label,"password":password,
	})
}

func (s *Server) listCredentials(w http.ResponseWriter,r *http.Request) {
	credentials,err:=s.store.ListGroupCredentials(r.Context(),r.PathValue("id"))
	if err!=nil{writeError(w,http.StatusInternalServerError,"could not list credentials");return}
	writeJSON(w,http.StatusOK,credentials)
}

func (s *Server) rotateCredentialSecret(w http.ResponseWriter,r *http.Request) {
	raw:=make([]byte,32)
	if _,err:=rand.Read(raw);err!=nil{writeError(w,http.StatusInternalServerError,"could not generate credential");return}
	password:=base64.RawURLEncoding.EncodeToString(raw)
	hash,err:=security.HashPassword(password)
	if err!=nil{writeError(w,http.StatusInternalServerError,"could not hash credential");return}
	if err:=s.store.RotateCredentialSecret(r.Context(),r.PathValue("id"),hash);err!=nil{writeError(w,http.StatusNotFound,"credential not found");return}
	writeJSON(w,http.StatusOK,map[string]string{"password":password})
}

func (s *Server) updateCredential(w http.ResponseWriter,r *http.Request) {
	var request struct{Enabled *bool `json:"enabled"`}
	if !decodeJSON(w,r,&request){return}
	if request.Enabled==nil{writeError(w,http.StatusBadRequest,"enabled is required");return}
	if err:=s.store.SetCredentialEnabled(r.Context(),r.PathValue("id"),*request.Enabled);err!=nil{writeError(w,http.StatusNotFound,"credential not found");return}
	writeJSON(w,http.StatusOK,map[string]bool{"enabled":*request.Enabled})
}

func (s *Server) deleteCredential(w http.ResponseWriter,r *http.Request) {
	if err:=s.store.DeleteCredential(r.Context(),r.PathValue("id"));err!=nil{writeError(w,http.StatusNotFound,"credential not found");return}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listProxies(w http.ResponseWriter,r *http.Request) {
	proxies,err:=s.store.ListGroupProxiesSummary(r.Context(),r.PathValue("id"))
	if err!=nil{writeError(w,http.StatusInternalServerError,"could not list proxies");return}
	writeJSON(w,http.StatusOK,proxies)
}

func (s *Server) createProxy(w http.ResponseWriter,r *http.Request) {
	var request struct{URI string `json:"uri"`;Enabled *bool `json:"enabled"`;Weight *int `json:"weight"`;MaxConnections *int `json:"max_connections"`;Tags []string `json:"tags"`}
	if !decodeJSON(w,r,&request){return}
	record,err:=storage.ParseProxyRecord(request.URI,r.PathValue("id"))
	if err!=nil{writeError(w,http.StatusBadRequest,"unsupported or invalid proxy URI");return}
	if request.Enabled!=nil{record.Enabled=*request.Enabled}
	if request.Weight!=nil{record.Weight=*request.Weight}
	if request.MaxConnections!=nil{record.MaxConnections=*request.MaxConnections}
	if len(request.Tags)>0{
		encoded,_:=json.Marshal(request.Tags)
		record.TagsJSON=string(encoded)
	}
	id,err:=s.store.CreateProxy(r.Context(),record)
	if err!=nil{writeError(w,http.StatusBadRequest,"could not create upstream proxy");return}
	writeJSON(w,http.StatusCreated,map[string]any{"id":id,"group_id":record.GroupID,"protocol":record.Protocol,"host":record.Host,"port":record.Port,"enabled":record.Enabled,"weight":record.Weight,"max_connections":record.MaxConnections})
}

type proxyImportRow struct {
	Line int `json:"line"`
	Valid bool `json:"valid"`
	Duplicate bool `json:"duplicate"`
	Action string `json:"action,omitempty"`
	ProxyID string `json:"proxy_id,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Host string `json:"host,omitempty"`
	Port uint16 `json:"port,omitempty"`
	Username string `json:"username,omitempty"`
	Error string `json:"error,omitempty"`
}

func (s *Server) previewProxyImport(w http.ResponseWriter,r *http.Request) {
	var request struct {
		Lines []string `json:"lines"`
		UpdateExisting bool `json:"update_existing"`
	}
	if !decodeJSON(w,r,&request){return}
	if len(request.Lines)==0||len(request.Lines)>500 {writeError(w,http.StatusBadRequest,"provide between 1 and 500 proxy lines");return}
	groupID:=r.PathValue("id")
	if _,err:=s.store.GetGroup(r.Context(),groupID);err!=nil{writeError(w,http.StatusNotFound,"group not found");return}
	existing,err:=s.store.ListGroupProxiesSummary(r.Context(),groupID)
	if err!=nil{writeError(w,http.StatusInternalServerError,"could not load existing proxies");return}
	byEndpoint:=make(map[string][]storage.ProxySummary,len(existing))
	for _,p:=range existing {
		key:=proxyImportEndpointKey(p.Protocol,p.Host,p.Port)
		byEndpoint[key]=append(byEndpoint[key],p)
	}
	seen:=make(map[string]bool,len(request.Lines))
	rows:=make([]proxyImportRow,0,len(request.Lines))
	records:=make([]storage.ProxyRecord,0,len(request.Lines))
	updates:=make([]storage.ProxyImportUpdate,0,len(request.Lines))
	valid,invalid,duplicates,updated:=0,0,0,0
	for index,line:=range request.Lines {
		line=strings.TrimSpace(line)
		if line==""||strings.HasPrefix(line,"#") {continue}
		row:=proxyImportRow{Line:index+1}
		record,parseErr:=storage.ParseProxyRecord(line,groupID)
		if parseErr!=nil {row.Error="invalid or unsupported proxy URI";invalid++;rows=append(rows,row);continue}
		row.Protocol,row.Host,row.Port,row.Username=record.Protocol,record.Host,record.Port,record.Username
		endpointKey:=proxyImportEndpointKey(record.Protocol,record.Host,record.Port)
		if seen[endpointKey] {
			row.Duplicate=true;row.Valid=true;row.Action="skip";duplicates++
		} else if matches:=byEndpoint[endpointKey];len(matches)>0 {
			seen[endpointKey]=true
			if len(matches)>1 {
				row.Error="ambiguous existing endpoint; resolve duplicate entries manually"
				invalid++
			} else {
				row.Valid=true
				if request.UpdateExisting {
					current:=matches[0]
					row.Action="update";row.ProxyID=current.ID
					updates=append(updates,storage.ProxyImportUpdate{ID:current.ID,ExpectedProtocol:current.Protocol,ExpectedHost:current.Host,ExpectedPort:current.Port,ExpectedUsername:current.Username,ExpectedUpdatedAt:current.UpdatedAt,Record:record})
					valid++;updated++
				} else {
					row.Duplicate=true;row.Action="skip";duplicates++
				}
			}
		} else {
			row.Valid=true;row.Action="create";valid++;seen[endpointKey]=true;records=append(records,record)
		}
		rows=append(rows,row)
	}
	if len(records)+len(updates)==0 {
		writeJSON(w,http.StatusOK,map[string]any{"group_id":groupID,"rows":rows,"valid":valid,"created":len(records),"updated":updated,"invalid":invalid,"duplicates":duplicates,"accepted_formats":[]string{"socks5://","http://","https://"}})
		return
	}
	rawToken:=make([]byte,32)
	if _,err:=rand.Read(rawToken);err!=nil{writeError(w,http.StatusInternalServerError,"could not create import preview");return}
	token:=base64.RawURLEncoding.EncodeToString(rawToken)
	s.importMu.Lock()
	now:=time.Now()
	for key,preview:=range s.importPreviews {
		if now.After(preview.expiresAt) { clearImportPreview(&preview); delete(s.importPreviews,key) }
	}
	if len(s.importPreviews)>=128 {
		s.importMu.Unlock()
		writeError(w,http.StatusTooManyRequests,"too many outstanding import previews; retry shortly")
		return
	}
	s.importPreviews[token]=importPreview{groupID:groupID,records:records,updates:updates,expiresAt:now.Add(10*time.Minute)}
	s.importMu.Unlock()
	writeJSON(w,http.StatusOK,map[string]any{"group_id":groupID,"rows":rows,"valid":valid,"created":len(records),"updated":updated,"invalid":invalid,"duplicates":duplicates,"preview_token":token,"expires_in_seconds":600,"accepted_formats":[]string{"socks5://","http://","https://"}})
}

func (s *Server) commitProxyImport(w http.ResponseWriter, r *http.Request) {
	var request struct { PreviewToken string `json:"preview_token"` }
	if !decodeJSON(w, r, &request) { return }
	if request.PreviewToken=="" {writeError(w,http.StatusBadRequest,"preview_token is required");return}
	groupID:=r.PathValue("id")
	s.importMu.Lock()
	preview,ok:=s.importPreviews[request.PreviewToken]
	if ok {
		delete(s.importPreviews,request.PreviewToken)
	}
	s.importMu.Unlock()
	if !ok || time.Now().After(preview.expiresAt) {
		clearImportPreview(&preview)
		writeError(w,http.StatusGone,"import preview is missing, expired, or already used; preview the batch again")
		return
	}
	defer clearImportPreview(&preview)
	if preview.groupID!=groupID {
		writeError(w,http.StatusForbidden,"import preview belongs to a different group")
		return
	}
	createdIDs,updatedIDs,err:=s.store.ApplyProxyImport(r.Context(),groupID,preview.records,preview.updates)
	if err!=nil {
		writeError(w,http.StatusConflict,"import was not committed; the group or proxy pool may have changed since preview")
		return
	}
	writeJSON(w,http.StatusCreated,map[string]any{"group_id":groupID,"created":len(createdIDs),"updated":len(updatedIDs),"created_proxy_ids":createdIDs,"updated_proxy_ids":updatedIDs})
}

func clearImportPreview(preview *importPreview) {
	for i := range preview.records { preview.records[i].Password = "" }
	for i := range preview.updates { preview.updates[i].Record.Password = "" }
	preview.records = nil
	preview.updates = nil
}

func proxyImportKey(protocol,host string,port uint16,username string)string {
	return strings.ToLower(protocol)+"|"+strings.ToLower(host)+"|"+strconv.Itoa(int(port))+"|"+username
}

func proxyImportEndpointKey(protocol,host string,port uint16)string {
	return strings.ToLower(protocol)+"|"+strings.ToLower(host)+"|"+strconv.Itoa(int(port))
}

func (s *Server) updateProxy(w http.ResponseWriter, r *http.Request) {
	var request struct {
		URI *string `json:"uri"`
		Enabled *bool `json:"enabled"`
		Weight *int `json:"weight"`
		MaxConnections *int `json:"max_connections"`
		Tags *[]string `json:"tags"`
		Provider *string `json:"provider"`
		Region *string `json:"region"`
		Notes *string `json:"notes"`
	}
	if !decodeJSON(w, r, &request) { return }
	err := s.store.UpdateProxy(r.Context(), r.PathValue("id"), storage.ProxyUpdate{
		URI:request.URI, Enabled:request.Enabled, Weight:request.Weight,
		MaxConnections:request.MaxConnections, Tags:request.Tags,
		Provider:request.Provider, Region:request.Region, Notes:request.Notes,
	})
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "proxy not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "could not update upstream proxy")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"updated":true})
}

func (s *Server) deleteProxy(w http.ResponseWriter,r *http.Request) {
	if err:=s.store.DeleteProxy(r.Context(),r.PathValue("id"));err!=nil{writeError(w,http.StatusNotFound,"proxy not found");return}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) groupStats(w http.ResponseWriter,r *http.Request) {
	groupID:=r.PathValue("id")
	group,err:=s.store.GetGroup(r.Context(),groupID)
	if err!=nil{writeError(w,http.StatusNotFound,"group not found");return}
	proxies,err:=s.store.ListGroupProxiesSummary(r.Context(),groupID)
	if err!=nil{writeError(w,http.StatusInternalServerError,"could not load group proxy statistics");return}
	credentials,err:=s.store.ListGroupCredentials(r.Context(),groupID)
	if err!=nil{writeError(w,http.StatusInternalServerError,"could not load group credential statistics");return}
	stats:=map[string]any{
		"group_id":group.ID,
		"group_enabled":group.Enabled,
		"proxies_total":len(proxies),
		"proxies_enabled":0,
		"proxies_disabled":0,
		"proxies_healthy":0,
		"proxies_degraded":0,
		"proxies_quarantined":0,
		"proxies_unhealthy":0,
		"proxies_unknown":0,
		"credentials_total":len(credentials),
		"credentials_enabled":0,
		"credentials_disabled":0,
	}
	for _,proxy:=range proxies {
		if proxy.Enabled {stats["proxies_enabled"]=stats["proxies_enabled"].(int)+1} else {stats["proxies_disabled"]=stats["proxies_disabled"].(int)+1}
		switch proxy.HealthState {
		case "healthy": stats["proxies_healthy"]=stats["proxies_healthy"].(int)+1
		case "degraded": stats["proxies_degraded"]=stats["proxies_degraded"].(int)+1
		case "quarantined": stats["proxies_quarantined"]=stats["proxies_quarantined"].(int)+1
		case "unhealthy": stats["proxies_unhealthy"]=stats["proxies_unhealthy"].(int)+1
		default: stats["proxies_unknown"]=stats["proxies_unknown"].(int)+1
		}
	}
	for _,credential:=range credentials {
		if credential.Enabled {stats["credentials_enabled"]=stats["credentials_enabled"].(int)+1} else {stats["credentials_disabled"]=stats["credentials_disabled"].(int)+1}
	}
	writeJSON(w,http.StatusOK,stats)
}

func (s *Server) groupHealth(w http.ResponseWriter,r *http.Request) {
	groupID:=r.PathValue("id")
	if _,err:=s.store.GetGroup(r.Context(),groupID);err!=nil{writeError(w,http.StatusNotFound,"group not found");return}
	snapshots,err:=s.store.LoadGroupHealth(r.Context(),groupID)
	if err!=nil{writeError(w,http.StatusInternalServerError,"could not load group health");return}
	type healthResponse struct {
		ProxyID string `json:"proxy_id"`
		State string `json:"state"`
		ConsecutiveFailures int `json:"consecutive_failures"`
		ConsecutiveSuccesses int `json:"consecutive_successes"`
		LastCheck time.Time `json:"last_check,omitempty"`
		LastSuccess time.Time `json:"last_success,omitempty"`
		CooldownUntil time.Time `json:"cooldown_until,omitempty"`
		FailureCategory string `json:"failure_category,omitempty"`
		Diagnostic string `json:"diagnostic,omitempty"`
	}
	result:=make([]healthResponse,0,len(snapshots))
	for _,item:=range snapshots {
		result=append(result,healthResponse{
			ProxyID:item.ProxyID,State:string(item.State),
			ConsecutiveFailures:item.ConsecutiveFailures,ConsecutiveSuccesses:item.ConsecutiveSuccesses,
			LastCheck:item.LastCheck,LastSuccess:item.LastSuccess,CooldownUntil:item.CooldownUntil,
			FailureCategory:item.FailureCategory,Diagnostic:item.Diagnostic,
		})
	}
	writeJSON(w,http.StatusOK,map[string]any{"group_id":groupID,"proxies":result})
}

func (s *Server) getPolicy(w http.ResponseWriter,r *http.Request) {
	group,err:=s.store.GetGroup(r.Context(),r.PathValue("id"))
	if err!=nil{writeError(w,http.StatusNotFound,"group not found");return}
	writeJSON(w,http.StatusOK,map[string]any{
		"group_id":group.ID,
		"strategy":group.RotationStrategy,
		"sticky_ttl_seconds":int64(group.StickyTTL.Seconds()),
		"least_used_window_seconds":int64(group.LeastUsedWindow.Seconds()),
		"max_connections":group.MaxConnections,
		"connect_timeout_seconds":int64(group.ConnectTimeout.Seconds()),
		"max_attempts":group.MaxAttempts,
		"health_interval_seconds":int64(group.HealthInterval.Seconds()),
		"health_timeout_seconds":int64(group.HealthTimeout.Seconds()),
		"failure_threshold":group.FailureThreshold,
		"recovery_cooldown_seconds":int64(group.RecoveryCooldown.Seconds()),
		"recovery_successes":group.RecoverySuccesses,
	})
}

func (s *Server) updatePolicy(w http.ResponseWriter,r *http.Request) {
	var request struct{
		Strategy string `json:"strategy"`
		StickyTTLSeconds int `json:"sticky_ttl_seconds"`
		LeastUsedWindowSeconds int `json:"least_used_window_seconds"`
		MaxConnections int `json:"max_connections"`
		ConnectTimeoutSeconds int `json:"connect_timeout_seconds"`
		MaxAttempts int `json:"max_attempts"`
		HealthIntervalSeconds int `json:"health_interval_seconds"`
		HealthTimeoutSeconds int `json:"health_timeout_seconds"`
		FailureThreshold int `json:"failure_threshold"`
		RecoveryCooldownSeconds int `json:"recovery_cooldown_seconds"`
		RecoverySuccesses int `json:"recovery_successes"`
	}
	if !decodeJSON(w,r,&request){return}
	policy:=storage.GroupPolicy{
		RotationStrategy:request.Strategy,StickyTTL:time.Duration(request.StickyTTLSeconds)*time.Second,
		LeastUsedWindow:time.Duration(request.LeastUsedWindowSeconds)*time.Second,MaxConnections:request.MaxConnections,
		ConnectTimeout:time.Duration(request.ConnectTimeoutSeconds)*time.Second,MaxAttempts:request.MaxAttempts,
		HealthInterval:time.Duration(request.HealthIntervalSeconds)*time.Second,HealthTimeout:time.Duration(request.HealthTimeoutSeconds)*time.Second,
		FailureThreshold:request.FailureThreshold,RecoveryCooldown:time.Duration(request.RecoveryCooldownSeconds)*time.Second,
		RecoverySuccesses:request.RecoverySuccesses,
	}
	if err:=s.store.UpdateGroupPolicy(r.Context(),r.PathValue("id"),policy);err!=nil{writeError(w,http.StatusBadRequest,"invalid policy or group");return}
	if s.policyUpdated!=nil {
		if err:=s.policyUpdated(r.Context(),r.PathValue("id"));err!=nil{writeError(w,http.StatusInternalServerError,"policy saved but runtime update failed");return}
	}
	writeJSON(w,http.StatusOK,map[string]string{"status":"updated"})
}

func decodeJSON(w http.ResponseWriter,r *http.Request,destination any)bool {
	r.Body=http.MaxBytesReader(w,r.Body,1<<20)
	defer r.Body.Close()
	decoder:=json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err:=decoder.Decode(destination);err!=nil{writeError(w,http.StatusBadRequest,"invalid JSON request");return false}
	if err:=decoder.Decode(&struct{}{});err!=io.EOF{writeError(w,http.StatusBadRequest,"request must contain one JSON value");return false}
	return true
}

func writeJSON(w http.ResponseWriter,status int,value any) {
	w.Header().Set("Content-Type","application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter,status int,message string) {
	writeJSON(w,status,map[string]string{"error":message})
}



// testProxyConnection performs a real protocol handshake and CONNECT to the
// configured health target. It never returns proxy credentials or raw errors.
func (s *Server) testProxyConnection(w http.ResponseWriter, r *http.Request) {
	if s.proxyTester == nil || s.probeTarget == "" {
		writeError(w, http.StatusServiceUnavailable, "proxy connectivity testing is not configured")
		return
	}
	proxy, err := s.store.GetProxyForProbe(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "proxy not found")
		return
	}
	group, err := s.store.GetGroup(r.Context(), proxy.GroupID)
	if err != nil {
		writeError(w, http.StatusNotFound, "proxy group not found")
		return
	}
	timeout := group.HealthTimeout
	if timeout <= 0 || timeout > time.Minute {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	result := s.proxyTester.ProbeEgress(ctx, proxy, s.probeTarget)
	writeJSON(w, http.StatusOK, map[string]any{
		"proxy_id": proxy.ID,
		"group_id": proxy.GroupID,
		"reachable": result.Reachable,
		"negotiated": result.Negotiated,
		"egress": result.Egress,
		"latency_ms": result.Latency.Milliseconds(),
		"failure_category": result.FailureCategory,
		"tested_at": time.Now().UTC(),
	})
}


// groupUsage returns bounded, group-scoped selection history and per-proxy
// connection-establishment outcomes. It intentionally exposes no credentials.
func (s *Server) groupUsage(w http.ResponseWriter, r *http.Request) {
	groupID := r.PathValue("id")
	if _, err := s.store.GetGroup(r.Context(), groupID); err != nil {
		writeError(w, http.StatusNotFound, "group not found")
		return
	}
	hours := 24
	if raw := r.URL.Query().Get("hours"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 720 {
			writeError(w, http.StatusBadRequest, "hours must be between 1 and 720")
			return
		}
		hours = value
	}
	since := time.Now().UTC().Add(-time.Duration(hours) * time.Hour).Format("2006-01-02T15:04:05.000000000Z")
	type proxyUsage struct {
		ProxyID string `json:"proxy_id"`
		Protocol string `json:"protocol"`
		Host string `json:"host"`
		Port int `json:"port"`
		Attempts int64 `json:"attempts"`
		Connected int64 `json:"connected"`
		Failed int64 `json:"failed"`
		RetryAttempts int64 `json:"retry_attempts"`
		LatencySamples int `json:"latency_samples"`
		AverageLatencyMS float64 `json:"average_latency_ms"`
		P50LatencyMS int64 `json:"p50_latency_ms"`
		P95LatencyMS int64 `json:"p95_latency_ms"`
		LastAttempt string `json:"last_attempt,omitempty"`
	}
	usage := make([]proxyUsage, 0)
	index := make(map[string]int)
	rows, err := s.store.DB().QueryContext(r.Context(), `
		SELECT p.id, p.protocol, p.host, p.port,
			COUNT(e.id),
			SUM(CASE WHEN e.result='connected' THEN 1 ELSE 0 END),
			SUM(CASE WHEN e.result='failed' THEN 1 ELSE 0 END),
			SUM(CASE WHEN e.attempt_number>1 THEN 1 ELSE 0 END),
			MAX(e.selected_at)
		FROM upstream_proxies p
		LEFT JOIN proxy_selection_events e ON e.proxy_id=p.id AND e.group_id=p.group_id AND e.selected_at>=?
		WHERE p.group_id=?
		GROUP BY p.id, p.protocol, p.host, p.port
		ORDER BY COUNT(e.id) DESC, p.id ASC`, since, groupID)
	if err != nil { writeError(w, http.StatusInternalServerError, "could not load proxy usage"); return }
	for rows.Next() {
		var item proxyUsage
		var connected, failed, retry sql.NullInt64
		var last sql.NullString
		if err := rows.Scan(&item.ProxyID, &item.Protocol, &item.Host, &item.Port, &item.Attempts, &connected, &failed, &retry, &last); err != nil {
			_ = rows.Close(); writeError(w, http.StatusInternalServerError, "could not read proxy usage"); return
		}
		item.Connected, item.Failed, item.RetryAttempts = connected.Int64, failed.Int64, retry.Int64
		if last.Valid { item.LastAttempt = last.String }
		index[item.ProxyID] = len(usage)
		usage = append(usage, item)
	}
	if err := rows.Err(); err != nil { _ = rows.Close(); writeError(w, http.StatusInternalServerError, "could not read proxy usage"); return }
	_ = rows.Close()

	// Percentiles use the latest 10,000 measured attempts per group to bound
	// response work even when operators request the maximum 30-day window.
	latencyRows, err := s.store.DB().QueryContext(r.Context(), `
		SELECT proxy_id, duration_ms FROM proxy_selection_events
		WHERE group_id=? AND selected_at>=? AND duration_ms>0
		ORDER BY id DESC LIMIT 10000`, groupID, since)
	if err != nil { writeError(w, http.StatusInternalServerError, "could not load latency samples"); return }
	latencies := make(map[string][]int64)
	for latencyRows.Next() {
		var id string
		var duration int64
		if err := latencyRows.Scan(&id, &duration); err != nil {
			_ = latencyRows.Close(); writeError(w, http.StatusInternalServerError, "could not read latency samples"); return
		}
		if _, ok := index[id]; ok { latencies[id] = append(latencies[id], duration) }
	}
	if err := latencyRows.Err(); err != nil { _ = latencyRows.Close(); writeError(w, http.StatusInternalServerError, "could not read latency samples"); return }
	_ = latencyRows.Close()
	for id, samples := range latencies {
		sort.Slice(samples, func(i,j int) bool { return samples[i] < samples[j] })
		item := &usage[index[id]]
		item.LatencySamples = len(samples)
		var total int64
		for _, value := range samples { total += value }
		item.AverageLatencyMS = float64(total) / float64(len(samples))
		p50Index := (len(samples)*50+99)/100 - 1
		p95Index := (len(samples)*95+99)/100 - 1
		item.P50LatencyMS = samples[p50Index]
		item.P95LatencyMS = samples[p95Index]
	}

	eventRows, err := s.store.DB().QueryContext(r.Context(), `
		SELECT proxy_id, selected_at, result, failure_category, attempt_number, duration_ms, attempt_chain_id
		FROM proxy_selection_events
		WHERE group_id=? AND selected_at>=?
		ORDER BY id DESC LIMIT 100`, groupID, since)
	if err != nil { writeError(w, http.StatusInternalServerError, "could not load recent proxy events"); return }
	type usageEvent struct {
		ProxyID string `json:"proxy_id"`
		At string `json:"at"`
		Result string `json:"result"`
		FailureCategory string `json:"failure_category,omitempty"`
		AttemptNumber int `json:"attempt_number"`
		DurationMS int64 `json:"duration_ms"`
		AttemptChainID string `json:"attempt_chain_id,omitempty"`
	}
	events := make([]usageEvent, 0, 100)
	for eventRows.Next() {
		var event usageEvent
		if err := eventRows.Scan(&event.ProxyID, &event.At, &event.Result, &event.FailureCategory, &event.AttemptNumber, &event.DurationMS, &event.AttemptChainID); err != nil {
			_ = eventRows.Close(); writeError(w, http.StatusInternalServerError, "could not read recent proxy events"); return
		}
		events = append(events, event)
	}
	if err := eventRows.Err(); err != nil { _ = eventRows.Close(); writeError(w, http.StatusInternalServerError, "could not read recent proxy events"); return }
	_ = eventRows.Close()
	var failoverChains, recoveredFailoverChains int64
	if err := s.store.DB().QueryRowContext(r.Context(), `
		SELECT COUNT(*), COALESCE(SUM(recovered),0) FROM (
			SELECT attempt_chain_id,
				MAX(CASE WHEN result='connected' THEN 1 ELSE 0 END) AS recovered
			FROM proxy_selection_events
			WHERE group_id=? AND selected_at>=? AND attempt_chain_id<>''
			GROUP BY attempt_chain_id HAVING MAX(attempt_number)>1
		)`, groupID, since).Scan(&failoverChains, &recoveredFailoverChains); err != nil {
		writeError(w, http.StatusInternalServerError, "could not summarize failover chains")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"group_id": groupID, "window_hours": hours, "latency_sample_cap": 10000,
		"failover_chains": failoverChains, "recovered_failover_chains": recoveredFailoverChains, "proxies": usage, "recent_events": events,
	})
}

// statusRecorder captures only the response status for audit metadata.
type statusRecorder struct {
	http.ResponseWriter
	status int
}
func (w *statusRecorder) WriteHeader(status int) {
	if w.status != 0 { return }
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *statusRecorder) Write(data []byte) (int, error) {
	if w.status == 0 { w.WriteHeader(http.StatusOK) }
	return w.ResponseWriter.Write(data)
}

// auditMutations records successful management mutations without storing
// request bodies, credentials, proxy URIs, or other secret-bearing values.
func (s *Server) auditMutations(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch && r.Method != http.MethodDelete {
			next.ServeHTTP(w, r)
			return
		}
		recorder := &statusRecorder{ResponseWriter:w}
		next.ServeHTTP(recorder, r)
		status := recorder.status
		if status >= 200 && status < 400 && strings.HasPrefix(r.URL.Path, "/api/v1/") {
			targetID := r.PathValue("id")
			if targetID == "" { targetID = r.URL.Path }
			summary, _ := json.Marshal(map[string]int{"http_status":status})
			_, err := s.store.DB().ExecContext(r.Context(),
				"INSERT INTO audit_events(actor_id,action,target_type,target_id,occurred_at,summary_json) VALUES(?,?,?,?,?,?)",
				"admin_api_token", r.Method, "api_resource", targetID, time.Now().UTC().Format(time.RFC3339Nano), string(summary))
			if err != nil { /* Audit failure must not change an already completed operation. */ }
		}
	})
}

func (s *Server) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 500 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 500")
			return
		}
		limit = value
	}
	rows, err := s.store.DB().QueryContext(r.Context(),
		"SELECT id,actor_id,action,target_type,target_id,occurred_at,summary_json FROM audit_events ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load audit events")
		return
	}
	defer rows.Close()
	type auditEvent struct {
		ID int64 `json:"id"`
		Actor string `json:"actor"`
		Action string `json:"action"`
		TargetType string `json:"target_type"`
		TargetID string `json:"target_id"`
		OccurredAt string `json:"occurred_at"`
		Summary json.RawMessage `json:"summary"`
	}
	events := make([]auditEvent, 0)
	for rows.Next() {
		var event auditEvent
		if err := rows.Scan(&event.ID,&event.Actor,&event.Action,&event.TargetType,&event.TargetID,&event.OccurredAt,&event.Summary); err != nil {
			writeError(w, http.StatusInternalServerError, "could not read audit events")
			return
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "could not read audit events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events":events})
}

// diagnosticBundle returns a bounded, secret-redacted snapshot for operator support.
func (s *Server) diagnosticBundle(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.store.DB().PingContext(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	type diagnosticProxy struct {
		ID string `json:"id"`
		Protocol string `json:"protocol"`
		Host string `json:"host"`
		Port uint16 `json:"port"`
		Enabled bool `json:"enabled"`
		Weight int `json:"weight"`
		MaxConnections int `json:"max_connections"`
		HealthState string `json:"health_state"`
	}
	type diagnosticGroup struct {
		ID string `json:"id"`
		Name string `json:"name"`
		Enabled bool `json:"enabled"`
		RotationStrategy string `json:"rotation_strategy"`
		Policy groupResponse `json:"policy"`
		ProxyCount int `json:"proxy_count"`
		CredentialCount int `json:"credential_count"`
		EnabledCredentialCount int `json:"enabled_credential_count"`
		HealthCounts map[string]int `json:"health_counts"`
		Proxies []diagnosticProxy `json:"proxies"`
		ProxiesTruncated bool `json:"proxies_truncated"`
	}
	groups, err := s.store.ListGroups(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load diagnostic groups")
		return
	}
	result := make([]diagnosticGroup, 0, len(groups))
	for _, group := range groups {
		proxies, err := s.store.ListGroupProxiesSummary(ctx, group.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "could not load diagnostic proxies")
			return
		}
		credentials, err := s.store.ListGroupCredentials(ctx, group.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "could not load diagnostic credentials")
			return
		}
		snapshots, err := s.store.LoadGroupHealth(ctx, group.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "could not load diagnostic health")
			return
		}
		item := diagnosticGroup{
			ID: group.ID, Name: group.Name, Enabled: group.Enabled,
			RotationStrategy: group.RotationStrategy, Policy: toGroupResponse(group),
			ProxyCount: len(proxies), CredentialCount: len(credentials),
			HealthCounts: map[string]int{"healthy":0,"degraded":0,"quarantined":0,"unhealthy":0,"unknown":0},
			Proxies: make([]diagnosticProxy, 0, min(len(proxies), 200)),
			ProxiesTruncated: len(proxies) > 200,
		}
		for _, credential := range credentials {
			if credential.Enabled { item.EnabledCredentialCount++ }
		}
		healthByProxy := make(map[string]string, len(snapshots))
		for _, snapshot := range snapshots {
			state := string(snapshot.State)
			if _, ok := item.HealthCounts[state]; !ok { state = "unknown" }
			item.HealthCounts[state]++
			healthByProxy[snapshot.ProxyID] = state
		}
		for index, proxy := range proxies {
			state := healthByProxy[proxy.ID]
			if state == "" { state = "unknown" }
			if index < 200 {
				item.Proxies = append(item.Proxies, diagnosticProxy{
					ID:proxy.ID, Protocol:proxy.Protocol, Host:proxy.Host, Port:proxy.Port,
					Enabled:proxy.Enabled, Weight:proxy.Weight, MaxConnections:proxy.MaxConnections, HealthState:state,
				})
			}
		}
		result = append(result, item)
	}
	var gateway any
	if s.gatewayControl != nil { gateway = s.gatewayControl.Status() }
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at":time.Now().UTC(),
		"service":map[string]any{"go_version":runtime.Version(),"goos":runtime.GOOS,"goarch":runtime.GOARCH,"num_cpu":runtime.NumCPU()},
		"storage":map[string]any{"reachable":true},
		"gateway":gateway,
		"group_count":len(result),
		"groups":result,
		"redactions":[]string{"inbound usernames and password hashes","upstream usernames and passwords","proxy URIs","admin API token","encryption key","request bodies"},
	})
}

func (s *Server) gatewayStatus(w http.ResponseWriter,r *http.Request) {
	if s.gatewayControl==nil { writeError(w,http.StatusServiceUnavailable,"gateway controls are not configured");return }
	writeJSON(w,http.StatusOK,s.gatewayControl.Status())
}
func (s *Server) gatewayTunnels(w http.ResponseWriter,r *http.Request) {
	if s.gatewayControl==nil { writeError(w,http.StatusServiceUnavailable,"gateway controls are not configured");return }
	tunnels:=s.gatewayControl.ActiveTunnels()
	if tunnels==nil { tunnels=make([]socks5.ActiveTunnel,0) }
	writeJSON(w,http.StatusOK,map[string]any{"count":len(tunnels),"tunnels":tunnels})
}
func (s *Server) pauseGateway(w http.ResponseWriter,r *http.Request) {
	if s.gatewayControl==nil { writeError(w,http.StatusServiceUnavailable,"gateway controls are not configured");return }
	writeJSON(w,http.StatusOK,s.gatewayControl.Pause())
}
func (s *Server) resumeGateway(w http.ResponseWriter,r *http.Request) {
	if s.gatewayControl==nil { writeError(w,http.StatusServiceUnavailable,"gateway controls are not configured");return }
	writeJSON(w,http.StatusOK,s.gatewayControl.Resume())
}
func (s *Server) drainGateway(w http.ResponseWriter,r *http.Request) {
	if s.gatewayControl==nil { writeError(w,http.StatusServiceUnavailable,"gateway controls are not configured");return }
	var request struct { TimeoutSeconds int `json:"timeout_seconds"` }
	if r.Body!=nil {
		r.Body=http.MaxBytesReader(w,r.Body,1<<20)
		defer r.Body.Close()
		data,err:=io.ReadAll(r.Body)
		if err!=nil { writeError(w,http.StatusBadRequest,"invalid JSON request");return }
		if len(strings.TrimSpace(string(data)))>0 {
			decoder:=json.NewDecoder(strings.NewReader(string(data)))
			decoder.DisallowUnknownFields()
			if err:=decoder.Decode(&request);err!=nil { writeError(w,http.StatusBadRequest,"invalid JSON request");return }
			if decoder.Decode(&struct{}{})!=io.EOF { writeError(w,http.StatusBadRequest,"request must contain one JSON value");return }
		}
	}
	timeout:=request.TimeoutSeconds
	if timeout==0 { timeout=20 }
	if timeout<1 || timeout>20 { writeError(w,http.StatusBadRequest,"timeout_seconds must be between 1 and 20");return }
	ctx,cancel:=context.WithTimeout(r.Context(),time.Duration(timeout)*time.Second)
	defer cancel()
	status,err:=s.gatewayControl.Drain(ctx)
	if err!=nil {
		writeJSON(w,http.StatusGatewayTimeout,map[string]any{"error":"drain timed out; remaining client sockets were closed","paused":status.Paused,"active_connections":status.ActiveConnections})
		return
	}
	writeJSON(w,http.StatusOK,status)
}
