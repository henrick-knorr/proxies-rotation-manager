package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/health"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/security"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/socks5"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/storage"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/upstream"
)

func testServer(t *testing.T)(*Server,string) {
	t.Helper()
	store,err:=storage.Open(context.Background(),":memory:")
	if err!=nil{t.Fatal(err)}
	t.Cleanup(func(){_ = store.Close()})
	key,err:=security.GenerateEncryptionKey()
	if err!=nil{t.Fatal(err)}
	box,err:=security.NewSecretBox(key)
	if err!=nil{t.Fatal(err)}
	store.SetSecretBox(box)
	token:="test-admin-token-that-is-long-enough-123456"
	server,err:=NewServer(store,token)
	if err!=nil{t.Fatal(err)}
	return server,token
}

func apiRequest(server *Server,token,method,path,body string)*httptest.ResponseRecorder {
	req:=httptest.NewRequest(method,path,strings.NewReader(body))
	if token!=""{req.Header.Set("Authorization","Bearer "+token)}
	req.Header.Set("Content-Type","application/json")
	rec:=httptest.NewRecorder()
	server.Handler().ServeHTTP(rec,req)
	return rec
}

func TestManagementAPIRequiresBearerToken(t *testing.T) {
	server,_:=testServer(t)
	rec:=apiRequest(server,"","GET","/api/v1/groups","")
	if rec.Code!=http.StatusUnauthorized{t.Fatalf("status=%d want=%d",rec.Code,http.StatusUnauthorized)}
}

func TestCreateGroupCredentialAndProxyWithoutSecretLeak(t *testing.T) {
	server,token:=testServer(t)
	rec:=apiRequest(server,token,"POST","/api/v1/groups","{\"name\":\"omni\",\"description\":\"OmniRoute pool\"}")
	if rec.Code!=http.StatusCreated{t.Fatalf("create group status=%d body=%s",rec.Code,rec.Body.String())}
	var group map[string]any
	if err:=json.Unmarshal(rec.Body.Bytes(),&group);err!=nil{t.Fatal(err)}
	groupID,_:=group["id"].(string)
	if groupID==""{t.Fatalf("group ID missing: %s",rec.Body.String())}

	cred:=apiRequest(server,token,"POST","/api/v1/groups/"+groupID+"/credentials","{\"username\":\"omni-inbound\"}")
	if cred.Code!=http.StatusCreated{t.Fatalf("credential status=%d body=%s",cred.Code,cred.Body.String())}
	var credential map[string]any
	if err:=json.Unmarshal(cred.Body.Bytes(),&credential);err!=nil{t.Fatal(err)}
	if credential["password"]==nil{t.Fatal("one-time generated credential secret missing")}

	proxy:=apiRequest(server,token,"POST","/api/v1/groups/"+groupID+"/proxies","{\"uri\":\"socks5://upstream-user:upstream-secret@127.0.0.1:1080\",\"enabled\":true,\"weight\":3}")
	if proxy.Code!=http.StatusCreated{t.Fatalf("proxy status=%d body=%s",proxy.Code,proxy.Body.String())}
	list:=apiRequest(server,token,"GET","/api/v1/groups/"+groupID+"/proxies","")
	if list.Code!=http.StatusOK{t.Fatalf("proxy list status=%d",list.Code)}
	if strings.Contains(list.Body.String(),"upstream-secret"){t.Fatal("upstream password leaked in proxy list")}
	if !strings.Contains(list.Body.String(),"127.0.0.1"){t.Fatal("proxy address missing from list")}
}

func TestPolicyUpdateCallsRuntimeHook(t *testing.T) {
	server,token:=testServer(t)
	group,err:=server.store.CreateGroup(context.Background(),"policy-group","")
	if err!=nil{t.Fatal(err)}
	called:=false
	server.SetPolicyUpdatedHook(func(_ context.Context,id string)error{called=id==group.ID;return nil})
	body:="{\"strategy\":\"least_connections\",\"sticky_ttl_seconds\":600,\"least_used_window_seconds\":900,\"max_connections\":20,\"connect_timeout_seconds\":10,\"max_attempts\":3,\"health_interval_seconds\":60,\"health_timeout_seconds\":5,\"failure_threshold\":3,\"recovery_cooldown_seconds\":60,\"recovery_successes\":2}"
	rec:=apiRequest(server,token,"PUT","/api/v1/groups/"+group.ID+"/policy",body)
	if rec.Code!=http.StatusOK||!called{t.Fatalf("policy update status=%d hook=%v body=%s",rec.Code,called,rec.Body.String())}
}

func TestGroupStatsReportsProxyHealthAndCredentialCounts(t *testing.T) {
	server,token:=testServer(t)
	group,err:=server.store.CreateGroup(context.Background(),"stats-group","")
	if err!=nil{t.Fatal(err)}
	if _,err:=server.store.CreateCredential(context.Background(),group.ID,"stats-user","$argon2id$test","stats");err!=nil{t.Fatal(err)}
	proxy,err:=storage.ParseProxyRecord("socks5://user:secret@127.0.0.1:1080",group.ID)
	if err!=nil{t.Fatal(err)}
	if _,err:=server.store.CreateProxy(context.Background(),proxy);err!=nil{t.Fatal(err)}
	rec:=apiRequest(server,token,"GET","/api/v1/groups/"+group.ID+"/stats","")
	if rec.Code!=http.StatusOK{t.Fatalf("stats status=%d body=%s",rec.Code,rec.Body.String())}
	var stats map[string]any
	if err:=json.Unmarshal(rec.Body.Bytes(),&stats);err!=nil{t.Fatal(err)}
	for key,want:=range map[string]float64{
		"proxies_total":1,
		"proxies_enabled":1,
		"proxies_unknown":1,
		"credentials_total":1,
		"credentials_enabled":1,
	} {
		if got:=stats[key];got!=want{t.Fatalf("%s=%v want=%v; body=%s",key,got,want,rec.Body.String())}
	}
	if stats["group_id"]!=group.ID{t.Fatalf("wrong group in stats: %v",stats["group_id"])}
}

func TestProxyImportPreviewValidatesAndFindsDuplicates(t *testing.T) {
	server,token:=testServer(t)
	group,err:=server.store.CreateGroup(context.Background(),"import-preview","")
	if err!=nil{t.Fatal(err)}
	proxy,err:=storage.ParseProxyRecord("socks5://user:secret@127.0.0.1:1080",group.ID)
	if err!=nil{t.Fatal(err)}
	if _,err:=server.store.CreateProxy(context.Background(),proxy);err!=nil{t.Fatal(err)}
	body:=`{"lines":["socks5://user:secret@127.0.0.1:1080","http://other:pass@127.0.0.2:8080","not-a-proxy",""]}`
	rec:=apiRequest(server,token,"POST","/api/v1/groups/"+group.ID+"/proxies/import/preview",body)
	if rec.Code!=http.StatusOK{t.Fatalf("preview status=%d body=%s",rec.Code,rec.Body.String())}
	var result struct{Valid int `json:"valid"`;Invalid int `json:"invalid"`;Duplicates int `json:"duplicates"`;Rows []proxyImportRow `json:"rows"`}
	if err:=json.Unmarshal(rec.Body.Bytes(),&result);err!=nil{t.Fatal(err)}
	if result.Valid!=1||result.Invalid!=1||result.Duplicates!=1{t.Fatalf("unexpected preview counts: %+v",result)}
	if len(result.Rows)!=3{t.Fatalf("expected blank lines to be ignored, got %d rows",len(result.Rows))}
	if strings.Contains(rec.Body.String(),"secret")||strings.Contains(rec.Body.String(),"pass"){t.Fatal("preview leaked proxy credentials")}
}


func TestProxyImportCommitIsAtomicAndPreviewBound(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "import-commit", "")
	if err != nil { t.Fatal(err) }

	previewBody := `{"lines":["socks5://u1:p1@127.0.0.1:1080","http://u2:p2@127.0.0.2:8080"]}`
	preview := apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import/preview", previewBody)
	if preview.Code != http.StatusOK { t.Fatalf("preview status=%d body=%s", preview.Code, preview.Body.String()) }
	var previewResult struct { Token string `json:"preview_token"`; Valid int `json:"valid"` }
	if err := json.Unmarshal(preview.Body.Bytes(), &previewResult); err != nil { t.Fatal(err) }
	if previewResult.Token == "" || previewResult.Valid != 2 { t.Fatalf("invalid preview result: %+v", previewResult) }

	commitBody, _ := json.Marshal(map[string]string{"preview_token":previewResult.Token})
	rec := apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import", string(commitBody))
	if rec.Code != http.StatusCreated { t.Fatalf("import status=%d body=%s", rec.Code, rec.Body.String()) }
	var result struct { Created int `json:"created"` }
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil { t.Fatal(err) }
	if result.Created != 2 { t.Fatalf("created=%d want=2", result.Created) }

	// A preview token is one-time and cannot be replayed.
	rec = apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import", string(commitBody))
	if rec.Code != http.StatusGone { t.Fatalf("replay status=%d want=%d body=%s", rec.Code, http.StatusGone, rec.Body.String()) }

	// A new preview becomes stale if a duplicate is created after preview.
	stale := apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import/preview", `{"lines":["socks5://u3:p3@127.0.0.3:1080"]}`)
	var staleResult struct { Token string `json:"preview_token"` }
	if err := json.Unmarshal(stale.Body.Bytes(), &staleResult); err != nil { t.Fatal(err) }
	manual := apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies", `{"uri":"socks5://u3:p3@127.0.0.3:1080"}`)
	if manual.Code != http.StatusCreated { t.Fatalf("manual proxy create status=%d", manual.Code) }
	staleBody, _ := json.Marshal(map[string]string{"preview_token":staleResult.Token})
	rec = apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import", string(staleBody))
	if rec.Code != http.StatusConflict { t.Fatalf("stale preview status=%d want=%d", rec.Code, http.StatusConflict) }
	proxies, err := server.store.ListGroupProxiesSummary(context.Background(), group.ID)
	if err != nil { t.Fatal(err) }
	if len(proxies) != 3 { t.Fatalf("unexpected partial/stale import: proxy count=%d want=3", len(proxies)) }
}


func TestGroupHealthReturnsPersistedProxyStateWithoutSecrets(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "health-detail", "")
	if err != nil { t.Fatal(err) }
	proxy, err := storage.ParseProxyRecord("socks5://health-user:top-secret@127.0.0.9:1080", group.ID)
	if err != nil { t.Fatal(err) }
	proxyID, err := server.store.CreateProxy(context.Background(), proxy)
	if err != nil { t.Fatal(err) }
	snapshot := health.Snapshot{GroupID:group.ID, ProxyID:proxyID, State:health.Degraded, ConsecutiveFailures:1, FailureCategory:"connect", Diagnostic:"connection refused"}
	if err := server.store.SaveHealthSnapshot(context.Background(), snapshot); err != nil { t.Fatal(err) }
	rec := apiRequest(server, token, "GET", "/api/v1/groups/"+group.ID+"/health", "")
	if rec.Code != http.StatusOK { t.Fatalf("health status=%d body=%s", rec.Code, rec.Body.String()) }
	if !strings.Contains(rec.Body.String(), proxyID) || !strings.Contains(rec.Body.String(), "degraded") {
		t.Fatalf("health detail missing: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "top-secret") { t.Fatal("health response leaked upstream password") }
}


func TestGetGroupPolicyReturnsPersistedValues(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "policy-read", "")
	if err != nil { t.Fatal(err) }
	rec := apiRequest(server, token, "GET", "/api/v1/groups/"+group.ID+"/policy", "")
	if rec.Code != http.StatusOK { t.Fatalf("policy status=%d body=%s", rec.Code, rec.Body.String()) }
	var policy map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &policy); err != nil { t.Fatal(err) }
	if policy["group_id"] != group.ID || policy["strategy"] != "round_robin" {
		t.Fatalf("unexpected policy response: %s", rec.Body.String())
	}
	if policy["max_attempts"] != float64(group.MaxAttempts) {
		t.Fatalf("max_attempts=%v want=%d", policy["max_attempts"], group.MaxAttempts)
	}
}


type fakeProxyTester struct {
	result upstream.ProbeResult
	called bool
	target string
	proxyID string
}

func (f *fakeProxyTester) ProbeEgress(_ context.Context, proxy upstream.Proxy, target string) upstream.ProbeResult {
	f.called = true
	f.target = target
	f.proxyID = proxy.ID
	return f.result
}

func TestProxyConnectionTestUsesRealTesterAndRedactsSecrets(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "proxy-test", "")
	if err != nil { t.Fatal(err) }
	record, err := storage.ParseProxyRecord("http://probe-user:probe-secret@127.0.0.8:8080", group.ID)
	if err != nil { t.Fatal(err) }
	proxyID, err := server.store.CreateProxy(context.Background(), record)
	if err != nil { t.Fatal(err) }

	tester := &fakeProxyTester{result: upstream.ProbeResult{
		Reachable:true, Negotiated:true, Egress:true, Latency:125*time.Millisecond,
	}}
	server.SetProxyTester(tester, "example.com:443")
	rec := apiRequest(server, token, "POST", "/api/v1/proxies/"+proxyID+"/test", "")
	if rec.Code != http.StatusOK { t.Fatalf("test status=%d body=%s", rec.Code, rec.Body.String()) }
	if !tester.called || tester.target != "example.com:443" || tester.proxyID != proxyID {
		t.Fatalf("tester was not called with expected proxy/target: %+v", tester)
	}
	for _, expected := range []string{`"reachable":true`, `"negotiated":true`, `"egress":true`, `"latency_ms":125`} {
		if !strings.Contains(rec.Body.String(), expected) { t.Fatalf("missing %s: %s", expected, rec.Body.String()) }
	}
	if strings.Contains(rec.Body.String(), "probe-secret") || strings.Contains(rec.Body.String(), "probe-user") {
		t.Fatal("proxy credentials leaked in connectivity test response")
	}
}

func TestProxyConnectionTestUnavailableWithoutTester(t *testing.T) {
	server, token := testServer(t)
	rec := apiRequest(server, token, "POST", "/api/v1/proxies/missing/test", "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d want=%d body=%s", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
	}
}


func TestProxyPatchUpdatesEndpointAndMetadataWithoutSecretLeak(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "proxy-patch", "")
	if err != nil { t.Fatal(err) }
	record, err := storage.ParseProxyRecord("http://old-user:old-secret@127.0.0.10:8080", group.ID)
	if err != nil { t.Fatal(err) }
	proxyID, err := server.store.CreateProxy(context.Background(), record)
	if err != nil { t.Fatal(err) }

	body := `{"uri":"socks5://new-user:new-secret@127.0.0.11:1081","enabled":false,"weight":7,"max_connections":4,"tags":["premium"],"provider":"provider-a","region":"us-east","notes":"updated"}`
	rec := apiRequest(server, token, "PATCH", "/api/v1/proxies/"+proxyID, body)
	if rec.Code != http.StatusOK { t.Fatalf("patch status=%d body=%s", rec.Code, rec.Body.String()) }

	proxies, err := server.store.ListGroupProxiesSummary(context.Background(), group.ID)
	if err != nil { t.Fatal(err) }
	if len(proxies) != 1 { t.Fatalf("proxy count=%d want=1", len(proxies)) }
	got := proxies[0]
	if got.Protocol != "socks5" || got.Host != "127.0.0.11" || got.Port != 1081 ||
		got.Username != "new-user" || got.Enabled || got.Weight != 7 || got.MaxConnections != 4 {
		t.Fatalf("proxy patch not persisted: %+v", got)
	}
	internal, err := server.store.GetProxyForProbe(context.Background(), proxyID)
	if err != nil { t.Fatal(err) }
	if internal.Password != "new-secret" { t.Fatalf("updated upstream secret was not encrypted/persisted: %q", internal.Password) }

	// Replacing a URI without userinfo must clear the old authentication secret.
	rec = apiRequest(server, token, "PATCH", "/api/v1/proxies/"+proxyID, `{"uri":"socks5://127.0.0.12:1082"}`)
	if rec.Code != http.StatusOK { t.Fatalf("credential clear patch status=%d body=%s", rec.Code, rec.Body.String()) }
	internal, err = server.store.GetProxyForProbe(context.Background(), proxyID)
	if err != nil { t.Fatal(err) }
	if internal.Username != "" || internal.Password != "" { t.Fatalf("old credentials were not cleared: username=%q password=%q", internal.Username, internal.Password) }

	if strings.Contains(rec.Body.String(), "new-secret") || strings.Contains(rec.Body.String(), "new-user") {
		t.Fatal("proxy patch response leaked credentials")
	}
}

func TestProxyPatchRejectsEmptyAndInvalidUpdates(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "proxy-patch-invalid", "")
	if err != nil { t.Fatal(err) }
	record, err := storage.ParseProxyRecord("http://127.0.0.12:8080", group.ID)
	if err != nil { t.Fatal(err) }
	proxyID, err := server.store.CreateProxy(context.Background(), record)
	if err != nil { t.Fatal(err) }
	for _, body := range []string{`{}`, `{"weight":-1}`, `{"uri":"ftp://127.0.0.1:21"}`} {
		rec := apiRequest(server, token, "PATCH", "/api/v1/proxies/"+proxyID, body)
		if rec.Code != http.StatusBadRequest { t.Fatalf("body=%s status=%d want=%d", body, rec.Code, http.StatusBadRequest) }
	}
}


func TestGroupUsageReportsPerProxyOutcomesAndBoundsHistory(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "usage-report", "")
	if err != nil { t.Fatal(err) }
	first, err := storage.ParseProxyRecord("socks5://usage-one:secret-one@127.0.0.31:1080", group.ID)
	if err != nil { t.Fatal(err) }
	firstID, err := server.store.CreateProxy(context.Background(), first)
	if err != nil { t.Fatal(err) }
	second, err := storage.ParseProxyRecord("http://usage-two:secret-two@127.0.0.32:8080", group.ID)
	if err != nil { t.Fatal(err) }
	secondID, err := server.store.CreateProxy(context.Background(), second)
	if err != nil { t.Fatal(err) }
	for _, event := range []struct{ id, result, category string }{
		{firstID, "connected", ""}, {firstID, "failed", "upstream_connect"},
		{secondID, "connected", ""},
	} {
		if err := server.store.RecordSelection(context.Background(), group.ID, event.id, event.result, event.category); err != nil { t.Fatal(err) }
	}
	rec := apiRequest(server, token, "GET", "/api/v1/groups/"+group.ID+"/usage?hours=24", "")
	if rec.Code != http.StatusOK { t.Fatalf("usage status=%d body=%s", rec.Code, rec.Body.String()) }
	body := rec.Body.String()
	for _, expected := range []string{firstID, secondID, "upstream_connect", "\"attempts\":2", "\"connected\":1", "\"failed\":1"} {
		if !strings.Contains(body, expected) { t.Fatalf("usage response missing %q: %s", expected, body) }
	}
	for _, secret := range []string{"secret-one", "secret-two", "usage-one", "usage-two"} {
		if strings.Contains(body, secret) { t.Fatalf("usage response leaked secret/username %q", secret) }
	}
	bad := apiRequest(server, token, "GET", "/api/v1/groups/"+group.ID+"/usage?hours=721", "")
	if bad.Code != http.StatusBadRequest { t.Fatalf("invalid window status=%d want=%d", bad.Code, http.StatusBadRequest) }
}


func TestSuccessfulMutationsCreateSecretSafeAuditEvents(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "audit-target", "")
	if err != nil { t.Fatal(err) }
	rec := apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies", `{"uri":"socks5://audit-user:audit-password@127.0.0.41:1080"}`)
	if rec.Code != http.StatusCreated { t.Fatalf("proxy create status=%d body=%s", rec.Code, rec.Body.String()) }
	audit := apiRequest(server, token, "GET", "/api/v1/audit?limit=20", "")
	if audit.Code != http.StatusOK { t.Fatalf("audit status=%d body=%s", audit.Code, audit.Body.String()) }
	body := audit.Body.String()
	for _, expected := range []string{"admin_api_token", "POST", "api_resource", group.ID, "http_status"} {
		if !strings.Contains(body, expected) { t.Fatalf("audit missing %q: %s", expected, body) }
	}
	for _, secret := range []string{"audit-password", "audit-user", "socks5://"} {
		if strings.Contains(body, secret) { t.Fatalf("audit leaked request secret %q", secret) }
	}
	invalid := apiRequest(server, token, "GET", "/api/v1/audit?limit=501", "")
	if invalid.Code != http.StatusBadRequest { t.Fatalf("invalid limit status=%d want=%d", invalid.Code, http.StatusBadRequest) }
}

func TestGatewayControlEndpointsRequireAuthAndControlState(t *testing.T) {
	server,token:=testServer(t)
	gateway:=&socks5.Server{}
	server.SetGatewayControl(gateway)
	unauthorized:=apiRequest(server,"","POST","/api/v1/gateway/pause","")
	if unauthorized.Code!=http.StatusUnauthorized { t.Fatalf("unauthorized status=%d",unauthorized.Code) }
	status:=apiRequest(server,token,"GET","/api/v1/gateway/status","")
	if status.Code!=http.StatusOK || !strings.Contains(status.Body.String(),"\"active_connections\":0") { t.Fatalf("status=%d body=%s",status.Code,status.Body.String()) }
	pause:=apiRequest(server,token,"POST","/api/v1/gateway/pause","")
	if pause.Code!=http.StatusOK || !strings.Contains(pause.Body.String(),"\"paused\":true") { t.Fatalf("pause=%d body=%s",pause.Code,pause.Body.String()) }
	resume:=apiRequest(server,token,"POST","/api/v1/gateway/resume","")
	if resume.Code!=http.StatusOK || !strings.Contains(resume.Body.String(),"\"paused\":false") { t.Fatalf("resume=%d body=%s",resume.Code,resume.Body.String()) }
	bad:=apiRequest(server,token,"POST","/api/v1/gateway/drain",`{"timeout_seconds":301}`)
	if bad.Code!=http.StatusBadRequest { t.Fatalf("bad drain timeout status=%d",bad.Code) }
}


func TestDiagnosticBundleIsAuthenticatedAndRedactsSecrets(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "diagnostic-group", "support snapshot")
	if err != nil { t.Fatal(err) }
	if _, err := server.store.CreateCredential(context.Background(), group.ID, "private-inbound-user", "sensitive-password-hash", "client"); err != nil { t.Fatal(err) }
	proxy, err := storage.ParseProxyRecord("socks5://upstream-user:upstream-secret@127.0.0.1:1080", group.ID)
	if err != nil { t.Fatal(err) }
	if _, err := server.store.CreateProxy(context.Background(), proxy); err != nil { t.Fatal(err) }

	unauthorized := apiRequest(server, "", "GET", "/api/v1/diagnostics", "")
	if unauthorized.Code != http.StatusUnauthorized { t.Fatalf("unauthorized status=%d", unauthorized.Code) }

	rec := apiRequest(server, token, "GET", "/api/v1/diagnostics", "")
	if rec.Code != http.StatusOK { t.Fatalf("diagnostic status=%d body=%s", rec.Code, rec.Body.String()) }
	body := rec.Body.String()
	for _, secret := range []string{"upstream-secret", "upstream-user", "private-inbound-user", "sensitive-password-hash", token} {
		if strings.Contains(body, secret) { t.Fatalf("diagnostic bundle leaked %q", secret) }
	}
	for _, expected := range []string{"diagnostic-group", "127.0.0.1", "redactions", "go_version", "health_counts"} {
		if !strings.Contains(body, expected) { t.Fatalf("diagnostic bundle missing %q: %s", expected, body) }
	}
}


func TestEmbeddedDashboardIsPublicShellWithSecurityHeaders(t *testing.T) {
	server, _ := testServer(t)
	rec := apiRequest(server, "", "GET", "/", "")
	if rec.Code != http.StatusOK { t.Fatalf("dashboard status=%d body=%s", rec.Code, rec.Body.String()) }
	if !strings.Contains(rec.Body.String(), "Proxy Rotation Manager") { t.Fatal("dashboard title missing") }
	for header, want := range map[string]string{
		"Content-Security-Policy":"default-src 'self'",
		"X-Frame-Options":"DENY",
		"X-Content-Type-Options":"nosniff",
		"Cache-Control":"no-store",
		"Permissions-Policy":"camera=()",
	} {
		if got := rec.Header().Get(header); !strings.Contains(got, want) { t.Fatalf("%s=%q want substring %q", header, got, want) }
	}
}


func TestGatewayTunnelInventoryRequiresAuthentication(t *testing.T) {
	server, token := testServer(t)
	gateway := &socks5.Server{}
	server.SetGatewayControl(gateway)
	unauthorized := apiRequest(server, "", "GET", "/api/v1/gateway/tunnels", "")
	if unauthorized.Code != http.StatusUnauthorized { t.Fatalf("unauthorized status=%d", unauthorized.Code) }
	rec := apiRequest(server, token, "GET", "/api/v1/gateway/tunnels", "")
	if rec.Code != http.StatusOK { t.Fatalf("inventory status=%d body=%s", rec.Code, rec.Body.String()) }
	if !strings.Contains(rec.Body.String(), `"count":0`) || !strings.Contains(rec.Body.String(), `"tunnels":[]`) {
		t.Fatalf("unexpected empty inventory: %s", rec.Body.String())
	}
}


func TestProxyImportUpdateExistingIsOptInAndPreservesSettings(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "import-update", "")
	if err != nil { t.Fatal(err) }
	record, err := storage.ParseProxyRecord("socks5://old-user:old-password@127.0.0.20:1080", group.ID)
	if err != nil { t.Fatal(err) }
	record.Weight = 9
	record.MaxConnections = 7
	proxyID, err := server.store.CreateProxy(context.Background(), record)
	if err != nil { t.Fatal(err) }

	// Default mode remains non-destructive and marks the existing endpoint as skipped.
	plain := apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import/preview",
		`{"lines":["socks5://new-user:new-password@127.0.0.20:1080"]}`)
	if plain.Code != http.StatusOK || !strings.Contains(plain.Body.String(), `"duplicates":1`) {
		t.Fatalf("default preview should skip existing endpoint: %d %s", plain.Code, plain.Body.String())
	}

	preview := apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import/preview",
		`{"update_existing":true,"lines":["socks5://new-user:new-password@127.0.0.20:1080"]}`)
	if preview.Code != http.StatusOK { t.Fatalf("update preview status=%d body=%s", preview.Code, preview.Body.String()) }
	if strings.Contains(preview.Body.String(), "new-password") { t.Fatal("preview leaked upstream password") }
	var result struct { Token string `json:"preview_token"`; Updated int `json:"updated"`; Rows []proxyImportRow `json:"rows"` }
	if err := json.Unmarshal(preview.Body.Bytes(), &result); err != nil { t.Fatal(err) }
	if result.Token == "" || result.Updated != 1 || len(result.Rows) != 1 || result.Rows[0].ProxyID != proxyID || result.Rows[0].Action != "update" {
		t.Fatalf("unexpected update preview: %+v", result)
	}
	body, _ := json.Marshal(map[string]string{"preview_token":result.Token})
	commit := apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import", string(body))
	if commit.Code != http.StatusCreated || !strings.Contains(commit.Body.String(), `"updated":1`) {
		t.Fatalf("update commit status=%d body=%s", commit.Code, commit.Body.String())
	}
	proxy, err := server.store.GetProxyForProbe(context.Background(), proxyID)
	if err != nil { t.Fatal(err) }
	if proxy.Username != "new-user" || proxy.Password != "new-password" { t.Fatalf("upstream credentials not replaced: %+v", proxy) }
	summaries, err := server.store.ListGroupProxiesSummary(context.Background(), group.ID)
	if err != nil { t.Fatal(err) }
	if len(summaries) != 1 || summaries[0].Weight != 9 || summaries[0].MaxConnections != 7 {
		t.Fatalf("operational settings were not preserved: %+v", summaries)
	}
}


func TestProxyImportUpdateRejectsStaleAndAmbiguousMatches(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "import-update-guards", "")
	if err != nil { t.Fatal(err) }
	first, err := storage.ParseProxyRecord("http://first:old@127.0.0.30:8080", group.ID)
	if err != nil { t.Fatal(err) }
	firstID, err := server.store.CreateProxy(context.Background(), first)
	if err != nil { t.Fatal(err) }

	preview := apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import/preview",
		`{"update_existing":true,"lines":["http://replacement:new-secret@127.0.0.30:8080"]}`)
	var result struct { Token string `json:"preview_token"` }
	if err := json.Unmarshal(preview.Body.Bytes(), &result); err != nil { t.Fatal(err) }
	if result.Token == "" { t.Fatalf("missing preview token: %s", preview.Body.String()) }

	// An operator edits the existing endpoint after preview. The old plan must not overwrite it.
	patch := apiRequest(server, token, "PATCH", "/api/v1/proxies/"+firstID,
		`{"uri":"http://first:intervening@127.0.0.30:8080"}`)
	if patch.Code != http.StatusOK { t.Fatalf("intervening patch status=%d body=%s", patch.Code, patch.Body.String()) }
	body, _ := json.Marshal(map[string]string{"preview_token":result.Token})
	commit := apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import", string(body))
	if commit.Code != http.StatusConflict { t.Fatalf("stale update status=%d want=%d body=%s", commit.Code, http.StatusConflict, commit.Body.String()) }
	current, err := server.store.GetProxyForProbe(context.Background(), firstID)
	if err != nil { t.Fatal(err) }
	if current.Username != "first" || current.Password != "intervening" {
		t.Fatalf("stale import overwrote concurrent operator edit: %+v", current)
	}

	// Multiple existing rows with the same endpoint but different credentials are ambiguous.
	second, err := storage.ParseProxyRecord("http://second:old@127.0.0.30:8080", group.ID)
	if err != nil { t.Fatal(err) }
	if _, err := server.store.CreateProxy(context.Background(), second); err != nil { t.Fatal(err) }
	ambiguous := apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import/preview",
		`{"update_existing":true,"lines":["http://replacement:new-secret@127.0.0.30:8080"]}`)
	if ambiguous.Code != http.StatusOK || !strings.Contains(ambiguous.Body.String(), "ambiguous existing endpoint") || strings.Contains(ambiguous.Body.String(), "preview_token") {
		t.Fatalf("ambiguous match should be rejected without a commit token: %d %s", ambiguous.Code, ambiguous.Body.String())
	}
}


func TestGroupUsageReportsLatencyPercentilesAndRetryAttribution(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "latency-usage", "")
	if err != nil { t.Fatal(err) }
	record, err := storage.ParseProxyRecord("socks5://latency-user:latency-secret@127.0.0.51:1080", group.ID)
	if err != nil { t.Fatal(err) }
	proxyID, err := server.store.CreateProxy(context.Background(), record)
	if err != nil { t.Fatal(err) }
	for _, event := range []struct{ result, category string; duration time.Duration; attempt int }{
		{"failed", "upstream_timeout", 120*time.Millisecond, 1},
		{"connected", "", 50*time.Millisecond, 2},
		{"connected", "", 80*time.Millisecond, 1},
	} {
		if err := server.store.RecordSelectionDetailed(context.Background(), group.ID, proxyID, "chain-test-001", event.result, event.category, event.duration, event.attempt); err != nil { t.Fatal(err) }
	}
	rec := apiRequest(server, token, "GET", "/api/v1/groups/"+group.ID+"/usage?hours=24", "")
	if rec.Code != http.StatusOK { t.Fatalf("usage status=%d body=%s", rec.Code, rec.Body.String()) }
	body := rec.Body.String()
	for _, expected := range []string{
		`"latency_samples":3`, `"average_latency_ms":83.33333333333333`,
		`"p50_latency_ms":80`, `"p95_latency_ms":120`,
		`"retry_attempts":1`, `"attempt_number":2`, `"duration_ms":50`, `"failover_chains":1`, `"recovered_failover_chains":1`, `"attempt_chain_id":"chain-test-001"`,
		"upstream_timeout",
	} {
		if !strings.Contains(body, expected) { t.Fatalf("usage response missing %q: %s", expected, body) }
	}
	for _, secret := range []string{"latency-secret", "latency-user"} {
		if strings.Contains(body, secret) { t.Fatalf("usage response leaked %q", secret) }
	}
}
