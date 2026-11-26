package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/security"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/storage"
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


func TestProxyImportCommitIsAtomic(t *testing.T) {
	server, token := testServer(t)
	group, err := server.store.CreateGroup(context.Background(), "import-commit", "")
	if err != nil { t.Fatal(err) }

	body := `{"lines":["socks5://u1:p1@127.0.0.1:1080","http://u2:p2@127.0.0.2:8080"]}`
	rec := apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import", body)
	if rec.Code != http.StatusCreated { t.Fatalf("import status=%d body=%s", rec.Code, rec.Body.String()) }
	var result struct { Created int `json:"created"` }
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil { t.Fatal(err) }
	if result.Created != 2 { t.Fatalf("created=%d want=2", result.Created) }

	// The first row is new, but the second duplicates an existing row. Neither
	// may be committed when any member of the batch conflicts.
	conflict := `{"lines":["socks5://u3:p3@127.0.0.3:1080","socks5://u1:changed@127.0.0.1:1080"]}`
	rec = apiRequest(server, token, "POST", "/api/v1/groups/"+group.ID+"/proxies/import", conflict)
	if rec.Code != http.StatusConflict { t.Fatalf("conflict status=%d body=%s", rec.Code, rec.Body.String()) }
	proxies, err := server.store.ListGroupProxiesSummary(context.Background(), group.ID)
	if err != nil { t.Fatal(err) }
	if len(proxies) != 2 { t.Fatalf("partial batch persisted: proxy count=%d want=2", len(proxies)) }
}
