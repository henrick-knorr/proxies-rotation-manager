package storage

import (
	"context"
	"testing"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/security"
)

func TestGroupCredentialAndProxyPersistence(t *testing.T) {
	ctx:=context.Background()
	store,err:=Open(ctx,":memory:")
	if err!=nil{t.Fatal(err)}
	defer store.Close()

	key,err:=security.GenerateEncryptionKey()
	if err!=nil{t.Fatal(err)}
	box,err:=security.NewSecretBox(key)
	if err!=nil{t.Fatal(err)}
	store.SetSecretBox(box)

	group,err:=store.CreateGroup(ctx,"isolated-a","test group")
	if err!=nil{t.Fatal(err)}
	if !group.Enabled||group.RotationStrategy!="round_robin"{t.Fatalf("unexpected group defaults: %#v",group)}

	hash,err:=security.HashPassword("gateway-password-123")
	if err!=nil{t.Fatal(err)}
	credential,err:=store.CreateCredential(ctx,group.ID,"client-a",hash,"integration test")
	if err!=nil{t.Fatal(err)}
	if credential.GroupID!=group.ID||!credential.Enabled||!credential.GroupEnabled{t.Fatalf("unexpected credential: %#v",credential)}

	proxyID,err:=store.CreateProxy(ctx,ProxyRecord{
		GroupID:group.ID,Protocol:"socks5",Host:"127.0.0.1",Port:1080,
		Username:"upstream-user",Password:"upstream-secret",Enabled:true,Weight:4,
	})
	if err!=nil{t.Fatal(err)}
	if _,err:=store.DB().ExecContext(ctx,"UPDATE proxy_health SET state='healthy' WHERE proxy_id=?",proxyID);err!=nil{t.Fatal(err)}
	proxies,err:=store.ListGroupProxies(ctx,group.ID,15*time.Minute)
	if err!=nil{t.Fatal(err)}
	if len(proxies)!=1{t.Fatalf("proxy count=%d want=1",len(proxies))}
	if proxies[0].GroupID!=group.ID||proxies[0].Password!="upstream-secret"||proxies[0].Weight!=4||!proxies[0].Healthy{
		t.Fatalf("proxy data mismatch: %#v",proxies[0])
	}
}

func TestCredentialCannotBeCreatedForMissingGroup(t *testing.T) {
	store,err:=Open(context.Background(),":memory:")
	if err!=nil{t.Fatal(err)}
	defer store.Close()
	if _,err:=store.CreateCredential(context.Background(),"missing","user","argon-hash","");err==nil{
		t.Fatal("credential creation for missing group should fail")
	}
}


func TestValidateSecretsFailsWithWrongEncryptionKey(t *testing.T) {
	ctx:=context.Background()
	store,err:=Open(ctx,":memory:")
	if err!=nil{t.Fatal(err)}
	defer store.Close()
	key1,_:=security.GenerateEncryptionKey()
	box1,_:=security.NewSecretBox(key1)
	store.SetSecretBox(box1)
	group,err:=store.CreateGroup(ctx,"secret-group","")
	if err!=nil{t.Fatal(err)}
	_,err=store.CreateProxy(ctx,ProxyRecord{GroupID:group.ID,Protocol:"http",Host:"proxy.example.net",Port:8080,Username:"u",Password:"p",Enabled:true,Weight:1})
	if err!=nil{t.Fatal(err)}
	key2,_:=security.GenerateEncryptionKey()
	box2,_:=security.NewSecretBox(key2)
	store.SetSecretBox(box2)
	if err:=store.ValidateSecrets(ctx);err==nil{t.Fatal("wrong encryption key accepted")}
}


func TestGetProxyForProbeLoadsSecretOnlyForInternalDialing(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, ":memory:")
	if err != nil { t.Fatal(err) }
	defer store.Close()
	key, err := security.GenerateEncryptionKey()
	if err != nil { t.Fatal(err) }
	box, err := security.NewSecretBox(key)
	if err != nil { t.Fatal(err) }
	store.SetSecretBox(box)
	group, err := store.CreateGroup(ctx, "probe-secret", "")
	if err != nil { t.Fatal(err) }
	id, err := store.CreateProxy(ctx, ProxyRecord{
		GroupID:group.ID, Protocol:"https", Host:"proxy.example.test", Port:8443,
		Username:"probe-user", Password:"probe-password", Enabled:false, Weight:2,
	})
	if err != nil { t.Fatal(err) }
	proxy, err := store.GetProxyForProbe(ctx, id)
	if err != nil { t.Fatal(err) }
	if proxy.ID != id || proxy.GroupID != group.ID || proxy.Protocol != "https" ||
		proxy.Host != "proxy.example.test" || proxy.Port != 8443 ||
		proxy.Username != "probe-user" || proxy.Password != "probe-password" {
		t.Fatalf("unexpected probe proxy: %#v", proxy)
	}
	if proxy.Enabled { t.Fatal("disabled proxy should remain disabled in probe metadata") }
}


func TestPruneAuditEventsUsesDefaultAndConfiguredRetention(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, ":memory:")
	if err != nil { t.Fatal(err) }
	defer store.Close()
	now := time.Now().UTC()
	old := now.Add(-100 * 24 * time.Hour).Format(time.RFC3339Nano)
	recent := now.Add(-10 * 24 * time.Hour).Format(time.RFC3339Nano)
	if _, err := store.DB().ExecContext(ctx, "INSERT INTO audit_events(action,target_type,target_id,occurred_at) VALUES('POST','group','old',?),('PATCH','proxy','recent',?)", old, recent); err != nil { t.Fatal(err) }
	// A short retention request is rejected in favor of the 90-day default.
	deleted, err := store.PruneAuditEvents(ctx, 24*time.Hour)
	if err != nil { t.Fatal(err) }
	if deleted != 0 { t.Fatalf("default retention deleted %d events; want 0", deleted) }
	deleted, err = store.PruneAuditEvents(ctx, 30*24*time.Hour)
	if err != nil { t.Fatal(err) }
	if deleted != 1 { t.Fatalf("configured retention deleted %d events; want 1", deleted) }
	var remaining int
	if err := store.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_events").Scan(&remaining); err != nil { t.Fatal(err) }
	if remaining != 1 { t.Fatalf("remaining audit events=%d want=1", remaining) }
}
