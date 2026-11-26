package auth

import (
	"context"
	"testing"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/security"
	"github.com/henrick-knorr/proxies-rotation-manager/internal/storage"
)

func TestAuthenticatorUsesHashedCredentialAndGroupState(t *testing.T) {
	ctx:=context.Background()
	store,err:=storage.Open(ctx,":memory:")
	if err!=nil{t.Fatal(err)}
	defer store.Close()
	group,err:=store.CreateGroup(ctx,"auth-group","")
	if err!=nil{t.Fatal(err)}
	hash,err:=security.HashPassword("secure-gateway-password")
	if err!=nil{t.Fatal(err)}
	credential,err:=store.CreateCredential(ctx,group.ID,"inbound-user",hash,"")
	if err!=nil{t.Fatal(err)}
	authenticator:=&Authenticator{Repository:SQLiteCredentialRepository{Store:store}}

	got,err:=authenticator.Authenticate(ctx,"inbound-user","secure-gateway-password")
	if err!=nil||got!=group.ID{t.Fatalf("valid credential failed: group=%q err=%v",got,err)}
	if _,err:=authenticator.Authenticate(ctx,"inbound-user","wrong-password");err==nil{t.Fatal("wrong password accepted")}
	if err:=store.SetGroupEnabled(ctx,group.ID,false);err!=nil{t.Fatal(err)}
	if _,err:=authenticator.Authenticate(ctx,"inbound-user","secure-gateway-password");err==nil{t.Fatal("disabled group credential accepted")}
	_ = credential
}

func TestUnknownCredentialRejected(t *testing.T) {
	store,err:=storage.Open(context.Background(),":memory:")
	if err!=nil{t.Fatal(err)}
	defer store.Close()
	authenticator:=&Authenticator{Repository:SQLiteCredentialRepository{Store:store}}
	if _,err:=authenticator.Authenticate(context.Background(),"missing","password");err==nil{t.Fatal("unknown credential accepted")}
}
