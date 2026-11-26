package auth

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/security"
)

type Credential struct {
	ID string
	GroupID string
	Username string
	PasswordHash string
	Enabled bool
	GroupEnabled bool
	ExpiresAt *time.Time
}

type CredentialRepository interface {
	FindCredential(ctx context.Context, username string) (Credential,error)
	MarkCredentialUsed(ctx context.Context, credentialID string) error
}

type Authenticator struct {
	Repository CredentialRepository
	MaxConcurrentVerifications int
	initOnce sync.Once
	verifySlots chan struct{}
}

func (a *Authenticator) acquireVerificationSlot(ctx context.Context)error {
	a.initOnce.Do(func(){
		limit:=a.MaxConcurrentVerifications
		if limit<=0{limit=4}
		a.verifySlots=make(chan struct{},limit)
	})
	select{
	case a.verifySlots<-struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

var ErrInvalidCredential = errors.New("invalid or disabled gateway credential")

func (a *Authenticator) Authenticate(ctx context.Context,username,password string)(string,error) {
	if a==nil||a.Repository==nil{return "",errors.New("credential repository is not configured")}
	credential,err:=a.Repository.FindCredential(ctx,username)
	if err!=nil{
		if errors.Is(err,sql.ErrNoRows){return "",ErrInvalidCredential}
		return "",err
	}
	if !credential.Enabled||!credential.GroupEnabled||credential.GroupID==""{return "",ErrInvalidCredential}
	if credential.ExpiresAt!=nil&&!time.Now().Before(*credential.ExpiresAt){return "",ErrInvalidCredential}
	if err:=a.acquireVerificationSlot(ctx);err!=nil{return "",err}
	valid:=security.VerifyPassword(credential.PasswordHash,password)
	<-a.verifySlots
	if !valid{return "",ErrInvalidCredential}
	_ = a.Repository.MarkCredentialUsed(ctx,credential.ID)
	return credential.GroupID,nil
}
