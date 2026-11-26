package auth

import (
	"context"
	"database/sql"
	"errors"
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
	if !security.VerifyPassword(credential.PasswordHash,password){return "",ErrInvalidCredential}
	_ = a.Repository.MarkCredentialUsed(ctx,credential.ID)
	return credential.GroupID,nil
}
