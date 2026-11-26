package auth

import (
	"context"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/storage"
)

type SQLiteCredentialRepository struct {
	Store *storage.Store
}

func (r SQLiteCredentialRepository) FindCredential(ctx context.Context,username string)(Credential,error) {
	if r.Store==nil{return Credential{},ErrInvalidCredential}
	c,err:=r.Store.CredentialByUsername(ctx,username)
	if err!=nil{return Credential{},err}
	return Credential{
		ID:c.ID,GroupID:c.GroupID,Username:c.Username,PasswordHash:c.PasswordHash,
		Enabled:c.Enabled,GroupEnabled:c.GroupEnabled,ExpiresAt:c.ExpiresAt,
	},nil
}

func (r SQLiteCredentialRepository) MarkCredentialUsed(ctx context.Context,id string)error {
	if r.Store==nil{return ErrInvalidCredential}
	return r.Store.MarkCredentialUsed(ctx,id)
}
