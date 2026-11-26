package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/upstream"
)

// ProxyImportUpdate replaces only endpoint identity and credentials for an
// existing proxy. Operational settings and provider metadata are preserved.
type ProxyImportUpdate struct {
	ID string
	ExpectedProtocol string
	ExpectedHost string
	ExpectedPort uint16
	ExpectedUsername string
	ExpectedUpdatedAt time.Time
	Record ProxyRecord
}

// ApplyProxyImport commits creates and explicit updates in one transaction.
// Updates are guarded by the identity observed during preview, preventing a
// stale preview from overwriting a proxy that an operator changed meanwhile.
func (s *Store) ApplyProxyImport(ctx context.Context, groupID string, creates []ProxyRecord, updates []ProxyImportUpdate) ([]string, []string, error) {
	if groupID == "" || len(creates)+len(updates) == 0 || len(creates)+len(updates) > 500 {
		return nil, nil, errors.New("proxy import must contain between 1 and 500 operations")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return nil, nil, err }
	defer tx.Rollback()

	var enabled int
	if err := tx.QueryRowContext(ctx, "SELECT enabled FROM groups WHERE id=?", groupID).Scan(&enabled); err != nil { return nil, nil, err }
	if enabled != 1 { return nil, nil, errors.New("cannot import into a disabled group") }

	createdIDs := make([]string, 0, len(creates))
	updatedIDs := make([]string, 0, len(updates))
	seen := make(map[string]bool, len(creates)+len(updates))
	now := time.Now().UTC().Format(time.RFC3339Nano)

	encrypt := func(password string) ([]byte, error) {
		if password == "" { return nil, nil }
		if s.secretBox == nil { return nil, errors.New("secret encryption is not configured") }
		return s.secretBox.Encrypt([]byte(password))
	}
	validate := func(p ProxyRecord) error {
		if p.GroupID != groupID || p.Host == "" || p.Port == 0 { return errors.New("invalid proxy import record") }
		if strings.ContainsAny(p.Host, "\x00\r\n\t /") { return errors.New("proxy host contains invalid characters") }
		p.Protocol = strings.ToLower(p.Protocol)
		if p.Protocol != "socks5" && p.Protocol != "http" && p.Protocol != "https" { return upstream.ErrUnsupportedScheme }
		if p.Weight < 0 || p.Weight > 1000000 || p.MaxConnections < 0 || p.MaxConnections > 1000000 { return errors.New("proxy limits are outside allowed range") }
		return nil
	}

	for _, p := range creates {
		if err := validate(p); err != nil { return nil, nil, err }
		key := strings.ToLower(p.Protocol)+"|"+strings.ToLower(p.Host)+"|"+fmt.Sprint(p.Port)
		if seen[key] { return nil, nil, errors.New("duplicate endpoint in import batch") }
		seen[key] = true
		var existing int
		err := tx.QueryRowContext(ctx, "SELECT 1 FROM upstream_proxies WHERE group_id=? AND protocol=? AND lower(host)=lower(?) AND port=?", groupID, strings.ToLower(p.Protocol), p.Host, int(p.Port)).Scan(&existing)
		if err == nil { return nil, nil, errors.New("proxy endpoint already exists in group") }
		if !errors.Is(err, sql.ErrNoRows) { return nil, nil, err }
		encrypted, err := encrypt(p.Password)
		if err != nil { return nil, nil, err }
		if p.TagsJSON == "" { p.TagsJSON = "[]" }
		id, err := newID()
		if err != nil { return nil, nil, err }
		_, err = tx.ExecContext(ctx, "INSERT INTO upstream_proxies(id,group_id,protocol,host,port,auth_username,auth_password_ciphertext,enabled,weight,max_connections,tags_json,provider,region,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
			id, groupID, strings.ToLower(p.Protocol), p.Host, int(p.Port), p.Username, encrypted, boolInt(p.Enabled), p.Weight, p.MaxConnections, p.TagsJSON, p.Provider, p.Region, p.Notes, now, now)
		if err != nil { return nil, nil, fmt.Errorf("insert imported proxy: %w", err) }
		if _, err = tx.ExecContext(ctx, "INSERT INTO proxy_health(proxy_id,state) VALUES(?, 'unknown')", id); err != nil { return nil, nil, err }
		createdIDs = append(createdIDs, id)
	}

	for _, item := range updates {
		p := item.Record
		if err := validate(p); err != nil { return nil, nil, err }
		key := strings.ToLower(p.Protocol)+"|"+strings.ToLower(p.Host)+"|"+fmt.Sprint(p.Port)
		if seen[key] { return nil, nil, errors.New("duplicate endpoint in import batch") }
		seen[key] = true
		var currentProtocol, currentHost, currentUsername, currentUpdated string
		var currentPort int
		err := tx.QueryRowContext(ctx, "SELECT protocol,host,port,auth_username,updated_at FROM upstream_proxies WHERE id=? AND group_id=?", item.ID, groupID).Scan(&currentProtocol, &currentHost, &currentPort, &currentUsername, &currentUpdated)
		if err != nil { return nil, nil, err }
		parsedUpdated, parseErr := time.Parse(time.RFC3339Nano, currentUpdated)
		if parseErr != nil { return nil, nil, parseErr }
		if !strings.EqualFold(currentProtocol, item.ExpectedProtocol) || !strings.EqualFold(currentHost, item.ExpectedHost) || currentPort != int(item.ExpectedPort) || currentUsername != item.ExpectedUsername || !parsedUpdated.Equal(item.ExpectedUpdatedAt) {
			return nil, nil, errors.New("existing proxy changed after import preview")
		}
		var collision int
		err = tx.QueryRowContext(ctx, "SELECT 1 FROM upstream_proxies WHERE group_id=? AND protocol=? AND lower(host)=lower(?) AND port=? AND id<>?", groupID, strings.ToLower(p.Protocol), p.Host, int(p.Port), item.ID).Scan(&collision)
		if err == nil { return nil, nil, errors.New("updated endpoint conflicts with another proxy") }
		if !errors.Is(err, sql.ErrNoRows) { return nil, nil, err }
		encrypted, err := encrypt(p.Password)
		if err != nil { return nil, nil, err }
		_, err = tx.ExecContext(ctx, "UPDATE upstream_proxies SET protocol=?,host=?,port=?,auth_username=?,auth_password_ciphertext=?,updated_at=? WHERE id=? AND group_id=?",
			strings.ToLower(p.Protocol), p.Host, int(p.Port), p.Username, encrypted, now, item.ID, groupID)
		if err != nil { return nil, nil, err }
		if _, err = tx.ExecContext(ctx, "UPDATE proxy_health SET state='unknown',consecutive_failures=0,consecutive_successes=0,cooldown_until=NULL,failure_category='',diagnostic='' WHERE proxy_id=?", item.ID); err != nil { return nil, nil, err }
		updatedIDs = append(updatedIDs, item.ID)
	}
	if err := tx.Commit(); err != nil { return nil, nil, err }
	return createdIDs, updatedIDs, nil
}
