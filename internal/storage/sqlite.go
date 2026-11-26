package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/henrick-knorr/proxies-rotation-manager/internal/security"
	_ "modernc.org/sqlite"
)

const schemaVersion = 3

type Store struct {
	db *sql.DB
	secretBox *security.SecretBox
}

func Open(ctx context.Context, databasePath string) (*Store, error) {
	if strings.TrimSpace(databasePath) == "" { return nil, errors.New("database path is required") }
	dsn := databasePath
	if databasePath != ":memory:" && !strings.HasPrefix(databasePath, "file:") {
		absolute, err := filepath.Abs(databasePath)
		if err != nil { return nil, fmt.Errorf("resolve database path: %w", err) }
		dsn = (&url.URL{Scheme:"file", Path:absolute}).String()
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil { return nil, fmt.Errorf("open SQLite database: %w", err) }
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	store := &Store{db:db}
	if err := store.configure(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := store.Migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) configure(ctx context.Context) error {
	for _, statement := range []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = NORMAL",
	} {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("configure SQLite (%s): %w", statement, err)
		}
	}
	return nil
}

func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) Close() error {
	if s == nil || s.db == nil { return nil }
	return s.db.Close()
}

func (s *Store) Migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return fmt.Errorf("begin schema migration: %w", err) }
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`); err != nil { return fmt.Errorf("create migration table: %w", err) }

	var current int
	err = tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&current)
	if err != nil { return fmt.Errorf("read schema version: %w", err) }
	if current > schemaVersion { return fmt.Errorf("database schema version %d is newer than this binary supports (%d)", current, schemaVersion) }
	if current == schemaVersion { return tx.Commit() }

	if current < 1 {
		for _, statement := range strings.Split(schemaV1, ";") {
			statement = strings.TrimSpace(statement)
			if statement == "" { continue }
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("apply schema migration v1: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations(version, applied_at) VALUES(1, ?)", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("record schema migration v1: %w", err)
		}
		current = 1
	}
	if current < 2 {
		for _, statement := range []string{
			"ALTER TABLE proxy_selection_events ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0",
			"ALTER TABLE proxy_selection_events ADD COLUMN attempt_number INTEGER NOT NULL DEFAULT 1",
		} {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("apply schema migration v2 (%s): %w", statement, err)
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations(version, applied_at) VALUES(2, ?)", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("record schema migration v2: %w", err)
		}
	}
	if current < 3 {
		if _, err := tx.ExecContext(ctx, "ALTER TABLE proxy_selection_events ADD COLUMN attempt_chain_id TEXT NOT NULL DEFAULT ''"); err != nil {
			return fmt.Errorf("apply schema migration v3: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations(version, applied_at) VALUES(3, ?)", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("record schema migration v3: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, "PRAGMA user_version = 3"); err != nil {
		return fmt.Errorf("set SQLite user version: %w", err)
	}
	if err := tx.Commit(); err != nil { return fmt.Errorf("commit schema migration: %w", err) }
	return nil
}

const schemaV1 = `
CREATE TABLE groups (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
	rotation_strategy TEXT NOT NULL DEFAULT 'round_robin',
	sticky_ttl_seconds INTEGER NOT NULL DEFAULT 600,
	least_used_window_seconds INTEGER NOT NULL DEFAULT 900,
	max_connections INTEGER NOT NULL DEFAULT 0,
	connect_timeout_seconds INTEGER NOT NULL DEFAULT 10,
	max_attempts INTEGER NOT NULL DEFAULT 3,
	health_interval_seconds INTEGER NOT NULL DEFAULT 60,
	health_timeout_seconds INTEGER NOT NULL DEFAULT 5,
	failure_threshold INTEGER NOT NULL DEFAULT 3,
	recovery_cooldown_seconds INTEGER NOT NULL DEFAULT 60,
	recovery_successes INTEGER NOT NULL DEFAULT 2,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX groups_enabled_idx ON groups(enabled);

CREATE TABLE inbound_credentials (
	id TEXT PRIMARY KEY,
	group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	label TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
	expires_at TEXT,
	created_at TEXT NOT NULL,
	last_used_at TEXT
);
CREATE INDEX inbound_credentials_group_idx ON inbound_credentials(group_id, enabled);
CREATE INDEX inbound_credentials_username_idx ON inbound_credentials(username);

CREATE TABLE upstream_proxies (
	id TEXT PRIMARY KEY,
	group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
	protocol TEXT NOT NULL CHECK(protocol IN ('socks5','http','https')),
	host TEXT NOT NULL,
	port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
	auth_username TEXT NOT NULL DEFAULT '',
	auth_password_ciphertext BLOB,
	enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
	weight INTEGER NOT NULL DEFAULT 1 CHECK(weight BETWEEN 0 AND 1000000),
	max_connections INTEGER NOT NULL DEFAULT 0 CHECK(max_connections >= 0),
	tags_json TEXT NOT NULL DEFAULT '[]',
	provider TEXT NOT NULL DEFAULT '',
	region TEXT NOT NULL DEFAULT '',
	notes TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(group_id, protocol, host, port, auth_username)
);
CREATE INDEX upstream_proxies_group_idx ON upstream_proxies(group_id, enabled);
CREATE INDEX upstream_proxies_endpoint_idx ON upstream_proxies(protocol, host, port);

CREATE TABLE proxy_health (
	proxy_id TEXT PRIMARY KEY REFERENCES upstream_proxies(id) ON DELETE CASCADE,
	state TEXT NOT NULL DEFAULT 'unknown',
	consecutive_failures INTEGER NOT NULL DEFAULT 0,
	consecutive_successes INTEGER NOT NULL DEFAULT 0,
	last_check_at TEXT,
	last_success_at TEXT,
	cooldown_until TEXT,
	failure_category TEXT NOT NULL DEFAULT '',
	diagnostic TEXT NOT NULL DEFAULT ''
);

CREATE TABLE proxy_selection_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
	proxy_id TEXT NOT NULL REFERENCES upstream_proxies(id) ON DELETE CASCADE,
	selected_at TEXT NOT NULL,
	result TEXT NOT NULL,
	failure_category TEXT NOT NULL DEFAULT ''
);
CREATE INDEX proxy_selection_window_idx ON proxy_selection_events(group_id, proxy_id, selected_at);

CREATE TABLE audit_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	actor_id TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL,
	target_type TEXT NOT NULL,
	target_id TEXT NOT NULL,
	occurred_at TEXT NOT NULL,
	summary_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_events_time_idx ON audit_events(occurred_at);
`;
