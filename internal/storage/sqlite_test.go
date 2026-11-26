package storage

import (
	"context"
	"testing"
)

func TestOpenCreatesVersionedSchema(t *testing.T) {
	store, err := Open(context.Background(), ":memory:")
	if err != nil { t.Fatal(err) }
	defer store.Close()

	var version int
	if err := store.DB().QueryRow("SELECT MAX(version) FROM schema_migrations").Scan(&version); err != nil { t.Fatal(err) }
	if version != schemaVersion { t.Fatalf("schema version=%d want=%d",version,schemaVersion) }

	var count int
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('groups','inbound_credentials','upstream_proxies','proxy_health','proxy_selection_events','audit_events')").Scan(&count); err != nil { t.Fatal(err) }
	if count != 6 { t.Fatalf("created %d core tables, want 6",count) }
}

func TestMigrationIsIdempotent(t *testing.T) {
	store, err := Open(context.Background(), ":memory:")
	if err != nil { t.Fatal(err) }
	defer store.Close()
	if err := store.Migrate(context.Background()); err != nil { t.Fatal(err) }
	var count int
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&count); err != nil { t.Fatal(err) }
	if count != 1 { t.Fatalf("migration count=%d want=1",count) }
}
