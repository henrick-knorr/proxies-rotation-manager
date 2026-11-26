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
	if count != 3 { t.Fatalf("migration count=%d want=3",count) }
	var durationColumn, attemptColumn, chainColumn int
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM pragma_table_info('proxy_selection_events') WHERE name='duration_ms'").Scan(&durationColumn); err != nil { t.Fatal(err) }
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM pragma_table_info('proxy_selection_events') WHERE name='attempt_number'").Scan(&attemptColumn); err != nil { t.Fatal(err) }
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM pragma_table_info('proxy_selection_events') WHERE name='attempt_chain_id'").Scan(&chainColumn); err != nil { t.Fatal(err) }
	if durationColumn != 1 || attemptColumn != 1 || chainColumn != 1 { t.Fatalf("latency columns missing: duration=%d attempt=%d chain=%d", durationColumn, attemptColumn, chainColumn) }
}


func TestMigrationUpgradesVersionOneDatabase(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, ":memory:")
	if err != nil { t.Fatal(err) }
	defer store.Close()
	group, err := store.CreateGroup(ctx, "legacy-migration", "")
	if err != nil { t.Fatal(err) }
	proxyID, err := store.CreateProxy(ctx, ProxyRecord{GroupID:group.ID,Protocol:"http",Host:"127.0.0.90",Port:8080,Enabled:true,Weight:1})
	if err != nil { t.Fatal(err) }
	if err := store.RecordSelection(ctx, group.ID, proxyID, "failed", "upstream_connect"); err != nil { t.Fatal(err) }
	if _, err := store.DB().Exec("ALTER TABLE proxy_selection_events DROP COLUMN duration_ms"); err != nil { t.Fatal(err) }
	if _, err := store.DB().Exec("ALTER TABLE proxy_selection_events DROP COLUMN attempt_number"); err != nil { t.Fatal(err) }
	if _, err := store.DB().Exec("ALTER TABLE proxy_selection_events DROP COLUMN attempt_chain_id"); err != nil { t.Fatal(err) }
	if _, err := store.DB().Exec("DELETE FROM schema_migrations WHERE version>1"); err != nil { t.Fatal(err) }
	if err := store.Migrate(ctx); err != nil { t.Fatalf("upgrade v1 to v3: %v", err) }
	var version int
	if err := store.DB().QueryRow("SELECT MAX(version) FROM schema_migrations").Scan(&version); err != nil { t.Fatal(err) }
	if version != 3 { t.Fatalf("version=%d want=3", version) }
	var eventCount int
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM proxy_selection_events WHERE group_id=? AND proxy_id=? AND result='failed'", group.ID, proxyID).Scan(&eventCount); err != nil { t.Fatal(err) }
	if eventCount != 1 { t.Fatalf("legacy selection event count=%d want=1", eventCount) }
}
