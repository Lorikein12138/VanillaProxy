package database

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/testpg"
)

func TestClientBandwidthExplicitTotalMigration(t *testing.T) {
	cleanup, err := testpg.IsolatePackage("bandwidth_explicit_total")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	path := filepath.Join(t.TempDir(), "bandwidth.db")
	if err := InitDB(path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = CloseDB() })
	if err := GetDB().Exec("ALTER TABLE client_bandwidth DROP COLUMN explicit_total").Error; err != nil {
		t.Fatal(err)
	}
	if err := GetDB().Exec("INSERT INTO client_bandwidth (client_id, total_bits_per_second, node_bits_per_second) VALUES (1, 0, '{}'), (2, 30000000, '{}')").Error; err != nil {
		t.Fatal(err)
	}
	if err := InitDB(path); err != nil {
		t.Fatal(err)
	}
	assertStored := func(explicit bool) {
		t.Helper()
		var rows []model.ClientBandwidth
		if err := GetDB().Order("client_id").Find(&rows).Error; err != nil {
			t.Fatal(err)
		}
		if len(rows) != 2 || rows[0].ExplicitTotal != explicit || rows[0].TotalBitsPerSecond != 0 ||
			rows[1].ExplicitTotal || rows[1].TotalBitsPerSecond != 30_000_000 {
			t.Fatalf("migrated rows = %+v, want historical zero and positive cap", rows)
		}
	}
	assertStored(false)
	if err := GetDB().Model(&model.ClientBandwidth{}).Where("client_id = ?", 1).Update("explicit_total", true).Error; err != nil {
		t.Fatal(err)
	}
	if err := InitDB(path); err != nil {
		t.Fatal(err)
	}
	assertStored(true)
}
