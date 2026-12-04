package service

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gorm.io/gorm"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthruntime"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestClientBandwidthExplicitTotalPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "explicit-total.db")
	db := initNodeSnapshotDB(t, path)
	record := model.ClientRecord{
		Email: "explicit@example.test", Enable: true, SubID: "explicit-test", UUID: "11111111-2222-4333-8444-555555555555",
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatal(err)
	}
	svc := ClientBandwidthService{}
	ctx := t.Context()
	assertMode := func(want bandwidthruntime.BandwidthTotalMode, rate int64) {
		t.Helper()
		policy, err := svc.ReadClientBandwidth(ctx, record.Id)
		if err != nil || policy.Mode() != want || policy.TotalBitsPerSecond != rate {
			t.Fatalf("single read = %+v, %v", policy, err)
		}
		rows, err := svc.ReadBandwidthInventory(ctx)
		if err != nil || len(rows) != 1 || rows[0].Policy.Mode() != want || rows[0].Policy.TotalBitsPerSecond != rate {
			t.Fatalf("inventory = %+v, %v", rows, err)
		}
		settings, err := svc.Get(ctx, nil, record.Email)
		if err != nil || settings.TotalMode != want || settings.TotalBitsPerSecond != rate {
			t.Fatalf("settings = %+v, %v", settings, err)
		}
	}
	assertMode(bandwidthruntime.BandwidthTotalInherit, 0)
	if err := db.Exec("INSERT INTO client_bandwidth (client_id, total_bits_per_second, node_bits_per_second) VALUES (?, 0, '{}')", record.Id).Error; err != nil {
		t.Fatal(err)
	}
	assertMode(bandwidthruntime.BandwidthTotalInherit, 0)
	unlimited := bandwidthruntime.ClientBandwidthPolicy{
		TotalMode: bandwidthruntime.BandwidthTotalUnlimited, NodeBitsPerSecond: map[string]int64{},
	}
	saved, err := svc.Save(ctx, nil, record.Email, unlimited)
	if err != nil || saved.TotalMode != bandwidthruntime.BandwidthTotalUnlimited {
		t.Fatalf("save settings = %+v, %v", saved, err)
	}
	if err := database.InitDB(path); err != nil {
		t.Fatal(err)
	}
	assertMode(bandwidthruntime.BandwidthTotalUnlimited, 0)
	// Both policies carry zero; an idempotent create may only match the saved mode.
	initial := &clientBandwidthCreation{policy: unlimited}
	if err := initial.matchSavedPolicy(database.GetDB(), record.Id); err != nil {
		t.Fatal(err)
	}
	initial.policy.TotalMode = bandwidthruntime.BandwidthTotalInherit
	if err := initial.matchSavedPolicy(database.GetDB(), record.Id); !errors.Is(err, errInitialClientBandwidthConflict) {
		t.Fatalf("historical zero matched explicit zero: %v", err)
	}
	db = database.GetDB()
	const oldRate int64 = 30_000_000
	// Match the previous version's upsert, which does not know about explicit_total.
	if err := db.Exec(`INSERT INTO client_bandwidth (client_id, total_bits_per_second, node_bits_per_second) VALUES (?, ?, '{}')
		ON CONFLICT (client_id) DO UPDATE SET total_bits_per_second = EXCLUDED.total_bits_per_second,
			node_bits_per_second = EXCLUDED.node_bits_per_second`, record.Id, oldRate).Error; err != nil {
		t.Fatal(err)
	}
	var stored model.ClientBandwidth
	if err := db.First(&stored, "client_id = ?", record.Id).Error; err != nil || !stored.ExplicitTotal {
		t.Fatalf("old-version write did not preserve the flag: %+v, %v", stored, err)
	}
	assertMode(bandwidthruntime.BandwidthTotalLimited, oldRate)
	inbound := mkInbound(t, 52652, model.VLESS, `{"clients":[]}`)
	if err := db.Create(&model.ClientInbound{ClientId: record.Id, InboundId: inbound.Id}).Error; err != nil {
		t.Fatal(err)
	}
	setTestBandwidthAuthorityPeer(t, 0)
	rows, err := svc.ReadBandwidthInventory(ctx)
	if err != nil || len(rows) != 1 || len(rows[0].Attachments["local"].Bindings) != 1 {
		t.Fatalf("inventory after legacy write = %+v, %v", rows, err)
	}
	projection, err := clientBandwidthAuthority.Load().ProjectBandwidthPolicyCapacity(rows)
	if err != nil || len(projection) != 1 {
		t.Fatalf("positive legacy write invalidated the automatic projection: %v", err)
	}
	if err := projection.ValidateTransition(nil); err != nil {
		t.Fatal(err)
	}
	positive := bandwidthruntime.ClientBandwidthPolicy{TotalBitsPerSecond: 30_000_000, NodeBitsPerSecond: map[string]int64{}}
	if _, err := svc.Save(ctx, nil, record.Email, positive); err != nil {
		t.Fatal(err)
	}
	assertMode(bandwidthruntime.BandwidthTotalLimited, positive.TotalBitsPerSecond)
	legacy := bandwidthruntime.ClientBandwidthPolicy{NodeBitsPerSecond: map[string]int64{}}
	if _, err := svc.Save(ctx, nil, record.Email, legacy); err != nil {
		t.Fatal(err)
	}
	assertMode(bandwidthruntime.BandwidthTotalInherit, 0)
	if err := database.GetDB().Delete(&record).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReadClientBandwidth(ctx, record.Id); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("deleted account: %v", err)
	}
}

func TestClientBandwidthLegacyStartupStatus(t *testing.T) {
	setupBulkDB(t)
	db := database.GetDB()
	node := seedCapacityRemoteNode(t, "legacy-bandwidth")
	client := model.Client{Email: "legacy@example.test", ID: "11111111-2222-4333-8444-555555555555", Enable: true}
	seedCapacityVLESS(t, node.Id, 52651, []model.Client{client}, true)
	var record model.ClientRecord
	if err := db.Where("email = ?", client.Email).First(&record).Error; err != nil {
		t.Fatal(err)
	}
	nodeKey := synthNodeGuid(node.Id)
	setTestBandwidthAuthorityConfig(t, fmt.Sprintf(`{"authority":{
		"nodes":[{"id":"legacy","generation":"test-gen","url":"https://127.0.0.1:1/bandwidth/v1/exchange","tokenFile":"token",
		"panelNodeKey":%q,"clients":{"old-alias":{"totalBitsPerSecond":100000000}}}],
		"panelClients":{"old-alias":%d}}}`, nodeKey, record.Id))
	ctx := t.Context()
	svc := ClientBandwidthService{}
	before, err := svc.Get(ctx, nil, record.Email)
	if err != nil || !before.Available || before.Pending || before.TotalMode != bandwidthruntime.BandwidthTotalInherit ||
		before.InheritedTotalBitsPerSecond != 100_000_000 || !slices.Equal(before.LegacyCapNodes, []string{nodeKey}) {
		t.Fatalf("inherited settings = %+v, %v", before, err)
	}
	unlimited := bandwidthruntime.ClientBandwidthPolicy{TotalMode: bandwidthruntime.BandwidthTotalUnlimited, NodeBitsPerSecond: map[string]int64{}}
	check := func(settings ClientBandwidthSettings, err error) {
		t.Helper()
		if err != nil || settings.Available || settings.Pending || settings.TotalMode != bandwidthruntime.BandwidthTotalUnlimited ||
			settings.InheritedTotalBitsPerSecond != before.InheritedTotalBitsPerSecond || !slices.Equal(settings.LegacyCapNodes, before.LegacyCapNodes) {
			t.Fatalf("legacy explicit settings = %+v, %v", settings, err)
		}
	}
	check(svc.Save(ctx, nil, record.Email, unlimited))
	check(svc.Get(ctx, nil, record.Email))
}

func TestDecodeClientBandwidthTotalMode(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		mode bandwidthruntime.BandwidthTotalMode
	}{
		{"legacy zero", `"totalBitsPerSecond":0`, bandwidthruntime.BandwidthTotalInherit},
		{"legacy positive", `"totalBitsPerSecond":25`, bandwidthruntime.BandwidthTotalLimited},
		{"explicit inheritance", `"totalMode":"inherit","totalBitsPerSecond":0`, bandwidthruntime.BandwidthTotalInherit},
		{"explicit unlimited", `"totalMode":"unlimited","totalBitsPerSecond":0`, bandwidthruntime.BandwidthTotalUnlimited},
		{"explicit limit", `"totalMode":"limited","totalBitsPerSecond":30`, bandwidthruntime.BandwidthTotalLimited},
		{"unknown", `"totalMode":"unset","totalBitsPerSecond":0`, ""},
		{"empty mode", `"totalMode":"","totalBitsPerSecond":0`, ""},
		{"null mode", `"totalMode":null,"totalBitsPerSecond":0`, ""},
		{"numeric mode", `"totalMode":0,"totalBitsPerSecond":0`, ""},
		{"zero limited", `"totalMode":"limited","totalBitsPerSecond":0`, ""},
		{"positive unlimited", `"totalMode":"unlimited","totalBitsPerSecond":30`, ""},
		{"positive inheritance", `"totalMode":"inherit","totalBitsPerSecond":30`, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := DecodeClientBandwidthPolicy(strings.NewReader(`{` + test.body + `,"nodeBitsPerSecond":{}}`))
			if test.mode == "" {
				if err == nil {
					t.Fatalf("accepted invalid mode from %s", test.body)
				}
			} else if err != nil || got.Mode() != test.mode {
				t.Fatalf("decoded policy = %+v, %v, want mode %s", got, err, test.mode)
			}
		})
	}
}
