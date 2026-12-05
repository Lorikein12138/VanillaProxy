package service

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestInboundPanelListsFollowSubscriptionOrder(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))
	inbounds := []model.Inbound{
		{UserId: 1, Tag: "last", Protocol: model.VLESS, SubSortIndex: 4},
		{UserId: 1, Tag: "first", Protocol: model.VLESS, SubSortIndex: -2},
		{UserId: 1, Tag: "second", Protocol: model.Hysteria, SubSortIndex: -2},
		{UserId: 2, Tag: "other", Protocol: model.VLESS, SubSortIndex: -3},
	}
	if err := database.GetDB().Create(&inbounds).Error; err != nil {
		t.Fatal(err)
	}
	want := []int{inbounds[1].Id, inbounds[2].Id, inbounds[0].Id}
	svc := &InboundService{}
	slim, err := svc.GetInboundsSlim(1)
	if err != nil {
		t.Fatal(err)
	}
	options, err := svc.GetInboundOptions(1)
	if err != nil {
		t.Fatal(err)
	}
	var slimIDs, optionIDs []int
	for _, inbound := range slim {
		slimIDs = append(slimIDs, inbound.Id)
	}
	for _, option := range options {
		optionIDs = append(optionIDs, option.Id)
	}
	if !slices.Equal(slimIDs, want) || !slices.Equal(optionIDs, want) {
		t.Fatalf("slim IDs = %v, option IDs = %v, want %v", slimIDs, optionIDs, want)
	}
}

func TestSetInboundSubSortIndexLeavesSettingsUntouched(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))

	const settings = `{"clients":[{"email":"a@example.test","id":"11111111-1111-1111-1111-111111111111"}]}`
	ib := &model.Inbound{UserId: 1, Remark: "r", Port: 21001, Protocol: model.VLESS, Settings: settings, SubSortIndex: 1, Enable: true}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatalf("seed: %v", err)
	}

	svc := InboundService{}
	if err := svc.SetInboundSubSortIndex(ib.Id, 7); err != nil {
		t.Fatalf("set: %v", err)
	}

	var got model.Inbound
	if err := database.GetDB().First(&got, ib.Id).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.SubSortIndex != 7 {
		t.Fatalf("subSortIndex = %d, want 7", got.SubSortIndex)
	}
	if got.Settings != settings {
		t.Fatalf("settings were rewritten:\n got %s\nwant %s", got.Settings, settings)
	}
}

func TestSetInboundSubSortIndexUsesNarrowNodeUpdate(t *testing.T) {
	setupBulkDB(t)
	nodeID, fake := setupNodeRuntime(t)
	ib := nodeInbound(t, nodeID, 21002, []model.Client{{Email: "a@example.test", ID: "11111111-1111-1111-1111-111111111111"}})
	ib.SubSortIndex = 1
	if err := database.GetDB().Model(ib).Update("sub_sort_index", 1).Error; err != nil {
		t.Fatal(err)
	}
	if err := (&InboundService{}).SetInboundSubSortIndex(ib.Id, 7); err != nil {
		t.Fatalf("set: %v", err)
	}
	if got := fake.updateSubSort.Load(); got != 1 {
		t.Fatalf("narrow node updates = %d, want 1", got)
	}
	if got := fake.updateInbound.Load(); got != 0 {
		t.Fatalf("full snapshot node updates = %d, want 0", got)
	}
}

func TestSetInboundSubSortIndexPreservesNegative(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))

	ib := &model.Inbound{UserId: 1, Remark: "r", Port: 21003, Protocol: model.VLESS, Settings: `{"clients":[]}`, SubSortIndex: 1, Enable: true}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatalf("seed: %v", err)
	}

	if err := (&InboundService{}).SetInboundSubSortIndex(ib.Id, -2); err != nil {
		t.Fatalf("set: %v", err)
	}

	var got model.Inbound
	if err := database.GetDB().First(&got, ib.Id).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.SubSortIndex != -2 {
		t.Fatalf("subSortIndex = %d, want -2", got.SubSortIndex)
	}
}
