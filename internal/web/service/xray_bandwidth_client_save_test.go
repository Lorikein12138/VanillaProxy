package service

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestBandwidthClientMutationWaitsForChangedCredentials(t *testing.T) {
	setupEnablePortTest(t)
	panel := setupBandwidthSaveNode(t)
	inbounds := &InboundService{}
	clients := &ClientService{}
	inbound := &model.Inbound{
		Tag: "client-mutation", Port: 40493, Enable: true, Protocol: model.VLESS,
		Settings: `{"decryption":"none","clients":[]}`,
	}
	if _, _, err := inbounds.AddInbound(inbound); err != nil {
		t.Fatal(err)
	}
	data := func(client model.Client) *model.Inbound {
		return &model.Inbound{Id: inbound.Id, Settings: clientsSettings(t, []model.Client{client})}
	}
	known := model.Client{Email: "peer", ID: "6e45abb0-c265-4add-97d9-2e6b9588a2a0", Enable: true}
	if _, err := clients.AddInboundClient(inbounds, data(known)); err != nil {
		t.Fatalf("add known account: %v", err)
	}
	config, err := (&XrayService{}).GetXrayConfig()
	if err != nil {
		t.Fatal(err)
	}
	applyTestBandwidthXrayPolicy(t, panel, config, map[string]string{known.Email: "shared-account"})
	rotated := known
	rotated.ID = "6e45abb0-c265-4add-97d9-2e6b9588a2a1"
	if _, err := clients.UpdateInboundClient(inbounds, data(rotated), known.Email); err != nil {
		t.Fatalf("save rotated account credentials: %v", err)
	}
	config, err = (&XrayService{}).GetXrayConfig()
	if err != nil {
		t.Fatal(err)
	}
	_, bindings, err := prepareBandwidthXrayConfigForRuntime(false, config, panel.AccountID, panel.AutomaticAccountLookup())
	if err != nil || len(bindings) != 0 {
		t.Fatalf("unacknowledged credentials were installed: %+v, %v", bindings, err)
	}
	applyTestBandwidthXrayPolicy(t, panel, config, map[string]string{known.Email: "shared-account"})
	_, bindings, err = prepareBandwidthXrayConfigForRuntime(false, config, panel.AccountID, panel.AutomaticAccountLookup())
	if err != nil || bindings[inbound.Tag][known.Email] != "shared-account" {
		t.Fatalf("acknowledged credentials were not installed: %+v, %v", bindings, err)
	}
}

func TestSaveBandwidthXrayTemplateRejectsEnabledLocalTagCollision(t *testing.T) {
	setupConflictDB(t)
	panel := setupBandwidthSaveNode(t)
	svc := &XraySettingService{}
	if err := svc.SaveXraySetting("{}"); err != nil {
		t.Fatal(err)
	}
	before, err := svc.GetXrayConfigTemplate()
	if err != nil {
		t.Fatal(err)
	}
	seedInboundConflict(t, "same-tag", "127.0.0.1", 40494, model.VLESS, `{}`, `{"decryption":"none","clients":[]}`)
	const template = `{"inbounds":[{"tag":"same-tag","port":40495,"protocol":"vless","settings":{"decryption":"none","clients":[]}}]}`
	if err := svc.SaveXraySetting(template); err == nil || !strings.Contains(err.Error(), "conflicts with an enabled local inbound tag") {
		t.Fatalf("setting save error = %v, want enabled local tag collision", err)
	}
	after, err := svc.GetXrayConfigTemplate()
	if err != nil || after != before {
		t.Fatalf("rejected template changed stored settings: %v", err)
	}
	disableInboundRow(t, loadInboundByTag(t, "same-tag").Id)
	if err := svc.SaveXraySetting(template); err != nil {
		t.Fatalf("disabled inbound blocked saving the template: %v", err)
	}
	const static = `{"inbounds":[{"tag":"static-http","port":40496,"protocol":"http","settings":{"accounts":[{"user":"peer","pass":"secret"}]}}]}`
	if err := svc.SaveXraySetting(static); err == nil || !strings.Contains(err.Error(), "canonical account binding") {
		t.Fatalf("unmigrated template save returned %v", err)
	}
	if err := svc.saveSetting("xrayTemplateConfig", static); err != nil {
		t.Fatal(err)
	}
	config, err := (&XrayService{}).GetXrayConfig()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := prepareBandwidthXrayConfigForRuntime(false, config, panel.AccountID, panel.AutomaticAccountLookup()); err == nil || !strings.Contains(err.Error(), "database-backed account binding") {
		t.Fatalf("unmigrated template runtime returned %v", err)
	}
}
