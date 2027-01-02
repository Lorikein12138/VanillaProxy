package service

import (
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func TestRenewalPreservesUsageAndCount(t *testing.T) {
	keep := true
	setupBulkDB(t)
	svc := &InboundService{}
	db := database.GetDB()

	loc := pinPanelZone(t, "UTC")
	past := time.Now().UTC().Add(-48 * time.Hour).UnixMilli()
	clients := []model.Client{
		{Email: "days@x", ID: "33333333-3333-3333-3333-333333333333", Enable: false, TotalGB: 100, Reset: 30, ExpiryTime: past, KeepTrafficOnRenew: &keep, RenewalTime: "13:14:15"},
	}
	ib := mkInbound(t, 30203, model.VLESS, clientsSettings(t, clients))
	if err := svc.clientService.SyncInbound(nil, ib.Id, clients); err != nil {
		t.Fatalf("SyncInbound: %v", err)
	}
	if err := db.Create(&xray.ClientTraffic{
		InboundId: ib.Id, Email: "days@x", Up: 42, Down: 71, Total: 100, CounterEpoch: 5, Enable: false, Reset: 30, ExpiryTime: past,
	}).Error; err != nil {
		t.Fatalf("seed client_traffics: %v", err)
	}

	if _, count, err := svc.autoRenewClients(db, newTrafficMutationBatch()); err != nil {
		t.Fatalf("autoRenewClients: %v", err)
	} else if count != 1 {
		t.Fatalf("renewed count = %d, want 1", count)
	}

	var row xray.ClientTraffic
	if err := db.Where("email = ?", "days@x").First(&row).Error; err != nil {
		t.Fatal(err)
	}

	if row.Enable {
		t.Fatal("renewal re-enabled a depleted plan")
	}
	if row.Up != 42 || row.Down != 71 || row.CounterEpoch != 5 || row.ResetCount != 1 {
		t.Fatalf("unexpected renewal: %+v", row)
	}
	if got := time.UnixMilli(row.ExpiryTime).In(loc).Format(time.TimeOnly); got != "13:14:15" {
		t.Fatalf("renewed at %s", got)
	}
}

func TestRenewalLocalClockAcrossDST(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	for _, tc := range []struct{ date, clock, want string }{
		{"2027-03-14", "02:30:45", "2027-03-14T03:00:00-04:00"},
		{"2027-11-07", "01:30:45", "2027-11-07T01:30:45-04:00"},
	} {
		date, err := time.Parse(time.DateOnly, tc.date)
		if err != nil {
			t.Fatal(err)
		}
		if got := LocalClock(date, tc.clock, loc).Format(time.RFC3339); got != tc.want {
			t.Fatalf("%s %s = %s, want %s", tc.date, tc.clock, got, tc.want)
		}
	}
}

func TestRenewalClockPreviewAndExecution(t *testing.T) {
	loc := time.FixedZone("panel", 3*3600+30*60)
	from := time.Date(2028, time.January, 31, 12, 34, 56, 0, loc)
	for _, tc := range []struct {
		day, weekday, interval int
		want                   string
	}{
		{31, 0, 0, "2028-02-29T12:34:56+03:30"},
		{0, 1, 0, "2028-02-07T12:34:56+03:30"},
		{0, 0, 2, "2028-02-02T12:34:56+03:30"},
	} {
		request := ClientRenewalPreviewRequest{ExpiryTime: from.UnixMilli(), ResetDay: tc.day, ResetWeekday: tc.weekday, Reset: tc.interval, RenewalTime: "12:34:56"}
		preview, err := previewClientRenewal(request, from.Add(-time.Second).UnixMilli(), loc)
		if err != nil || preview.NextExpiry != tc.want {
			t.Fatalf("preview %+v, %v, want %s", preview, err, tc.want)
		}
		traffic := &xray.ClientTraffic{ExpiryTime: request.ExpiryTime, ResetDay: tc.day, ResetWeekday: tc.weekday, Reset: tc.interval}
		for _, offset := range []time.Duration{-time.Second, 0} {
			at := from.Add(offset)
			expiry, count := catchUpClientRenewalAt(traffic, at.UnixMilli()+1, loc, request.RenewalTime)
			if offset < 0 && count != 0 {
				t.Fatal("renewed early")
			}
			if offset == 0 && (count != 1 || time.UnixMilli(expiry).In(loc).Format(time.RFC3339) != preview.NextExpiry) {
				t.Fatalf("actual deadline %d, count %d", expiry, count)
			}
		}
	}
}

func TestClientClocksRequireSeconds(t *testing.T) {
	for _, bad := range []string{"24:00:00", "01:01", "1:01:01", "03:60:15", "13:15:35.01"} {
		if validateClientRenewal(model.Client{RenewalTime: bad}) == nil || validateClientRenewal(model.Client{TrafficResetTime: bad}) == nil {
			t.Fatalf("accepted invalid clock %q", bad)
		}
	}
	if validateClientRenewal(model.Client{TrafficReset: "hourly", TrafficResetTime: "01:11:22"}) == nil {
		t.Fatal("hourly clock accepted an hour")
	}
}
