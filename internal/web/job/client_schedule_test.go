package job

import (
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

func TestResetAtSelectedSecond(t *testing.T) {
	initResetJobDB(t)
	seedClientOnCycle(t, 41001, seededClient{email: "clock@example.com", cycle: "daily", day: 1, recordEnable: true, quotaEnable: true})
	const email = "clock@example.com"
	db := database.GetDB()
	if err := db.Model(&model.ClientRecord{}).Where("email = ?", email).Update("traffic_reset_time", "14:23:47").Error; err != nil {
		t.Fatal(err)
	}
	at := midnight(8).Add(14*time.Hour + 23*time.Minute + 47*time.Second)
	j := NewPeriodicTrafficResetJob(time.UTC)
	if err := service.SaveTrafficResets(at.Add(-time.Minute), service.OwedTrafficResets{}); err != nil {
		t.Fatal(err)
	}
	j.arm(at.Add(-time.Second))
	if !j.nextReset.Equal(at) {
		t.Fatalf("wake %v, want %v", j.nextReset, at)
	}
	j.runAt(at.Add(-time.Second))
	if r := trafficFor(t, email); r.Up != 500 || r.Down != 700 {
		t.Fatalf("early reset: %+v", r)
	}
	j.runAt(at)
	if r := trafficFor(t, email); r.Up != 0 || r.Down != 0 {
		t.Fatalf("missed reset: %+v", r)
	}
}

func TestClientClockBoundary(t *testing.T) {
	for _, tc := range []struct{ period, now, want string }{
		{"hourly", "2028-02-29T18:12:32Z", "2028-02-29T17:12:33Z"},
		{"daily", "2028-02-29T17:12:33Z", "2028-02-29T17:12:33Z"},
		{"weekly", "2028-02-29T17:12:34Z", "2028-02-27T17:12:33Z"},
		{"monthly", "2028-02-29T17:12:32Z", "2028-01-31T17:12:33Z"},
		{"monthly", "2028-02-29T17:12:33Z", "2028-02-29T17:12:33Z"},
	} {
		now := moment(t, tc.now)
		window := newResetWindow(now.Add(-24*time.Hour), now, time.UTC)
		c := service.ClientResetCycle{TrafficResetTime: "17:12:33", TrafficResetDay: 31}
		if tc.period == "hourly" {
			c.TrafficResetTime = "00:12:33"
		}
		if got := window.clientBoundary(tc.period, c).Format(time.RFC3339); got != tc.want {
			t.Errorf("%s at %s = %s, want %s", tc.period, tc.now, got, tc.want)
		}
	}
}
