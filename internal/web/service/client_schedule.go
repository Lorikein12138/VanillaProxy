package service

import (
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// ClientResetClocks reads only distinct non-default schedules. Older clients
// share the quarter-hour wakeups used by the inbound reset job.
func ClientResetClocks() ([]ClientResetCycle, error) {
	var clocks []ClientResetCycle
	err := database.GetDB().Model(&model.ClientRecord{}).
		Where("traffic_reset IN ? AND traffic_reset_time <> '' AND traffic_reset_time <> '00:00:00'", []string{"hourly", "daily", "weekly", "monthly"}).
		Distinct("traffic_reset", "traffic_reset_day", "traffic_reset_time").Scan(&clocks).Error
	return clocks, err
}

// NextClientRenewal finds the earliest pending deadline of an attached plan.
func NextClientRenewal(after time.Time) (time.Time, error) {
	db := database.GetDB()
	var expiry int64
	err := db.Model(&xray.ClientTraffic{}).Select("COALESCE(MIN(expiry_time), 0)").
		Where("expiry_time > ? AND (reset > 0 OR reset_day > 0 OR reset_weekday > 0)", after.UnixMilli()).
		Where("reset_max <= 0 OR reset_count < reset_max").
		Where("email IN (?)", db.Table("client_inbounds ci").Select("c.email").Joins("JOIN clients c ON c.id = ci.client_id")).
		Scan(&expiry).Error
	if err != nil || expiry == 0 {
		return time.Time{}, err
	}
	return time.UnixMilli(expiry), nil
}
