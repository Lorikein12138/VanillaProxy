package model

// ClientBandwidth is managed independently of client sync and profile changes.
type ClientBandwidth struct {
	ClientID           int              `gorm:"column:client_id;primaryKey;autoIncrement:false"`
	TotalBitsPerSecond int64            `gorm:"not null"`
	ExplicitTotal      bool             `gorm:"not null;default:false"`
	NodeBitsPerSecond  map[string]int64 `gorm:"serializer:json;not null"`
}

func (ClientBandwidth) TableName() string { return "client_bandwidth" }

// RemovedBandwidthNode tracks physical identity from node creation through
// removal. Continuous is cleared permanently if that history is ambiguous.
type RemovedBandwidthNode struct {
	NodeID     int    `gorm:"primaryKey;autoIncrement:false"`
	GUID       string `gorm:"column:guid;not null;index"`
	Continuous bool   `gorm:"not null;default:false"`
	Retired    bool   `gorm:"not null;default:false"`
}
