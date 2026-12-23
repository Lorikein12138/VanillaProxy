package service

import (
	"gorm.io/gorm"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthruntime"
)

type bandwidthCapacityWrite struct {
	panel  *bandwidthruntime.PanelRuntime
	before bandwidthruntime.BandwidthPolicyCapacity
}

func beginBandwidthCapacityWrite(tx *gorm.DB, panel *bandwidthruntime.PanelRuntime) (bandwidthCapacityWrite, error) {
	if !panel.HasAutomaticBandwidthPolicy() {
		return bandwidthCapacityWrite{}, nil
	}
	rows, err := readBandwidthInventory(tx)
	if err != nil {
		return bandwidthCapacityWrite{}, err
	}
	before, err := panel.ProjectBandwidthPolicyCapacity(rows)
	return bandwidthCapacityWrite{panel: panel, before: before}, err
}

func (write bandwidthCapacityWrite) validate(tx *gorm.DB) error {
	if write.panel == nil {
		return nil
	}
	rows, err := readBandwidthInventory(tx)
	if err != nil {
		return err
	}
	after, err := write.panel.ProjectBandwidthPolicyCapacity(rows)
	if err != nil {
		return err
	}
	return after.ValidateTransition(write.before)
}

func bandwidthClientWriteRequired() bool {
	return activeBandwidthNode.Load() != nil || clientBandwidthAuthority.Load().HasAutomaticBandwidthPolicy()
}

func runBandwidthCapacityTx(panel *bandwidthruntime.PanelRuntime, apply func(*gorm.DB) error) error {
	return runSerializedTx(checkBandwidthCapacity(panel, apply))
}

func checkBandwidthCapacity(panel *bandwidthruntime.PanelRuntime, apply func(*gorm.DB) error) func(*gorm.DB) error {
	return func(tx *gorm.DB) error {
		guard, err := beginBandwidthCapacityWrite(tx, panel)
		if err != nil {
			return err
		}
		if err := apply(tx); err != nil {
			return err
		}
		return guard.validate(tx)
	}
}
