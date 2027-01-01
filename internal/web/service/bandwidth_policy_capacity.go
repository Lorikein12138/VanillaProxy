package service

import (
	"gorm.io/gorm"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthruntime"
)

type bandwidthCapacityWrite struct {
	panel   *bandwidthruntime.PanelRuntime
	before  bandwidthruntime.BandwidthPolicyCapacity
	rows    []bandwidthruntime.BandwidthAccount
	refresh bool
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
	return bandwidthCapacityWrite{panel: panel, before: before, rows: rows}, err
}

func (write *bandwidthCapacityWrite) validate(tx *gorm.DB) error {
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
	if err := after.ValidateTransition(write.before); err != nil {
		return err
	}
	if err := write.panel.ValidateBandwidthCoverage(write.rows, rows); err != nil {
		return err
	}
	write.refresh = !after.SamePolicy(write.before)
	if state := serializedTxOf(tx); state != nil && write.refresh {
		state.publishBandwidth = write.panel.RequestPolicyRefresh
	}
	return nil
}

func (write bandwidthCapacityWrite) committed() {
	if write.refresh {
		write.panel.RequestPolicyRefresh()
	}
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
