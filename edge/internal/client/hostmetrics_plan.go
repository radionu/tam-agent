package client

import "errors"

// Sample plan of one run instruction (F12-S4G3): the pure mapping from a
// derived monitoring instruction (deriveMonitoringInstruction) to the sample
// keys and record groups the host metrics collectors and the record
// assembler take. Its callers are the collector executor (F12-S4I2,
// hostmetrics_executor_linux.go), the managed runtime's check of a protocol 2
// run instruction (F12-S4I3, monitoring_run_linux.go) and the opt-in
// disposable control-plane bridge test; the broker does not call it.
//
// It decides nothing: only a "run" instruction has a plan. A stop and a
// decision_pending (Q-C1) instruction have none, and nothing is chosen for
// them here. Exclusion lists (exclude_mounts, exclude_disks) are not part of
// the plan; a caller that samples disk_io or volumes takes them from the
// instruction's item parameters.

// hostMetricsSamplePlan is what one run instruction asks to sample. A shape
// whose groups are all off has no key (Fast or Capacity is nil); an enabled
// item with every group off has neither and asks to sample nothing.
type hostMetricsSamplePlan struct {
	ConfigSeq    int64
	ConfigSHA256 string
	ItemID       string

	Fast           *hostMetricsSampleKey // interval fast_interval_s
	FastGroups     hmRecordGroups        // CPU, MemorySwap, DiskIO only
	Capacity       *hostMetricsSampleKey // interval capacity_interval_s
	CapacityGroups hmRecordGroups        // Volumes only
}

var errHostMetricsPlan = errors.New("host metrics: run instruction without a valid sample plan")

// hostMetricsPlanFromInstruction returns the plan of a run instruction, or
// ok false (nil error) for any other action. An error means a run
// instruction that no valid state derives: a configuration of another
// sequence, other than exactly one enabled linux_host_metrics schema 1 item,
// or a key outside the wire bounds.
func hostMetricsPlanFromInstruction(in monitoringInstruction) (hostMetricsSamplePlan, bool, error) {
	if in.Action != monitoringActionRun {
		return hostMetricsSamplePlan{}, false, nil
	}
	if in.Reason != "" || in.Seq < 1 || in.Config.ConfigSeq != in.Seq || !mwHex64.MatchString(in.SHA256) {
		return hostMetricsSamplePlan{}, false, errHostMetricsPlan
	}
	var item *monitoringConfigItem
	for i := range in.Config.Items {
		it := &in.Config.Items[i]
		if !it.Enabled {
			continue
		}
		if item != nil || it.Type != monitoringItemType || it.Schema != monitoringItemSchema {
			return hostMetricsSamplePlan{}, false, errHostMetricsPlan
		}
		item = it
	}
	if item == nil {
		return hostMetricsSamplePlan{}, false, errHostMetricsPlan
	}
	p := item.Params
	plan := hostMetricsSamplePlan{
		ConfigSeq: in.Seq, ConfigSHA256: in.SHA256, ItemID: item.ID,
		FastGroups:     hmRecordGroups{CPU: p.CPU, MemorySwap: p.Memory, DiskIO: p.DiskIO},
		CapacityGroups: hmRecordGroups{Volumes: p.Volumes},
	}
	if p.CPU || p.Memory || p.DiskIO {
		key := hostMetricsSampleKey{ItemID: item.ID, ConfigSeq: in.Seq, IntervalS: int(p.FastIntervalS)}
		if key.check() != nil {
			return hostMetricsSamplePlan{}, false, errHostMetricsPlan
		}
		plan.Fast = &key
	}
	if p.Volumes {
		key := hostMetricsSampleKey{ItemID: item.ID, ConfigSeq: in.Seq, IntervalS: int(p.CapacityIntervalS)}
		if key.checkCapacity() != nil {
			return hostMetricsSamplePlan{}, false, errHostMetricsPlan
		}
		plan.Capacity = &key
	}
	return plan, true, nil
}
