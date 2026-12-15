//go:build linux

package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// In-place supervisor switch and rollback (F12-S5B3), the S5A §2.3–2.5
// crossing of a staged host upgrade record. Every crossing, forward to the
// record's "to" executables or in reverse to its "from" executables, has the
// same shape:
//
//  1. the unit intent is recorded ("stopping" or "rollback"), then every
//     running supervisor is stopped and every unit is verified stopped;
//  2. the fence is taken in a fixed order: bootstrap/global.lock (held by the
//     whole command), every bootstrap/<instance> lease, then per instance
//     control.lock and runtime.lock, which the supervisor and the runtime hold
//     for their whole lives;
//  3. the registered instance set and every journal are revalidated;
//  4. the latest inventory of every instance is captured under the fence and
//     recorded as boundaries/NN-<direction>.json, then "boundary";
//  5. each executable is replaced atomically, supervisor first;
//  6. every instance is inventoried again, still fenced, and must equal the
//     boundary exactly before "switched" is recorded and the fence released;
//  7. the supervisors that were running are started one at a time and each
//     must reach local_ready within a bound and pass the running rule.
//
// A failed start of the forward crossing enters an automatic rollback, which
// captures its own reverse boundary. A discrepancy puts back the executables
// installed on entry and records repair_required with the instance, store and
// record. Restarting the originally running peers after a refusal before any
// swap or a repair decision is a durable "restoring" decision that ends in its
// terminal phase only when every eligible peer is ready. Each executable
// replacement and record is acknowledged by a directory sync before anything
// relies on it, and every rerun acknowledges what it finds first. Instance
// state is never written, replaced or restored.
const (
	upgradeSwitchCommand   = "supervisor-upgrade"
	upgradeRollbackCommand = "supervisor-upgrade-rollback"
	upgradeBoundaryDir     = "boundaries"
)

// Installed side each phase requires; a crossing in progress accepts either
// side and a mixed state left by an interrupted pair of renames.
var upgradeInstalledWant = map[string]string{"staged": "from", "switched": "to", "started": "to", "verified": "to", "rb_switched": "from", "rb_started": "from"}

var upgradeTerminal = map[string]bool{"committed": true, "rolled_back": true, "repair_required": true}

var upgradeReverse = map[string]bool{"rollback": true, "rb_stopped": true, "rb_boundary": true, "rb_switched": true, "rb_started": true}

var upgradeBoundaryName = regexp.MustCompile(`^([0-9]{2})-(forward|reverse)(-proof|-observed)?\.json$`)

var upgradeInvocation = regexp.MustCompile(`^([0-9a-f]{32})?$`)

// upgradeTiming bounds each service operation. Tests shorten it.
type upgradeTiming struct{ stop, ready, poll time.Duration }

func (a *freshAdmin) upgradeTimes() upgradeTiming {
	if a.timing != nil {
		return *a.timing
	}
	return upgradeTiming{stop: 45 * time.Second, ready: healthDeadline + 10*time.Second, poll: time.Second}
}

// upgradeUnit is the service-manager evidence of one unit. InvocationID and
// the boot ID are the writer-start evidence of S5A §2.4.
type upgradeUnit struct {
	LoadState     string `json:"load_state"`
	UnitFileState string `json:"unit_file_state"`
	ActiveState   string `json:"active_state"`
	SubState      string `json:"sub_state"`
	MainPID       int    `json:"main_pid"`
	Job           string `json:"job"`
	InvocationID  string `json:"invocation_id"`
}
type upgradeUnitPair struct {
	Supervisor upgradeUnit `json:"supervisor"`
	Runtime    upgradeUnit `json:"runtime"`
}

// upgradeServices is the unit control the switch needs beyond freshHost.
// Stop stops both units of an instance; Start resets their failed state and
// starts the supervisor, which starts its runtime.
type upgradeServices interface {
	UpgradeUnits(context.Context, string) (upgradeUnitPair, error)
	UpgradeBootID() (string, error)
	UpgradeStop(context.Context, string) error
	UpgradeStart(context.Context, string) error
}

const upgradeUnitProperties = "LoadState,UnitFileState,ActiveState,SubState,MainPID,Job,InvocationID"

func (h freshSystemHost) UpgradeUnits(ctx context.Context, instance string) (upgradeUnitPair, error) {
	var out upgradeUnitPair
	for _, x := range []struct {
		unit string
		into *upgradeUnit
	}{{"tam-edge-supervisor@" + instance + ".service", &out.Supervisor}, {"tam-edge@" + instance + ".service", &out.Runtime}} {
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		raw, e := h.control(bounded, "show", "--property="+upgradeUnitProperties, x.unit)
		cancel()
		if e != nil {
			return out, e
		}
		u, e := parseUpgradeUnit(raw)
		if e != nil {
			return out, e
		}
		*x.into = u
	}
	return out, nil
}

func parseUpgradeUnit(raw string) (upgradeUnit, error) {
	var u upgradeUnit
	p, e := adoptionProperties(raw)
	if e != nil || len(p) != len(strings.Split(upgradeUnitProperties, ",")) {
		return u, errBootstrap
	}
	pid, e := strconv.Atoi(p["MainPID"])
	if e != nil || pid < 0 || !upgradeInvocation.MatchString(p["InvocationID"]) || p["LoadState"] == "" || p["ActiveState"] == "" {
		return u, errBootstrap
	}
	return upgradeUnit{p["LoadState"], p["UnitFileState"], p["ActiveState"], p["SubState"], pid, p["Job"], p["InvocationID"]}, nil
}

func (h freshSystemHost) UpgradeBootID() (string, error) {
	b, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	id := strings.TrimSpace(string(b))
	if e != nil || !uuidAny.MatchString(id) {
		return "", errBootstrap
	}
	return id, nil
}
func (h freshSystemHost) UpgradeStop(ctx context.Context, instance string) error {
	bounded, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	_, e := h.control(bounded, "stop", "tam-edge-supervisor@"+instance+".service", "tam-edge@"+instance+".service")
	return e
}

// UpgradeStart clears the failed state, and with it the start-rate counter,
// only of an instance unit that is loaded and failed, as ResetFailed does for
// the traversal repair, then starts the supervisor. A stopped unit that ended
// successfully may already be unloaded by systemd, and reset-failed of an
// unloaded unit exits 1 ("not loaded"), so it is never asked for one. A
// failed request is reported as an upgradeStartError naming it.
func (h freshSystemHost) UpgradeStart(ctx context.Context, instance string) error {
	bounded, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if e := h.ResetFailed(bounded, instance); e != nil {
		return upgradeStartError{"reset-failed"}
	}
	if _, e := h.control(bounded, "start", "tam-edge-supervisor@"+instance+".service"); e != nil {
		return upgradeStartError{"start"}
	}
	return nil
}

// upgradeStartError is a service-manager request that failed before a
// supervisor start was accepted. It is reported apart from a start that did
// not reach local_ready.
type upgradeStartError struct{ op string }

func (e upgradeStartError) Error() string { return e.op + " request failed" }

func upgradeNoJob(j string) bool { return j == "" || j == "0" || j == "0 /" }
func upgradeUnitStopped(u upgradeUnit) bool {
	return u.MainPID == 0 && (u.ActiveState == "inactive" || u.ActiveState == "failed") && upgradeNoJob(u.Job)
}

// upgradeClassify reduces an instance's two units to the operator intent the
// switch preserves ("run", "inactive", "masked") or to the state that makes
// it ambiguous.
func upgradeClassify(u upgradeUnitPair) string {
	s, r := u.Supervisor, u.Runtime
	switch {
	case s.LoadState == "masked" || strings.HasPrefix(s.UnitFileState, "masked"):
		if upgradeUnitStopped(s) && upgradeUnitStopped(r) {
			return "masked"
		}
		return "masked_running"
	case s.LoadState != "loaded":
		return "not_loaded"
	case !upgradeNoJob(s.Job) || !upgradeNoJob(r.Job):
		return "job_pending"
	case s.ActiveState == "active" && s.MainPID > 0:
		return "run"
	case s.ActiveState == "inactive" && s.MainPID == 0 && upgradeUnitStopped(r):
		return "inactive"
	case s.ActiveState == "failed":
		return "failed"
	}
	return "transitional"
}

// upgradeInventory is the S5A §2.5.2 content of one instance, read only by
// product readers.
type upgradeInventory struct {
	Identity   map[string]string            `json:"identity"`
	Journal    map[string]string            `json:"journal"`
	Counters   map[string]int64             `json:"counters"`
	Pending    map[string]map[string]string `json:"pending"`     // store -> id -> sha256
	PendingSeq map[string]int64             `json:"pending_seq"` // store/id -> sequence
	Files      map[string]string            `json:"files"`
}

// upgradeSubdir opens a private subdirectory owned like its parent without
// following links. A missing directory returns os.ErrNotExist.
func upgradeSubdir(d *managedDir, name string) (*managedDir, error) {
	fd, e := syscall.Openat(int(d.f.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e == syscall.ENOENT {
		return nil, os.ErrNotExist
	}
	if e != nil {
		return nil, e
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Uid != d.uid || st.Mode&0077 != 0 {
		syscall.Close(fd)
		return nil, errBootstrap
	}
	return &managedDir{os.NewFile(uintptr(fd), name), d.uid}, nil
}

// upgradeBrokerFor loads one recorded instance read-only. The configuration
// must still be the recorded bytes.
func (a *freshAdmin) upgradeBrokerFor(x upgradeInstance) (*managedBroker, func(), error) {
	cfg, raw, e := a.upgradeConfig(x.Name)
	if e != nil || freshHash(raw) != x.ConfigSHA256 {
		return nil, nil, errors.New("configuration changed")
	}
	return a.upgradeBroker(cfg)
}

// upgradeConfig reads an instance's current configuration.
func (a *freshAdmin) upgradeConfig(name string) (managedConfig, []byte, error) {
	var cfg managedConfig
	configs, e := a.fs.dir("/etc/tam-edge/instances", false, a.fs.uid, 0700)
	if e != nil {
		return cfg, nil, e
	}
	raw, e := configs.read(name+".json", 8192)
	configs.f.Close()
	if e != nil || closedJSON(raw, &cfg) != nil || cfg.Instance != name {
		return cfg, nil, errors.New("configuration unreadable")
	}
	return cfg, raw, nil
}

// upgradeBroker loads an instance's control state read-only with cfg.
func (a *freshAdmin) upgradeBroker(cfg managedConfig) (*managedBroker, func(), error) {
	control, e := a.fs.dir("/var/lib/tam-edge/control/"+cfg.Instance, false, a.fs.uid, 0700)
	if e != nil {
		return nil, nil, e
	}
	releases, e := a.fs.dir("/opt/tam-edge/releases", false, a.fs.uid, 0755)
	if e != nil {
		control.f.Close()
		return nil, nil, e
	}
	closeAll := func() { control.f.Close(); releases.f.Close() }
	b := &managedBroker{cfg: cfg, control: control, releases: releases, trust: mustFreshTrust(cfg.PublisherKeys)}
	if e = b.load(); e != nil {
		closeAll()
		return nil, nil, e
	}
	return b, closeAll, nil
}

// upgradeInventoryOf captures one instance. It is exact under the fence;
// while writers run it is a best-effort observation in which a record that
// vanishes between listing and reading is skipped.
func (a *freshAdmin) upgradeInventoryOf(x upgradeInstance) (upgradeInventory, string, error) {
	inv := upgradeInventory{Identity: map[string]string{}, Journal: map[string]string{}, Counters: map[string]int64{}, Pending: map[string]map[string]string{}, PendingSeq: map[string]int64{}, Files: map[string]string{}}
	b, done, e := a.upgradeBrokerFor(x)
	if e != nil {
		return inv, "", e
	}
	defer done()
	key, e := b.control.read("identity.key", 4096)
	if e != nil {
		return inv, "", e
	}
	st := b.state
	inv.Identity["registration_id"], inv.Identity["device_id"], inv.Identity["customer_id"] = st.RegistrationID, st.DeviceID, st.CustomerID
	inv.Identity["key_thumbprint"], inv.Identity["identity_key_sha256"] = st.KeyThumbprint, freshHash(key)
	inv.Identity["config_sha256"], inv.Identity["plan_sha256"] = x.ConfigSHA256, x.PlanSHA256
	inv.Journal["current_digest"], inv.Journal["highest"] = b.j.Current.Digest, b.j.Highest+" "+b.j.HighestDigest
	inv.Counters["state.counter"] = int64(st.Counter)
	inv.Counters["journal.policy_seq"] = b.j.PolicySeq
	inv.Counters["highwater.policy"], inv.Counters["highwater.report"], inv.Counters["highwater.dropped"] = b.high.Policy, b.high.Report, b.high.Dropped
	inv.Pending["update-report"] = map[string]string{}
	for _, r := range b.high.Outbox {
		inv.Pending["update-report"][r.ID] = freshHash(r.Body)
		var body struct {
			Seq int64 `json:"report_seq"`
		}
		if json.Unmarshal(r.Body, &body) == nil {
			inv.PendingSeq["update-report/"+r.ID] = body.Seq
		}
	}
	binding := reportOutboxBinding{DeviceID: st.DeviceID, RegistrationID: st.RegistrationID}
	rs, e := readReportState(b.control, monitoringReportName, binding)
	switch {
	case errors.Is(e, errReportStateMissing):
	case e != nil:
		return inv, "", e
	default:
		inv.Counters["monitoring-report.report_seq"] = rs.ReportSeq
		inv.Counters["monitoring-report.last_ack_seq"] = 0
		if rs.LastACK != nil {
			inv.Counters["monitoring-report.last_ack_seq"] = rs.LastACK.ReportSeq
		}
		inv.Pending["monitoring-report"] = map[string]string{}
		if rs.Pending != nil {
			inv.Pending["monitoring-report"][rs.Pending.ReportID] = rs.Pending.BodySHA256
			inv.PendingSeq["monitoring-report/"+rs.Pending.ReportID] = rs.Pending.ReportSeq
		}
	}
	raw, e := b.control.read(monitoringConfigName, monitoringConfigStateMax)
	switch {
	case errors.Is(e, syscall.ENOENT):
	case e != nil:
		return inv, "", e
	default:
		cs, e := decodeMonitoringConfigState(raw, monitoringConfigBinding(binding))
		if e != nil {
			return inv, "", e
		}
		inv.Counters["monitoring-config.high_seq"] = 0
		if cs.High != nil {
			inv.Counters["monitoring-config.high_seq"] = cs.High.Seq
		}
	}
	if e = upgradeScan(b.control.f, "control/", 0, inv.Files); e != nil {
		return inv, "", e
	}
	runtime, e := a.fs.dir("/var/lib/tam-edge/runtime/"+x.Name, false, uint32(x.UID), 0700)
	if e != nil {
		return inv, "", e
	}
	defer runtime.f.Close()
	for _, k := range []struct{ store, dir, kind string }{{"heartbeat", spoolDirName, ""}, {"metrics", metricsSpoolDirName, metricsSpoolKind}} {
		sub, e := upgradeSubdir(runtime, k.dir)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return inv, "", e
		}
		e = upgradeSpool(sub, k.store, k.kind, &st, &inv)
		sub.f.Close()
		if e != nil {
			return inv, "", e
		}
	}
	if e = upgradeScan(runtime.f, "runtime/", 0, inv.Files); e != nil {
		return inv, "", e
	}
	return inv, b.j.Phase, nil
}

// upgradeSpool records one spool's counters and pending records.
func upgradeSpool(d *managedDir, store, kind string, st *clientState, inv *upgradeInventory) error {
	raw, e := d.read(spoolMetaFile, 1<<20)
	if e != nil {
		return e
	}
	m, e := decodeSpoolMeta(raw, kind)
	if e != nil {
		return e
	}
	if m.RegistrationID != st.RegistrationID || m.KeyThumbprint != st.KeyThumbprint {
		return errors.New(store + " spool binding")
	}
	for k, v := range map[string]uint64{"next_sequence": m.NextSequence, "heartbeat_seq": m.HeartbeatSeq, "dropped_expired": m.DroppedExpired, "dropped_overflow": m.DroppedOverflow, "dropped_rejected": m.DroppedRejected} {
		if v > 1<<62 {
			return errors.New(store + " spool counter")
		}
		inv.Counters[store+"."+k] = int64(v)
	}
	names, e := d.f.Readdirnames(100001)
	if (e != nil && e != io.EOF) || len(names) > 100000 {
		return errBootstrap
	}
	inv.Pending[store] = map[string]string{}
	for _, n := range names {
		p := recordFileName.FindStringSubmatch(n)
		if p == nil {
			continue
		}
		b, e := d.read(n, 4<<20)
		if errors.Is(e, syscall.ENOENT) {
			continue
		}
		if e != nil {
			return e
		}
		seq, _ := strconv.ParseInt(p[1], 10, 64)
		inv.Pending[store][p[2]] = freshHash(b)
		inv.PendingSeq[store+"/"+p[2]] = seq
	}
	return nil
}

// upgradeExact is the boundary rule: every member that differs, including
// each pending record that is missing, added or changed.
func upgradeExact(name string, a, b upgradeInventory) []upgradeFinding {
	var out []upgradeFinding
	add := func(kind, store, record, detail string) {
		out = append(out, upgradeFinding{Instance: name, Kind: kind, Store: store, Record: record, Detail: detail})
	}
	strs := func(x, y map[string]string, kind string) {
		for k, v := range x {
			if w, ok := y[k]; !ok {
				add(kind, "", k, "missing")
			} else if w != v {
				add(kind, "", k, "changed")
			}
		}
		for k := range y {
			if _, ok := x[k]; !ok {
				add(kind, "", k, "added")
			}
		}
	}
	ints := func(x, y map[string]int64, kind string) {
		for k, v := range x {
			if w, ok := y[k]; !ok {
				add(kind, "", k, fmt.Sprintf("%d -> missing", v))
			} else if w != v {
				add(kind, "", k, fmt.Sprintf("%d -> %d", v, w))
			}
		}
		for k, w := range y {
			if _, ok := x[k]; !ok {
				add(kind, "", k, fmt.Sprintf("added %d", w))
			}
		}
	}
	strs(a.Identity, b.Identity, "identity")
	strs(a.Journal, b.Journal, "journal")
	strs(a.Files, b.Files, "file")
	ints(a.Counters, b.Counters, "counter")
	ints(a.PendingSeq, b.PendingSeq, "pending_seq")
	stores := map[string]bool{}
	for s := range a.Pending {
		stores[s] = true
	}
	for s := range b.Pending {
		stores[s] = true
	}
	for s := range stores {
		for id, d := range a.Pending[s] {
			if w, ok := b.Pending[s][id]; !ok {
				add("missing", s, id, "pending record missing")
			} else if w != d {
				add("changed", s, id, "pending record bytes changed")
			}
		}
		for id := range b.Pending[s] {
			if _, ok := a.Pending[s][id]; !ok {
				add("added", s, id, "pending record added")
			}
		}
	}
	upgradeSortFindings(out)
	return out
}

// upgradeHighWater names the counter below or at which a pending record of a
// store must already have existed in the reference.
var upgradeHighWater = map[string]struct {
	counter   string
	inclusive bool
}{"heartbeat": {"heartbeat.next_sequence", false}, "metrics": {"metrics.next_sequence", false}, "update-report": {"highwater.report", true}, "monitoring-report": {"monitoring-report.report_seq", true}}

// upgradeRunning is the S5A §2.5.3 rule across a period in which writers
// ran. Violations are a changed identity, a lower or missing counter, a
// pending record whose bytes changed, and a record below the reference
// high-water that was not pending in it (resurrection). Notes classify the
// reference records that disappeared (§2.5.4), drop-total growth and runtime
// journal progress; they never refuse.
func upgradeRunning(name string, prev, cur upgradeInventory) (violations, notes []upgradeFinding) {
	add := func(to *[]upgradeFinding, kind, store, record, detail string) {
		*to = append(*to, upgradeFinding{Instance: name, Kind: kind, Store: store, Record: record, Detail: detail})
	}
	for k, v := range prev.Identity {
		if cur.Identity[k] != v {
			add(&violations, "identity", "", k, "changed")
		}
	}
	for k, v := range prev.Counters {
		if c, ok := cur.Counters[k]; !ok || c < v {
			add(&violations, "rewind", "", k, fmt.Sprintf("%d -> %d", v, c))
		}
	}
	for store, ids := range cur.Pending {
		for id, digest := range ids {
			if old, ok := prev.Pending[store][id]; ok {
				if old != digest {
					add(&violations, "changed", store, id, "pending record bytes changed")
				}
				continue
			}
			hw, ok := upgradeHighWater[store]
			seq, known := cur.PendingSeq[store+"/"+id]
			limit, has := prev.Counters[hw.counter]
			if ok && known && has && (seq < limit || (hw.inclusive && seq == limit)) {
				add(&violations, "resurrected", store, id, fmt.Sprintf("sequence %d not pending at the reference high-water %d", seq, limit))
			}
		}
	}
	for store, ids := range prev.Pending {
		for id := range ids {
			if _, ok := cur.Pending[store][id]; ok {
				continue
			}
			seq, ok := prev.PendingSeq[store+"/"+id]
			if ack := cur.Counters["monitoring-report.last_ack_seq"]; store == "monitoring-report" && ok && seq <= ack {
				add(&notes, "attributed", store, id, fmt.Sprintf("last_ack report_seq %d", ack))
				continue
			}
			add(&notes, "unverified", store, id, "no durable acknowledgement evidence in this store")
		}
	}
	for k, v := range prev.Counters {
		if (k == "highwater.dropped" || strings.Contains(k, ".dropped_")) && cur.Counters[k] > v {
			add(&notes, "drop_count", "", k, fmt.Sprintf("+%d", cur.Counters[k]-v))
		}
	}
	for k, v := range prev.Journal {
		if cur.Journal[k] != v {
			add(&notes, "journal", "", k, "runtime journal changed while writers ran")
		}
	}
	upgradeSortFindings(violations)
	upgradeSortFindings(notes)
	return violations, notes
}

func upgradeSortFindings(f []upgradeFinding) {
	sort.Slice(f, func(i, j int) bool {
		return fmt.Sprint(f[i].Instance, f[i].Kind, f[i].Store, f[i].Record) < fmt.Sprint(f[j].Instance, f[j].Kind, f[j].Store, f[j].Record)
	})
}

// upgradeBoundary is boundaries/NN-<direction>.json, written once.
type upgradeBoundary struct {
	Format    int                       `json:"format"`
	ID        string                    `json:"id"`
	N         int                       `json:"n"`
	Direction string                    `json:"direction"`
	BootID    string                    `json:"boot_id"`
	Entry     map[string]string         `json:"entry"` // role -> from|to installed when captured
	Previous  int                       `json:"previous"`
	Instances []upgradeBoundaryInstance `json:"instances"`
}
type upgradeBoundaryInstance struct {
	Name          string           `json:"name"`
	Unit          string           `json:"unit"`
	Units         upgradeUnitPair  `json:"units"`
	WriterStarted bool             `json:"writer_started"`
	Since         []upgradeFinding `json:"since"`
	Inventory     upgradeInventory `json:"inventory"`
}

// upgradeProof is boundaries/NN-<direction>-proof.json.
type upgradeProof struct {
	Format    int               `json:"format"`
	ID        string            `json:"id"`
	N         int               `json:"n"`
	Direction string            `json:"direction"`
	Exact     bool              `json:"exact"`
	Installed map[string]string `json:"installed"`
	Findings  []upgradeFinding  `json:"findings"`
}

// upgradeObserved is boundaries/NN-<direction>-observed.json: readiness and
// the running rule for each instance after the starts.
type upgradeObserved struct {
	Format    int                       `json:"format"`
	ID        string                    `json:"id"`
	N         int                       `json:"n"`
	Direction string                    `json:"direction"`
	Instances []upgradeObservedInstance `json:"instances"`
}
type upgradeObservedInstance struct {
	Name        string           `json:"name"`
	Unit        string           `json:"unit"`
	Ready       bool             `json:"local_ready"`
	Disappeared []upgradeFinding `json:"disappeared"`
}

// upgradeBoundaryView is the read-only status of one boundary.
type upgradeBoundaryView struct {
	N         int      `json:"n"`
	Direction string   `json:"direction"`
	Proof     string   `json:"proof"` // pending | exact | discrepancy
	Observed  bool     `json:"observed"`
	Started   []string `json:"writer_started_since_previous,omitempty"`
}

func (a *freshAdmin) upgradeBoundaryViews(id string, root *managedDir, find func(string)) []upgradeBoundaryView {
	if root == nil {
		return nil
	}
	d, e := upgradeSubdir(root, upgradeBoundaryDir)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		find("boundaries directory unsafe")
		return nil
	}
	defer d.f.Close()
	names, e := d.f.Readdirnames(1001)
	if (e != nil && e != io.EOF) || len(names) > 1000 {
		find("boundaries directory unreadable")
		return nil
	}
	sort.Strings(names)
	views := map[int]*upgradeBoundaryView{}
	for _, n := range names {
		m := upgradeBoundaryName.FindStringSubmatch(n)
		if m == nil {
			if !upgradeTempName.MatchString(n) {
				find("unexpected entry in boundaries/")
			}
			continue
		}
		k, _ := strconv.Atoi(m[1])
		v := views[k]
		if v == nil {
			v = &upgradeBoundaryView{N: k, Direction: m[2], Proof: "pending"}
			views[k] = v
		}
		if v.Direction != m[2] {
			find("boundaries/ directions conflict")
			continue
		}
		switch m[3] {
		case "":
			b, e := upgradeReadBoundary(d, id, k, m[2])
			if e != nil {
				find("boundaries/" + n + " invalid")
				continue
			}
			for _, x := range b.Instances {
				if x.WriterStarted {
					v.Started = append(v.Started, x.Name)
				}
			}
		case "-proof":
			var p upgradeProof
			raw, e := d.read(n, 16<<20)
			if e != nil || bootstrapClosedJSON(raw, &p) != nil || p.ID != id || p.N != k {
				find("boundaries/" + n + " invalid")
				continue
			}
			v.Proof = map[bool]string{true: "exact", false: "discrepancy"}[p.Exact]
		case "-observed":
			v.Observed = true
		}
	}
	out := []upgradeBoundaryView{}
	for k := 1; k <= len(views); k++ {
		v := views[k]
		if v == nil {
			find("boundaries/ numbering has a gap")
			return out
		}
		out = append(out, *v)
	}
	return out
}

func upgradeReadBoundary(d *managedDir, id string, n int, dir string) (*upgradeBoundary, error) {
	raw, e := d.read(fmt.Sprintf("%02d-%s.json", n, dir), 256<<20)
	if e != nil {
		return nil, e
	}
	var b upgradeBoundary
	if e = bootstrapClosedJSON(raw, &b); e != nil || b.Format != 1 || b.ID != id || b.N != n || b.Direction != dir || len(b.Instances) < 1 {
		return nil, errBootstrap
	}
	return &b, nil
}

// upgradeFence holds every writer of every recorded instance out.
type upgradeFence struct {
	dirs  []*managedDir // bootstrap/<instance>, leased
	locks []*os.File    // control.lock and runtime.lock of each instance
}

func (f *upgradeFence) release() {
	if f == nil {
		return
	}
	for _, h := range f.locks {
		h.Close()
	}
	for _, d := range f.dirs {
		syscall.Flock(int(d.f.Fd()), syscall.LOCK_UN)
		d.f.Close()
	}
	f.locks, f.dirs = nil, nil
}

// upgradeLockExisting takes a writer's lifetime lock without creating it. A
// writer that never ran has no lock file, which is ambiguous here.
func upgradeLockExisting(d *managedDir, name string) (*os.File, error) {
	h, e := d.open(name, syscall.O_RDWR, 0)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(h.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		h.Close()
		return nil, e
	}
	return h, nil
}

// upgradeFenceTake takes the leases and both writer locks of every recorded
// instance, in record (name) order: all leases first, then per instance the
// supervisor lock and the runtime lock. The caller holds global.lock.
func (a *freshAdmin) upgradeFenceTake(r *upgradeRecord) (*upgradeFence, error) {
	f := &upgradeFence{}
	fail := func(code, detail string) (*upgradeFence, error) {
		f.release()
		return nil, upgradeRefuse(code, detail)
	}
	for _, x := range r.Instances {
		d, e := a.fs.dir(freshBase+x.Name, false, a.fs.uid, 0700)
		if e != nil {
			return fail("instance_set_changed", x.Name+": bootstrap plan directory")
		}
		if e = syscall.Flock(int(d.f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
			d.f.Close()
			return fail("busy", x.Name+": bootstrap plan lease held")
		}
		f.dirs = append(f.dirs, d)
	}
	for _, x := range r.Instances {
		for _, l := range []struct {
			path, name, who string
			uid             uint32
		}{{"/var/lib/tam-edge/control/" + x.Name, "control.lock", "supervisor", a.fs.uid}, {"/var/lib/tam-edge/runtime/" + x.Name, "runtime.lock", "runtime", uint32(x.UID)}} {
			d, e := a.fs.dir(l.path, false, l.uid, 0700)
			if e != nil {
				return fail("instance_state_invalid", x.Name+": "+l.who+" directory")
			}
			h, e := upgradeLockExisting(d, l.name)
			d.f.Close()
			if upgradeBusy(e) {
				return fail("writer_active", x.Name+": "+l.who+" lock held")
			}
			if e != nil {
				return fail("instance_state_invalid", x.Name+": "+l.who+" lock file")
			}
			f.locks = append(f.locks, h)
		}
	}
	return f, nil
}

// upgradeRun is one switch or rollback command under global.lock.
type upgradeRun struct {
	a       *freshAdmin
	ctx     context.Context
	svc     upgradeServices
	id      string
	rec     *upgradeRecord
	dir     *managedDir
	fence   *upgradeFence
	changed bool     // a service was stopped or started
	started []string // supervisors started by this command
	notes   []upgradeFinding
	retry   bool
}

// upgradeOutcome is what a switch or rollback reports on success or after an
// automatic rollback or a repair decision.
type upgradeOutcome struct {
	Result  string
	Phase   string
	Reason  string
	Repair  []upgradeFinding
	Started []string
	Notes   []upgradeFinding
	Retry   bool
	Changed bool
}

func (s *upgradeRun) outcome(result string) upgradeOutcome {
	return upgradeOutcome{Result: result, Phase: s.rec.Phase, Reason: s.rec.Reason, Repair: s.rec.Repair, Started: s.started, Notes: s.notes, Retry: s.retry, Changed: s.changed}
}

func (s *upgradeRun) point(p string) error { return s.a.point("upgrade:" + p) }

func upgradeDirection(reverse bool) string {
	if reverse {
		return "reverse"
	}
	return "forward"
}

// persist records the next phase durably. A failed or uncertain write is
// never assumed: the command stops and a rerun reloads the record.
func (s *upgradeRun) persist(mut func(*upgradeRecord)) error {
	next := *s.rec
	if s.rec.Units != nil {
		next.Units = map[string]string{}
		for k, v := range s.rec.Units {
			next.Units[k] = v
		}
	}
	next.Repair = append([]upgradeFinding(nil), s.rec.Repair...)
	if s.rec.Restore != nil {
		c := *s.rec.Restore
		c.Installed = map[string]string{"admin": c.Installed["admin"], "supervisor": c.Installed["supervisor"]}
		c.Peers = append([]string(nil), c.Peers...)
		next.Restore = &c
	}
	mut(&next)
	if len(next.Repair) == 0 {
		next.Repair = nil
	}
	if !next.valid(s.id) {
		return upgradeRefuse("persistence_failed", s.id+": "+next.Phase+" record invalid")
	}
	e := s.point("persist:" + next.Phase)
	if e == nil {
		e = s.replace(s.dir, "upgrade.json", freshJSON(next), 0600, "persisted:"+next.Phase)
	}
	if e != nil {
		return upgradeRefuse("persistence_failed", s.id+": "+next.Phase+" not durably recorded; services and executables left as they are; rerun the same command")
	}
	s.rec = &next
	return nil
}

// sync is a persistence acknowledgment. The fault point stands in for the
// fsync itself, so a test can fail the real acknowledgment after a rename.
func (s *upgradeRun) sync(f *os.File, point string) error {
	if e := s.a.point(point); e != nil {
		return e
	}
	return f.Sync()
}

// replace writes b to a synced temporary file in d and renames it over name.
// Success requires the directory sync after the rename; when it fails the new
// bytes may already be visible, which is why every rerun acknowledges what it
// finds (acknowledge, settle) before relying on it.
func (s *upgradeRun) replace(d *managedDir, name string, b []byte, mode uint32, point string) error {
	tmp := randomName()
	f, e := d.open(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer syscall.Unlinkat(int(d.f.Fd()), tmp)
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Chmod(os.FileMode(mode)); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = syscall.Renameat(int(d.f.Fd()), tmp, int(d.f.Fd()), name); e != nil {
		return e
	}
	return s.renamed(d, name, point)
}

// renamed acknowledges a rename by syncing its directory. A failure is
// persistence_failed: the new bytes may be visible but are not durable.
func (s *upgradeRun) renamed(d *managedDir, name, point string) error {
	if s.sync(d.f, "upgrade:"+point) != nil {
		return upgradeRefuse("persistence_failed", s.id+": "+name+" replaced but not durably acknowledged; rerun the same command")
	}
	return nil
}

// acknowledge syncs upgrade.json, every boundaries/ file, boundaries/ and the
// record directory before a rerun acts on or reports what an earlier,
// possibly interrupted, run left visible. It writes nothing.
func (s *upgradeRun) acknowledge() error {
	fail := upgradeRefuse("persistence_failed", s.id+": recorded phase not yet durable; nothing was changed; rerun the same command")
	h, e := s.dir.open("upgrade.json", syscall.O_RDONLY, 0)
	if e != nil {
		return fail
	}
	e = s.sync(h, "upgrade:acknowledge:record")
	h.Close()
	if e != nil {
		return fail
	}
	b, e := s.boundaries(false)
	switch {
	case errors.Is(e, os.ErrNotExist):
	case e != nil:
		return upgradeRefuse("upgrade_record_damaged", s.id+": boundaries directory")
	default:
		defer b.f.Close()
		names, e := b.f.Readdirnames(1001)
		if e != nil && e != io.EOF {
			return fail
		}
		for _, n := range names {
			if !upgradeBoundaryName.MatchString(n) {
				continue
			}
			h, e := b.open(n, syscall.O_RDONLY, 0)
			if e == nil {
				e = s.sync(h, "upgrade:acknowledge:boundary")
				h.Close()
			}
			if e != nil {
				return fail
			}
		}
		if s.sync(b.f, "upgrade:acknowledge:boundaries") != nil {
			return fail
		}
	}
	if s.sync(s.dir.f, "upgrade:acknowledge:directory") != nil {
		return fail
	}
	return nil
}

// installed classifies each installed executable as from, to or other.
func (s *upgradeRun) installed() map[string]string {
	out := map[string]string{}
	lib, e := s.a.fs.dir(upgradeLibexec, false, s.a.fs.uid, 0755)
	if e != nil {
		return out
	}
	defer lib.f.Close()
	for _, x := range upgradeExecutables {
		b, e := lib.read(x.name, 256<<20)
		switch {
		case e != nil:
			out[x.role] = "missing"
		case freshHash(b) == s.rec.From.file(x.role).SHA256:
			out[x.role] = "from"
		case freshHash(b) == s.rec.To.file(x.role).SHA256:
			out[x.role] = "to"
		default:
			out[x.role] = "other"
		}
	}
	return out
}

// retained returns the verified record copy of one side's executable.
func (s *upgradeRun) retained(role, name, side string) ([]byte, error) {
	f := s.sideFile(role, side)
	d, e := upgradeSubdir(s.dir, side)
	if e != nil {
		return nil, e
	}
	defer d.f.Close()
	b, e := d.read(name, f.Size)
	if e != nil || int64(len(b)) != f.Size || freshHash(b) != f.SHA256 {
		return nil, upgradeRefuse("upgrade_record_damaged", s.id+": "+side+"/"+name+" differs from record")
	}
	return b, nil
}

// sideFile is the recorded executable of one side.
func (s *upgradeRun) sideFile(role, side string) upgradeFile {
	if side == "to" {
		return s.rec.To.file(role)
	}
	return s.rec.From.file(role)
}

// installedAs reports whether an installed executable is exactly the wanted
// bytes with the required mode 0555.
func installedAs(lib *managedDir, name string, want upgradeFile) bool {
	h, e := lib.open(name, syscall.O_RDONLY, 0)
	if e != nil {
		return false
	}
	defer h.Close()
	var st syscall.Stat_t
	if syscall.Fstat(int(h.Fd()), &st) != nil || st.Mode&07777 != 0555 {
		return false
	}
	b, e := io.ReadAll(io.LimitReader(h, want.Size+1))
	return e == nil && int64(len(b)) == want.Size && freshHash(b) == want.SHA256
}

// install makes one installed executable the given side's bytes with a
// single rename over the fixed path, which is never absent. The forward
// switch consumes the staged candidate; otherwise a verified retained copy is
// written to a synced temporary file in the same directory. Already matching
// bytes are not rewritten; settle acknowledges them durably either way.
func (s *upgradeRun) install(role, name, side, dir string) error {
	want := s.sideFile(role, side)
	lib, e := s.a.fs.dir(upgradeLibexec, false, s.a.fs.uid, 0755)
	if e != nil {
		return e
	}
	defer lib.f.Close()
	if installedAs(lib, name, want) {
		return nil
	}
	if side == "to" {
		cand := upgradeCandidate(name, s.id)
		if h, e := lib.open(cand, syscall.O_RDONLY, 0); e == nil {
			var st syscall.Stat_t
			syscall.Fstat(int(h.Fd()), &st)
			b, er := io.ReadAll(io.LimitReader(h, want.Size+1))
			h.Close()
			if er == nil && st.Mode&07777 == 0555 && int64(len(b)) == want.Size && freshHash(b) == want.SHA256 {
				if e = syscall.Renameat(int(lib.f.Fd()), cand, int(lib.f.Fd()), name); e != nil {
					return e
				}
				return s.renamed(lib, name, dir+":sync:libexec")
			}
		}
	}
	b, e := s.retained(role, name, side)
	if e != nil {
		return e
	}
	return s.replace(lib, name, b, 0555, dir+":sync:libexec")
}

// installSide installs one side for both executables, supervisor first, and
// then settles them. A crossing or restoration relies on the result only
// after settle succeeds.
func (s *upgradeRun) installSide(side map[string]string, dir string) error {
	for _, role := range []string{"supervisor", "admin"} {
		for _, x := range upgradeExecutables {
			if x.role != role || (side[role] != "from" && side[role] != "to") {
				continue
			}
			if e := s.install(x.role, x.name, side[role], dir); e != nil {
				return e
			}
			if e := s.point(dir + ":renamed:" + role); e != nil {
				return e
			}
		}
	}
	return s.settle(side, dir)
}

// settle is the durable verification of the installed executables: each must
// be exactly its side's bytes with mode 0555 and is synced, then
// /usr/libexec itself is synced. It writes nothing, so a rerun after a failed
// directory sync, which may leave the renamed bytes visible, repeats it until
// the sync succeeds; nothing is proved, recorded as switched or started
// before.
func (s *upgradeRun) settle(side map[string]string, dir string) error {
	lib, e := s.a.fs.dir(upgradeLibexec, false, s.a.fs.uid, 0755)
	if e != nil {
		return upgradeRefuse("install_unverified", "installed executable directory unavailable")
	}
	defer lib.f.Close()
	fail := upgradeRefuse("persistence_failed", s.id+": installed executables not durably acknowledged; rerun the same command")
	for _, x := range upgradeExecutables {
		if side[x.role] != "from" && side[x.role] != "to" {
			return upgradeRefuse("install_unverified", x.role+": no recorded side")
		}
		if !installedAs(lib, x.name, s.sideFile(x.role, side[x.role])) {
			return upgradeRefuse("install_unverified", "installed "+x.role+" is not the "+side[x.role]+" bytes with mode 0555")
		}
		h, e := lib.open(x.name, syscall.O_RDONLY, 0)
		if e == nil {
			e = s.sync(h, "upgrade:"+dir+":sync:"+x.role)
			h.Close()
		}
		if e != nil {
			return fail
		}
	}
	if s.sync(lib.f, "upgrade:"+dir+":sync:libexec") != nil {
		return fail
	}
	return nil
}

func (s *upgradeRun) awaitStopped(name string) error {
	t := s.a.upgradeTimes()
	ctx, cancel := context.WithTimeout(s.ctx, t.stop)
	defer cancel()
	for {
		u, e := s.svc.UpgradeUnits(ctx, name)
		if e == nil && upgradeUnitStopped(u.Supervisor) && upgradeUnitStopped(u.Runtime) {
			return nil
		}
		if sleepContext(ctx, t.poll) != nil {
			return upgradeRefuse("stop_unverified", name+": units not verified stopped within the bound; rerun the same command")
		}
	}
}

func (s *upgradeRun) awaitReady(name string) bool {
	t := s.a.upgradeTimes()
	ctx, cancel := context.WithTimeout(s.ctx, t.ready)
	defer cancel()
	for {
		ok, e := s.a.host.Ready(ctx, name)
		if e == nil && ok {
			return true
		}
		if sleepContext(ctx, t.poll) != nil {
			return false
		}
	}
}

// startReady starts one supervisor and waits for local_ready. A refused or
// failed service-manager request is a "start" finding naming the request; a
// start that does not reach local_ready within the bound is a "readiness"
// finding with notReady as detail.
func (s *upgradeRun) startReady(name, notReady string) *upgradeFinding {
	if e := s.svc.UpgradeStart(s.ctx, name); e != nil {
		op := "start"
		var r upgradeStartError
		if errors.As(e, &r) {
			op = r.op
		}
		return &upgradeFinding{Instance: name, Kind: "start", Detail: op + " request failed; supervisor start not accepted"}
	}
	if !s.awaitReady(name) {
		return &upgradeFinding{Instance: name, Kind: "readiness", Detail: notReady}
	}
	return nil
}

func (s *upgradeRun) release() {
	s.fence.release()
	s.fence = nil
}

// boundaries opens (creating if needed) the record's boundaries directory.
func (s *upgradeRun) boundaries(create bool) (*managedDir, error) {
	if create {
		return s.a.fs.dir(upgradeBase+"/"+s.id+"/"+upgradeBoundaryDir, true, s.a.fs.uid, 0700)
	}
	return upgradeSubdir(s.dir, upgradeBoundaryDir)
}

// latest is the highest-numbered boundary, or nil.
func (s *upgradeRun) latest() (*upgradeBoundary, error) {
	d, e := s.boundaries(false)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, upgradeRefuse("upgrade_record_damaged", s.id+": boundaries directory")
	}
	defer d.f.Close()
	names, e := d.f.Readdirnames(1001)
	if e != nil && e != io.EOF {
		return nil, upgradeRefuse("upgrade_record_damaged", s.id+": boundaries directory")
	}
	n, dir := 0, ""
	for _, x := range names {
		if m := upgradeBoundaryName.FindStringSubmatch(x); m != nil && m[3] == "" {
			if k, _ := strconv.Atoi(m[1]); k > n {
				n, dir = k, m[2]
			}
		}
	}
	if n == 0 {
		return nil, nil
	}
	b, e := upgradeReadBoundary(d, s.id, n, dir)
	if e != nil || len(b.Instances) != len(s.rec.Instances) {
		return nil, upgradeRefuse("upgrade_record_damaged", s.id+": boundary "+strconv.Itoa(n))
	}
	for i, x := range s.rec.Instances {
		if b.Instances[i].Name != x.Name {
			return nil, upgradeRefuse("upgrade_record_damaged", s.id+": boundary "+strconv.Itoa(n))
		}
	}
	return b, nil
}

func (s *upgradeRun) evidence(name string, v any) error {
	d, e := s.boundaries(true)
	if e != nil {
		return e
	}
	defer d.f.Close()
	return d.write(name, freshJSON(v), 0600)
}

// revalidate is the S5A §2.3 step 3 check under the fence: the registered
// set, each plan binding and configuration, readable control state of a
// format both supervisors read, and a terminal runtime journal.
func (s *upgradeRun) revalidate() []upgradeFinding {
	var out []upgradeFinding
	names, e := s.a.upgradeRegistered()
	if e != nil {
		var r *upgradeRefusal
		detail := "registered instance set unreadable"
		if errors.As(e, &r) {
			detail = r.Detail
		}
		return []upgradeFinding{{Kind: "registration", Detail: detail}}
	}
	have := map[string]bool{}
	for _, n := range names {
		have[n] = true
	}
	for _, x := range s.rec.Instances {
		if !have[x.Name] {
			out = append(out, upgradeFinding{Instance: x.Name, Kind: "registration", Detail: "removed"})
		}
		delete(have, x.Name)
	}
	for n := range have {
		out = append(out, upgradeFinding{Instance: n, Kind: "registration", Detail: "added"})
	}
	for i, x := range s.rec.Instances {
		if _, r, e := s.a.planAt(s.fence.dirs[i], x.Name, x.PlanID, false); e != nil || r.Plan != x.PlanSHA256 || r.Phase != "startup_armed" || r.UID != x.UID || r.GID != x.GID {
			out = append(out, upgradeFinding{Instance: x.Name, Kind: "registration", Detail: "plan or arming changed"})
			continue
		}
		b, done, e := s.a.upgradeBrokerFor(x)
		if e != nil {
			out = append(out, upgradeFinding{Instance: x.Name, Kind: "registration", Detail: "configuration changed or control state unreadable"})
			continue
		}
		phase := b.j.Phase
		done()
		switch phase {
		case "idle", "committed", "rolled_back", "failed":
		default:
			out = append(out, upgradeFinding{Instance: x.Name, Kind: "runtime_update", Detail: "journal phase " + phase})
		}
	}
	upgradeSortFindings(out)
	return out
}

// stopAll stops every supervisor the intent runs and verifies every unit of
// every recorded instance stopped, whatever its intent.
func (s *upgradeRun) stopAll(dir string) error {
	for _, x := range s.rec.Instances {
		if s.rec.Units[x.Name] == "run" {
			s.changed = true
			if e := s.svc.UpgradeStop(s.ctx, x.Name); e != nil {
				return upgradeRefuse("stop_unverified", x.Name+": stop request failed; rerun the same command")
			}
			if e := s.point(dir + ":stop:" + x.Name); e != nil {
				return e
			}
		}
	}
	for _, x := range s.rec.Instances {
		if e := s.awaitStopped(x.Name); e != nil {
			return e
		}
	}
	return nil
}

// decideRestore records the restoration decision for the originally running
// peers that findings do not name, releases the fence and carries it out.
// With no such peer the terminal phase is recorded directly once the
// executables named by side are settled; restore settles them before any
// start.
func (s *upgradeRun) decideRestore(then, code, reason string, side map[string]string, findings []upgradeFinding) (upgradeOutcome, error) {
	affected := map[string]bool{}
	for _, f := range findings {
		affected[f.Instance] = true
	}
	peers := []string{}
	for _, x := range s.rec.Instances {
		if s.rec.Units[x.Name] == "run" && !affected[x.Name] {
			peers = append(peers, x.Name)
		}
	}
	repair := findings
	if then == "rolled_back" {
		repair = nil
	}
	if len(peers) == 0 {
		if e := s.settle(side, "restore"); e != nil {
			return upgradeOutcome{}, e
		}
		if e := s.persist(func(r *upgradeRecord) { r.Phase, r.Reason, r.Repair = then, reason, repair }); e != nil {
			return upgradeOutcome{}, e
		}
		s.release()
		return s.outcome(then), nil
	}
	if e := s.persist(func(r *upgradeRecord) {
		r.Phase, r.Reason, r.Repair = "restoring", reason, repair
		r.Restore = &upgradeRestore{Then: then, Code: code, Installed: map[string]string{"admin": side["admin"], "supervisor": side["supervisor"]}, Peers: peers}
	}); e != nil {
		return upgradeOutcome{}, e
	}
	s.release()
	if e := s.point("restore:decided"); e != nil {
		return upgradeOutcome{}, e
	}
	return s.restore()
}

// restore carries out a recorded restoration decision, first or on a rerun.
// The installed executables must still be the recorded side and are settled
// again; nothing is installed here, because peers may already run. Each peer
// that is not local_ready is rechecked for eligibility and started. After the
// last start attempt a final observation pass checks every peer that is
// neither skipped nor already pending: it must be local_ready at that moment
// and still be the recorded instance. A peer that was already ready is checked
// in place, never stopped or restarted for it. The terminal phase is recorded
// only when no peer is pending; otherwise a rerun handles the pending ones.
func (s *upgradeRun) restore() (upgradeOutcome, error) {
	x := s.rec.Restore
	if e := s.settle(x.Installed, "restore"); e != nil {
		return upgradeOutcome{}, e
	}
	identity, e := s.baselineIdentity()
	if e != nil {
		return upgradeOutcome{}, e
	}
	peers := map[string]bool{}
	for _, p := range x.Peers {
		peers[p] = true
	}
	pending, skipped := []upgradeFinding{}, []upgradeFinding{}
	// held names the peers already skipped or pending in this run.
	held := map[string]bool{}
	for _, in := range s.rec.Instances {
		if !peers[in.Name] {
			continue
		}
		if ready, e := s.a.host.Ready(s.ctx, in.Name); e == nil && ready {
			continue
		}
		held[in.Name] = true
		skip, hold := s.eligible(in, identity[in.Name])
		switch {
		case skip != nil:
			skipped = append(skipped, *skip)
			continue
		case hold != nil:
			pending = append(pending, *hold)
			continue
		}
		s.changed = true
		if fail := s.startReady(in.Name, "restart did not reach local_ready within the bound"); fail == nil {
			s.started = append(s.started, in.Name)
			held[in.Name] = false
		} else {
			pending = append(pending, *fail)
		}
		if e := s.point("restore:started:" + in.Name); e != nil {
			return upgradeOutcome{}, e
		}
	}
	// Final observation pass: one readiness observation and one binding
	// check per peer, after every start attempt.
	for _, in := range s.rec.Instances {
		if !peers[in.Name] || held[in.Name] {
			continue
		}
		if ready, e := s.a.host.Ready(s.ctx, in.Name); e != nil || !ready {
			pending = append(pending, upgradeFinding{Instance: in.Name, Kind: "readiness", Detail: "not local_ready at the final observation"})
			continue
		}
		if gone, hold := s.bound(in, identity[in.Name]); gone {
			pending = append(pending, upgradeFinding{Instance: in.Name, Kind: "registration", Detail: "running but no longer registered"})
		} else if hold != nil {
			pending = append(pending, *hold)
		}
	}
	if len(pending) > 0 {
		upgradeSortFindings(pending)
		if e := s.persist(func(r *upgradeRecord) { r.Restore.Pending, r.Restore.Skipped = pending, skipped }); e != nil {
			return upgradeOutcome{}, e
		}
		names := []string{}
		for _, f := range pending {
			names = append(names, f.Instance)
		}
		s.notes = append(s.notes, pending...)
		return upgradeOutcome{}, upgradeRefuse("restoration_incomplete", s.id+": originally running peers not restored: "+strings.Join(names, ", ")+"; see restore.pending; rerun supervisor-upgrade-rollback once the cause is fixed")
	}
	if e := s.persist(func(r *upgradeRecord) { r.Phase, r.Restore.Pending, r.Restore.Skipped = x.Then, nil, skipped }); e != nil {
		return upgradeOutcome{}, e
	}
	return s.outcome(x.Then), nil
}

// baselineIdentity reads each instance's identity from the stage baseline,
// the reference a restoration rechecks before a start.
func (s *upgradeRun) baselineIdentity() (map[string]map[string]string, error) {
	raw, e := s.dir.read("baseline.json", 64<<20)
	var b upgradeBaseline
	if e != nil || freshHash(raw) != s.rec.Baseline || closedJSON(raw, &b) != nil {
		return nil, upgradeRefuse("upgrade_record_damaged", s.id+": baseline.json")
	}
	out := map[string]map[string]string{}
	for _, x := range b.Instances {
		out[x.Name] = x.Identity
	}
	return out, nil
}

// upgradeIdentityKeys are the baseline identity members a restored peer must
// still carry.
var upgradeIdentityKeys = []string{"registration_id", "device_id", "customer_id", "key_thumbprint", "identity_key_sha256"}

// eligible rechecks one originally running peer before a restoration start.
// skip is a deliberate operator change since the decision: the unit is masked
// or disabled, or the instance is no longer registered; the peer is left
// stopped. hold is anything else that rules out a safe start, which keeps the
// restoration open: unit state unavailable, a configuration the supervisor
// startup gate would not admit for the recorded plan, arming and UIDs, or a
// control identity that differs from the stage baseline. A configuration
// revision that the gate admits does not prevent the restart.
func (s *upgradeRun) eligible(x upgradeInstance, base map[string]string) (skip, hold *upgradeFinding) {
	f := func(kind, detail string) *upgradeFinding {
		return &upgradeFinding{Instance: x.Name, Kind: kind, Detail: detail}
	}
	u, e := s.svc.UpgradeUnits(s.ctx, x.Name)
	switch {
	case e != nil:
		return nil, f("unit", "unit state unavailable")
	case upgradeClassify(u) == "masked" || upgradeClassify(u) == "masked_running" || u.Runtime.LoadState == "masked":
		return f("masked", "masked by the operator; left stopped"), nil
	case u.Supervisor.UnitFileState == "disabled":
		return f("disabled", "disabled by the operator; left stopped"), nil
	case u.Supervisor.LoadState != "loaded":
		return nil, f("unit", "supervisor unit "+u.Supervisor.LoadState)
	}
	if gone, hold := s.bound(x, base); gone {
		return f("unregistered", "no longer registered; left stopped"), nil
	} else if hold != nil {
		return nil, hold
	}
	return nil, nil
}

// bound checks that a peer is still the recorded instance, whether it is
// stopped or already running: it is registered (gone reports that it is not),
// its configuration is admitted for the recorded plan, arming and UIDs, and its
// control identity is the stage baseline's. Everything is read without locks,
// so a running supervisor is neither stopped nor disturbed.
func (s *upgradeRun) bound(x upgradeInstance, base map[string]string) (gone bool, hold *upgradeFinding) {
	f := func(kind, detail string) *upgradeFinding {
		return &upgradeFinding{Instance: x.Name, Kind: kind, Detail: detail}
	}
	names, e := s.a.upgradeRegistered()
	if e != nil {
		return false, f("registration", "registered instance set unreadable")
	}
	registered := false
	for _, n := range names {
		registered = registered || n == x.Name
	}
	if !registered {
		return true, nil
	}
	cfg, _, e := s.a.upgradeConfig(x.Name)
	if e != nil || cfg.BootstrapID != x.PlanID || cfg.BootstrapPlan != x.PlanSHA256 || cfg.UID != x.UID || cfg.GID != x.GID || authorizeBootstrapAt(s.a.fs, cfg) != nil {
		return false, f("registration", "configuration not admitted for the recorded plan, arming and UIDs")
	}
	b, done, e := s.a.upgradeBroker(cfg)
	if e != nil {
		return false, f("identity", "control state unreadable")
	}
	key, e := b.control.read("identity.key", 4096)
	now := map[string]string{"registration_id": b.state.RegistrationID, "device_id": b.state.DeviceID, "customer_id": b.state.CustomerID, "key_thumbprint": b.state.KeyThumbprint, "identity_key_sha256": freshHash(key)}
	done()
	if e != nil || base == nil {
		return false, f("identity", "identity unreadable")
	}
	for _, k := range upgradeIdentityKeys {
		if now[k] != base[k] {
			return false, f("identity", k+" differs from the stage baseline")
		}
	}
	return false, nil
}

// repair puts the entry executables back while still fenced, then records
// repair_required with the findings and, if allowed, restores the peers the
// findings do not name through a restoration decision. A put-back that cannot
// be durably acknowledged records nothing, so a rerun repeats the decision.
func (s *upgradeRun) repair(findings []upgradeFinding, entry map[string]string, dir, reason string, peers bool) (upgradeOutcome, error) {
	if entry != nil {
		if e := s.installSide(entry, dir+":restore"); e != nil {
			var r *upgradeRefusal
			if errors.As(e, &r) && r.Code == "persistence_failed" {
				return upgradeOutcome{}, e
			}
			findings = append(findings, upgradeFinding{Kind: "installed", Detail: "entry executables not put back"})
			peers = false
		}
	}
	for _, f := range findings {
		if f.Instance == "" {
			peers = false
		}
	}
	if !peers {
		if e := s.persist(func(r *upgradeRecord) { r.Phase, r.Reason, r.Repair = "repair_required", reason, findings }); e != nil {
			return upgradeOutcome{}, e
		}
		s.release()
		return s.outcome("repair_required"), nil
	}
	return s.decideRestore("repair_required", "", reason, entry, findings)
}

// cross performs one crossing from its recorded stop decision to
// "switched"/"rb_switched", or ends in a terminal phase.
func (s *upgradeRun) cross(reverse bool) (*upgradeOutcome, error) {
	dir, target := upgradeDirection(reverse), "to"
	boundaryPhase, switchedPhase := "boundary", "switched"
	if reverse {
		target, boundaryPhase, switchedPhase = "from", "rb_boundary", "rb_switched"
	}
	if e := s.stopAll(dir); e != nil {
		return nil, e
	}
	f, e := s.a.upgradeFenceTake(s.rec)
	if e != nil {
		return nil, e
	}
	s.fence = f
	if e = s.point(dir + ":fenced"); e != nil {
		return nil, e
	}
	installed := s.installed()
	for _, x := range upgradeExecutables {
		if installed[x.role] != "from" && installed[x.role] != "to" {
			o, e := s.repair([]upgradeFinding{{Kind: "installed", Record: x.role, Detail: "installed " + x.role + " is neither the from nor the to bytes"}}, nil, dir, dir+" boundary refused: installed executables unknown", false)
			return &o, e
		}
	}
	if findings := s.revalidate(); len(findings) > 0 {
		reason := dir + " boundary refused: registered instances changed"
		code := "registered_instances_changed"
		for _, f := range findings {
			if f.Kind == "runtime_update" {
				reason, code = dir+" boundary refused: runtime update in progress ("+f.Instance+")", "runtime_update_in_progress"
			}
		}
		// Before any swap the record ends rolled_back once the originally
		// running supervisors run again unchanged (S5A §2.3 step 3), through
		// a durable restoration decision. Otherwise nothing can be proved
		// and nothing is started.
		if from := map[string]string{"admin": "from", "supervisor": "from"}; !reverse && installed["admin"] == "from" && installed["supervisor"] == "from" {
			s.notes = append(s.notes, findings...)
			o, e := s.decideRestore("rolled_back", code, reason, from, nil)
			if e == nil {
				e = upgradeRefuse(code, reason)
			}
			return &o, e
		}
		o, e := s.repair(findings, nil, dir, reason, false)
		return &o, e
	}
	boot, e := s.svc.UpgradeBootID()
	if e != nil {
		return nil, upgradeRefuse("writer_evidence_unavailable", "boot id")
	}
	latest, e := s.latest()
	if e != nil {
		return nil, e
	}
	b := &upgradeBoundary{Format: 1, ID: s.id, Direction: dir, BootID: boot, Entry: installed, N: 1}
	var repair []upgradeFinding
	reuse := latest != nil && latest.Direction == dir
	if latest != nil {
		b.N, b.Previous = latest.N+1, latest.N
	}
	for i, x := range s.rec.Instances {
		u, e := s.svc.UpgradeUnits(s.ctx, x.Name)
		if e != nil {
			return nil, upgradeRefuse("writer_evidence_unavailable", x.Name)
		}
		inv, _, e := s.a.upgradeInventoryOf(x)
		if e != nil {
			o, e := s.repair([]upgradeFinding{{Instance: x.Name, Kind: "inventory", Detail: "state unreadable under the fence"}}, nil, dir, dir+" boundary refused: inventory unreadable", false)
			return &o, e
		}
		bi := upgradeBoundaryInstance{Name: x.Name, Unit: s.rec.Units[x.Name], Units: u, Inventory: inv, Since: []upgradeFinding{}}
		if latest != nil {
			// S5A §2.4 retry rule against the previous boundary: without a
			// writer start the recorded inventory is still authoritative and
			// must be equal; after one, only the running rule applies.
			li := latest.Instances[i]
			bi.WriterStarted = boot != latest.BootID || u.Supervisor.InvocationID != li.Units.Supervisor.InvocationID || u.Runtime.InvocationID != li.Units.Runtime.InvocationID
			if !bi.WriterStarted {
				repair = append(repair, upgradeExact(x.Name, li.Inventory, inv)...)
			} else {
				reuse = false
				v, notes := upgradeRunning(x.Name, li.Inventory, inv)
				repair = append(repair, v...)
				bi.Since = notes
			}
		}
		b.Instances = append(b.Instances, bi)
	}
	if len(repair) > 0 {
		entry := installed
		if latest != nil && latest.Direction == dir {
			entry = latest.Entry
		}
		o, e := s.repair(repair, entry, dir, dir+" boundary refused: state changed since boundary "+strconv.Itoa(latest.N), true)
		return &o, e
	}
	if reuse {
		b = latest
		s.retry = true
	} else {
		d, e := s.boundaries(true)
		if e != nil {
			return nil, upgradeRefuse("persistence_failed", s.id+": boundaries directory")
		}
		e = freshPublish(d, fmt.Sprintf("%02d-%s.json", b.N, dir), freshJSON(b), 0600)
		d.f.Close()
		if e != nil {
			return nil, upgradeRefuse("persistence_failed", s.id+": boundary "+strconv.Itoa(b.N)+" not recorded; rerun the same command")
		}
		if e = s.point(dir + ":boundary-written"); e != nil {
			return nil, e
		}
	}
	if s.rec.Phase != boundaryPhase {
		if e = s.persist(func(r *upgradeRecord) { r.Phase = boundaryPhase }); e != nil {
			return nil, e
		}
	}
	if e = s.installSide(map[string]string{"admin": target, "supervisor": target}, dir); e != nil {
		var r *upgradeRefusal
		if errors.As(e, &r) {
			return nil, e
		}
		return nil, upgradeRefuse("switch_incomplete", s.id+": executable replacement interrupted; rerun the same command")
	}
	// Exact proof, still fenced and before any writer can start.
	proof := upgradeProof{Format: 1, ID: s.id, N: b.N, Direction: dir, Installed: s.installed(), Findings: []upgradeFinding{}}
	for _, x := range upgradeExecutables {
		if proof.Installed[x.role] != target {
			proof.Findings = append(proof.Findings, upgradeFinding{Kind: "installed", Record: x.role, Detail: "not the " + target + " bytes after the switch"})
		}
	}
	for i, x := range s.rec.Instances {
		inv, _, e := s.a.upgradeInventoryOf(x)
		if e != nil {
			proof.Findings = append(proof.Findings, upgradeFinding{Instance: x.Name, Kind: "inventory", Detail: "state unreadable under the fence"})
			continue
		}
		proof.Findings = append(proof.Findings, upgradeExact(x.Name, b.Instances[i].Inventory, inv)...)
	}
	proof.Exact = len(proof.Findings) == 0
	if e = s.evidence(fmt.Sprintf("%02d-%s-proof.json", b.N, dir), proof); e != nil {
		return nil, upgradeRefuse("persistence_failed", s.id+": proof not recorded; rerun the same command")
	}
	if !proof.Exact {
		o, e := s.repair(proof.Findings, b.Entry, dir, dir+" proof failed at boundary "+strconv.Itoa(b.N), true)
		return &o, e
	}
	if e = s.point(dir + ":proved"); e != nil {
		return nil, e
	}
	if e = s.persist(func(r *upgradeRecord) { r.Phase = switchedPhase }); e != nil {
		return nil, e
	}
	s.release()
	return nil, nil
}

// startAll starts the supervisors the intent runs, one at a time, and
// applies readiness and the running rule against the crossing's boundary.
// verified/rolled_back is recorded only after a final readiness observation
// of every supervisor the intent runs, taken after the last start.
func (s *upgradeRun) startAll(reverse bool) (upgradeOutcome, error) {
	dir := upgradeDirection(reverse)
	startedPhase, donePhase := "started", "verified"
	if reverse {
		startedPhase, donePhase = "rb_started", "rolled_back"
	}
	b, e := s.latest()
	if e != nil {
		return upgradeOutcome{}, e
	}
	if b == nil || b.Direction != dir {
		return upgradeOutcome{}, upgradeRefuse("upgrade_record_damaged", s.id+": no "+dir+" boundary for "+s.rec.Phase)
	}
	obs := upgradeObserved{Format: 1, ID: s.id, N: b.N, Direction: dir}
	failed := func(fail upgradeFinding) (upgradeOutcome, error) {
		if reverse {
			return s.repair([]upgradeFinding{fail}, nil, dir, "rollback start failed: "+fail.Kind+" "+fail.Instance, false)
		}
		// Automatic rollback through a reverse boundary captured now.
		if e := s.persist(func(r *upgradeRecord) {
			r.Phase, r.Reason = "rollback", "automatic rollback: "+fail.Kind+" "+fail.Instance
		}); e != nil {
			return upgradeOutcome{}, e
		}
		s.notes = append(s.notes, fail)
		return s.rollbackFrom()
	}
	for i, x := range s.rec.Instances {
		unit := s.rec.Units[x.Name]
		o := upgradeObservedInstance{Name: x.Name, Unit: unit, Disappeared: []upgradeFinding{}}
		var fail *upgradeFinding
		if unit == "run" {
			if ready, e := s.a.host.Ready(s.ctx, x.Name); e != nil || !ready {
				s.changed = true
				if fail = s.startReady(x.Name, "local_ready not reached within the bound"); fail == nil {
					s.started = append(s.started, x.Name)
				}
			}
			o.Ready = fail == nil
		}
		if fail == nil {
			if e := s.point(dir + ":started:" + x.Name); e != nil {
				return upgradeOutcome{}, e
			}
			inv, _, e := s.a.upgradeInventoryOf(x)
			if e != nil {
				fail = &upgradeFinding{Instance: x.Name, Kind: "inventory", Detail: "state unreadable after start"}
			} else {
				v, notes := upgradeRunning(x.Name, b.Instances[i].Inventory, inv)
				if len(v) > 0 {
					fail = &v[0]
					s.notes = append(s.notes, v...)
				}
				o.Disappeared = notes
				s.notes = append(s.notes, notes...)
			}
		}
		if fail != nil {
			return failed(*fail)
		}
		obs.Instances = append(obs.Instances, o)
	}
	// Final observation after the last start: a supervisor ready earlier may
	// have lost readiness while a later one started. One observation each;
	// a loss is handled exactly like a start that did not reach readiness.
	for _, x := range s.rec.Instances {
		if s.rec.Units[x.Name] != "run" {
			continue
		}
		if ready, e := s.a.host.Ready(s.ctx, x.Name); e != nil || !ready {
			return failed(upgradeFinding{Instance: x.Name, Kind: "readiness", Detail: "not local_ready at the final observation"})
		}
	}
	if s.rec.Phase != startedPhase {
		if e := s.persist(func(r *upgradeRecord) { r.Phase = startedPhase }); e != nil {
			return upgradeOutcome{}, e
		}
	}
	if e := s.evidence(fmt.Sprintf("%02d-%s-observed.json", b.N, dir), obs); e != nil {
		return upgradeOutcome{}, upgradeRefuse("persistence_failed", s.id+": observation not recorded; rerun the same command")
	}
	if e := s.point(dir + ":observed"); e != nil {
		return upgradeOutcome{}, e
	}
	if e := s.persist(func(r *upgradeRecord) { r.Phase = donePhase }); e != nil {
		return upgradeOutcome{}, e
	}
	return s.outcome(donePhase), nil
}

// rollbackFrom continues a recorded rollback decision to its end.
func (s *upgradeRun) rollbackFrom() (upgradeOutcome, error) {
	if s.rec.Phase != "rb_switched" && s.rec.Phase != "rb_started" {
		o, e := s.cross(true)
		if e != nil || o != nil {
			if o != nil {
				return *o, e
			}
			return upgradeOutcome{}, e
		}
	}
	return s.startAll(true)
}

// forward continues the switch from the recorded phase.
func (s *upgradeRun) forward() (upgradeOutcome, error) {
	p := s.rec.Phase
	switch {
	case upgradeReverse[p]:
		return upgradeOutcome{}, upgradeRefuse("rollback_in_progress", s.id+": "+p+"; continue with supervisor-upgrade-rollback")
	case upgradeTerminal[p]:
		return upgradeOutcome{}, upgradeRefuse("upgrade_terminal", s.id+": "+p)
	case p == "restoring":
		s.retry = true
		o, e := s.restore()
		if e == nil && s.rec.Phase == "rolled_back" && s.rec.Restore.Code != "" {
			e = upgradeRefuse(s.rec.Restore.Code, s.rec.Reason)
		}
		return o, e
	case p == "verified":
		s.retry = true
		if e := s.settle(map[string]string{"admin": "to", "supervisor": "to"}, "verified"); e != nil {
			return upgradeOutcome{}, e
		}
		return s.outcome("verified"), nil
	case p == "staged":
		// A stage whose directory sync was never acknowledged is
		// acknowledged here first, exactly as a stage retry does.
		if e := s.a.upgradeDurable(s.id); e != nil {
			return upgradeOutcome{}, upgradeRefuse("publication_incomplete", s.id+": staged record not yet durable; rerun the same command")
		}
		if e := s.a.upgradeVerified(s.id); e != nil {
			return upgradeOutcome{}, e
		}
		units, e := s.preflight(false)
		if e != nil {
			return upgradeOutcome{}, e
		}
		if e = s.persist(func(r *upgradeRecord) { r.Phase, r.Units = "stopping", units }); e != nil {
			return upgradeOutcome{}, e
		}
	default:
		s.retry = true
	}
	if p := s.rec.Phase; p == "stopping" || p == "stopped" || p == "boundary" {
		o, e := s.cross(false)
		if e != nil || o != nil {
			if o != nil {
				return *o, e
			}
			return upgradeOutcome{}, e
		}
	}
	return s.startAll(false)
}

// rollback continues or begins a rollback.
func (s *upgradeRun) rollback() (upgradeOutcome, error) {
	p := s.rec.Phase
	switch {
	case p == "rolled_back":
		s.retry = true
		// The from executables this record returned to are acknowledged
		// again; bytes a later record installed are not this record's.
		if i := s.installed(); i["admin"] == "from" && i["supervisor"] == "from" {
			if e := s.settle(map[string]string{"admin": "from", "supervisor": "from"}, "rolled_back"); e != nil {
				return upgradeOutcome{}, e
			}
		}
		return s.outcome("rolled_back"), nil
	case p == "restoring":
		s.retry = true
		return s.restore()
	case upgradeTerminal[p]:
		return upgradeOutcome{}, upgradeRefuse("upgrade_terminal", s.id+": "+p)
	case p == "staged":
		return upgradeOutcome{}, upgradeRefuse("not_switched", s.id+": staged; nothing was switched")
	case upgradeReverse[p]:
		s.retry = true
		return s.rollbackFrom()
	}
	// From verified the intent is the current units; while the forward
	// crossing is unfinished it stays the recorded forward intent.
	units := s.rec.Units
	if p == "verified" {
		u, e := s.preflight(true)
		if e != nil {
			return upgradeOutcome{}, e
		}
		units = u
	}
	if e := s.persist(func(r *upgradeRecord) { r.Phase, r.Reason, r.Units = "rollback", "explicit rollback from "+p, units }); e != nil {
		return upgradeOutcome{}, e
	}
	return s.rollbackFrom()
}

// preflight checks the host before any service changes and returns the unit
// intent. Forward: the installed globals against every plan, the exact
// recorded instance set and each instance's state, a terminal journal and
// local_ready of every running supervisor. Reverse: the recorded set,
// readable state of a format the from supervisor reads and a terminal
// journal; readiness is not required, since rollback answers failures.
func (s *upgradeRun) preflight(reverse bool) (map[string]string, error) {
	var installed map[string][]byte
	var chain *upgradeChain
	if !reverse {
		var e error
		if installed, e = s.a.upgradeInstalled(); e != nil {
			return nil, e
		}
		for _, x := range upgradeTemplates {
			if freshHash(installed[x.role]) != s.rec.From.file(x.role).SHA256 {
				return nil, upgradeRefuse("template_changed", x.role+" installed template differs from record")
			}
		}
		// The committed lineage must still end at the record's base: the
		// stage's installed baseline is the one the switch replaces.
		if chain, e = s.a.upgradeChainFor(s.id); e != nil {
			return nil, e
		}
		if chain.headID() != s.rec.Base {
			return nil, upgradeRefuse("upgrade_lineage_mismatch", s.id+": committed lineage no longer ends at the record's base")
		}
		if e = chain.installedIs(installed); e != nil {
			return nil, e
		}
	}
	names, e := s.a.upgradeRegistered()
	if e != nil {
		return nil, e
	}
	if len(names) != len(s.rec.Instances) || (reverse && !s.a.upgradeCurrentSet(s.rec)) {
		return nil, upgradeRefuse("instance_set_changed", "registered instances differ from the record")
	}
	for i, x := range s.rec.Instances {
		if names[i] != x.Name {
			return nil, upgradeRefuse("instance_set_changed", x.Name+": not registered as recorded")
		}
		if !reverse {
			v, _, e := s.a.upgradeInstance(x.Name, installed, chain)
			if e != nil {
				return nil, e
			}
			if y := v.instance; y.PlanID != x.PlanID || y.PlanSHA256 != x.PlanSHA256 || y.ConfigSHA256 != x.ConfigSHA256 || y.UID != x.UID || y.GID != x.GID {
				return nil, upgradeRefuse("instance_set_changed", x.Name+": registration differs from the record")
			}
			continue
		}
		_, phase, e := s.a.upgradeInventoryOf(x)
		if e != nil {
			return nil, upgradeRefuse("instance_state_invalid", x.Name+": control state not readable as format 1")
		}
		switch phase {
		case "idle", "committed", "rolled_back", "failed":
		default:
			return nil, upgradeRefuse("runtime_update_in_progress", x.Name+": "+phase)
		}
	}
	units := map[string]string{}
	for _, x := range s.rec.Instances {
		u, e := s.svc.UpgradeUnits(s.ctx, x.Name)
		if e != nil {
			return nil, upgradeRefuse("instance_unit_unresolved", x.Name+": unit state unavailable")
		}
		class := upgradeClassify(u)
		switch {
		case class == "inactive" || class == "masked":
			units[x.Name] = class
		case class == "run":
			units[x.Name] = "run"
			if !reverse {
				if ready, e := s.a.host.Ready(s.ctx, x.Name); e != nil || !ready {
					return nil, upgradeRefuse("instance_not_ready", x.Name)
				}
			}
		case reverse && (class == "failed" || class == "transitional" || class == "job_pending"):
			// A supervisor meant to run that failed or is restarting is
			// run again on the from executable.
			units[x.Name] = "run"
		default:
			return nil, upgradeRefuse("instance_unit_unresolved", x.Name+": "+class)
		}
	}
	return units, nil
}

// upgradeOpenRecord finds the one unresolved record a switch or rollback may
// act on and refuses any other unresolved, partial or unknown entry.
func (a *freshAdmin) upgradeOpenRecord(id string) (*upgradeRecord, error) {
	list, exists, e := a.upgradeList()
	if e != nil {
		return nil, e
	}
	if !exists {
		return nil, upgradeRefuse("upgrade_missing", id)
	}
	if list.unknown > 0 || len(list.partial) > 0 {
		return nil, upgradeRefuse("upgrade_record_ambiguous", "interrupted stage or unexpected entry in upgrade record root")
	}
	found := false
	for _, p := range list.published {
		if p == id {
			found = true
			continue
		}
		if v := a.upgradeInspect(p, p); v.record == nil || !upgradeTerminal[v.record.Phase] {
			return nil, upgradeRefuse("upgrade_record_ambiguous", p+": another unresolved record")
		}
	}
	if !found {
		return nil, upgradeRefuse("upgrade_missing", id)
	}
	v := a.upgradeInspect(id, id)
	if v.record == nil || len(v.Findings) > 0 {
		detail := id
		if len(v.Findings) > 0 {
			detail += ": " + v.Findings[0]
		}
		return nil, upgradeRefuse("upgrade_record_damaged", detail)
	}
	return v.record, nil
}

// upgradeCross runs a switch or rollback under bootstrap/global.lock, which
// serializes it with stage, every other switch or rollback and admin
// reservation and staging for the whole command.
func (a *freshAdmin) upgradeCross(ctx context.Context, id string, reverse bool) (upgradeOutcome, error) {
	svc, ok := a.host.(upgradeServices)
	if !ok {
		return upgradeOutcome{}, upgradeRefuse("service_manager_unsupported", "the host adapter has no unit control")
	}
	var out upgradeOutcome
	e := a.global(func() error {
		r, e := a.upgradeOpenRecord(id)
		if e != nil {
			return e
		}
		d, e := a.fs.dir(upgradeBase+"/"+id, false, a.fs.uid, 0700)
		if e != nil {
			return upgradeRefuse("upgrade_record_damaged", id)
		}
		defer d.f.Close()
		s := &upgradeRun{a: a, ctx: ctx, svc: svc, id: id, rec: r, dir: d}
		defer s.release()
		if e = s.acknowledge(); e != nil {
			return e
		}
		if reverse {
			out, e = s.rollback()
		} else {
			out, e = s.forward()
		}
		out.Changed = out.Changed || s.changed
		if e != nil {
			out = s.outcome("")
		}
		return e
	})
	if e != nil {
		var r *upgradeRefusal
		switch {
		case errors.As(e, &r):
		case upgradeBusy(e):
			e = upgradeRefuse("busy", "bootstrap global lock held by another administration")
		default:
			e = upgradeRefuse("interrupted", id+": interrupted; rerun the same command; supervisor-upgrade-status shows the recorded phase")
		}
	}
	return out, e
}

// upgradeSwitchCLI prints one bounded JSON result. Exit 0 only when the
// command reached its own goal: verified for the switch, rolled_back for the
// rollback.
func (a *freshAdmin) upgradeSwitchCLI(ctx context.Context, cmd, id string, out, errOut io.Writer) int {
	reverse := cmd == upgradeRollbackCommand
	o, e := a.upgradeCross(ctx, id, reverse)
	view := a.upgradeInspect(id, id)
	view.Next = upgradeNext(view)
	started := o.Started
	if started == nil {
		started = []string{}
	}
	notes := o.Notes
	if notes == nil {
		notes = []upgradeFinding{}
	}
	m := map[string]any{"format": 1, "command": cmd, "upgrade_id": id, "phase": view.Phase, "state": view.State, "services_changed": o.Changed, "started": started, "notes": notes, "state_preserved": true, "network_state": "unverified", "next_action": view.Next}
	if view.Reason != "" {
		m["reason"] = view.Reason
	}
	if len(view.Repair) > 0 {
		m["repair"] = view.Repair
	}
	if view.Restore != nil {
		m["restore"] = view.Restore
	}
	if e != nil {
		var ref *upgradeRefusal
		errors.As(e, &ref)
		m["result"], m["refusal"], m["detail"] = "refused", ref.Code, ref.Detail
		printJSON(out, m)
		fmt.Fprintln(errOut, cmd+" refused: "+ref.Code+"; instance state preserved; use supervisor-upgrade-status --upgrade "+id)
		return 2
	}
	m["result"], m["retry"] = o.Result, o.Retry
	if e = printJSON(out, m); e != nil {
		return 2
	}
	if (!reverse && o.Result == "verified") || (reverse && o.Result == "rolled_back") {
		return 0
	}
	fmt.Fprintln(errOut, cmd+" ended "+o.Result+": "+o.Reason+"; instance state preserved; use supervisor-upgrade-status --upgrade "+id)
	return 2
}
