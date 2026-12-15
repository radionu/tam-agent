//go:build linux

package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
)

// In-place supervisor upgrade, staging and read-only status (F12-S5B1; the
// switch and rollback are in bootstrap_supervisor_switch_linux.go). Staging
// verifies the target bundle against its independently
// conveyed descriptor pin, proves that the installed host-wide executables
// and unit templates are the staged copies of every registered, armed plan,
// and publishes one complete host upgrade record with same-filesystem
// candidates next to the installed executables. It never stops, starts or
// switches a service and never writes instance state, configuration, plans,
// releases or the installed executables.
const (
	upgradeStageCommand  = "supervisor-upgrade-stage"
	upgradeStatusCommand = "supervisor-upgrade-status"
	// The record root is dot-prefixed: admin enumerations of the bootstrap
	// directory (including installed admins) treat every name that matches
	// the instance pattern as an instance plan.
	upgradeBase    = "/var/lib/tam-edge/bootstrap/.supervisor-upgrade"
	upgradeTemp    = ".tmp-"
	upgradeLibexec = "/usr/libexec"
	upgradeUnits   = "/etc/systemd/system"
)

// Host-wide executables replaced by the later switch, by descriptor role.
var upgradeExecutables = []struct{ role, name string }{{"admin", "tam-edge-admin"}, {"supervisor", "tam-edge-supervisor"}}

// Host-wide unit templates, which this slice requires to stay unchanged.
var upgradeTemplates = []struct{ role, name, installed string }{{"supervisor-unit", "tam-edge-supervisor@.service", "tam-edge-supervisor@.service"}, {"runtime-unit", "tam-edge-runtime@.service", "tam-edge@.service"}}

// Phases of the S5A host record. Stage writes "staged"; the switch and
// rollback write the others except "stopped" and "rb_stopped", which S5A
// named and which are recognized but never written: "stopping" and
// "rollback" record the stop decision with the unit intent instead.
// "restoring" records a decision to restart the originally running peers
// before a terminal phase (see upgradeRestore).
var upgradePhases = map[string]bool{"staged": true, "stopping": true, "restoring": true, "stopped": true, "boundary": true, "switched": true, "started": true, "verified": true, "committed": true, "rollback": true, "rb_stopped": true, "rb_boundary": true, "rb_switched": true, "rb_started": true, "rolled_back": true, "repair_required": true}

// Runtime journal phases. Only terminal ones permit a supervisor upgrade.
var upgradeJournalPhases = map[string]bool{"idle": true, "committed": true, "rolled_back": true, "failed": true, "downloading": true, "staged": true, "switching": true, "verifying": true, "rollback": true, "repair_required": true}

var upgradeTempName = regexp.MustCompile(`^\.tmp-[0-9a-f]{32}$`)

func upgradeCandidate(name, id string) string { return "." + name + "." + id }

// upgradeRefusal is a precise, fixed-vocabulary refusal. Detail carries only
// validated instance names, record ids, roles and known phases.
type upgradeRefusal struct{ Code, Detail string }

func (r *upgradeRefusal) Error() string { return r.Code + ": " + r.Detail }
func upgradeRefuse(code, detail string) error {
	return &upgradeRefusal{code, detail}
}

// upgradeBusy reports a nonblocking lock held by another administrator,
// supervisor admission or stage.
func upgradeBusy(e error) bool { return errors.Is(e, syscall.EWOULDBLOCK) }

type upgradeFile struct {
	Role   string `json:"role"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type upgradeSide struct {
	SourceCommit     string        `json:"source_commit"`
	DescriptorSHA256 []string      `json:"descriptor_sha256"`
	Files            []upgradeFile `json:"files"`
}
type upgradeInstance struct {
	Name           string `json:"name"`
	PlanID         string `json:"plan_id"`
	PlanSHA256     string `json:"plan_sha256"`
	ConfigSHA256   string `json:"config_sha256"`
	Adoption       bool   `json:"adoption"`
	UID            int    `json:"uid"`
	GID            int    `json:"gid"`
	JournalPhase   string `json:"journal_phase"`
	CurrentRelease string `json:"current_release"`
}

// upgradeRecord is upgrade.json, the host upgrade record.
type upgradeRecord struct {
	Format     int               `json:"format"`
	ID         string            `json:"id"`
	Phase      string            `json:"phase"`
	Repository string            `json:"repository"`
	Platform   string            `json:"platform"`
	From       upgradeSide       `json:"from"`
	To         upgradeSide       `json:"to"`
	Instances  []upgradeInstance `json:"instances"`
	Baseline   string            `json:"baseline_sha256"`
	StagedBy   string            `json:"staged_by"`
	// Written by the switch and rollback only; a staged record has none.
	// Units is the operator intent for the current crossing: "run" for a
	// supervisor that was running and is started again, "inactive" or
	// "masked" for one that is left stopped.
	Reason  string            `json:"reason,omitempty"`
	Units   map[string]string `json:"units,omitempty"`
	Repair  []upgradeFinding  `json:"repair,omitempty"`
	Restore *upgradeRestore   `json:"restore,omitempty"`
	// Base is the committed record whose "to" executables were the installed
	// baseline of this stage (F12-S5B4); empty for a stage from the plans'
	// staged copies. Commit is written only with phase "committed".
	Base   string         `json:"base,omitempty"`
	Commit *upgradeCommit `json:"commit,omitempty"`
}

// upgradeRestore is the durable restoration decision of phase "restoring":
// after a refusal at the forward boundary before any swap ("then"
// rolled_back) or a repair decision with the entry executables put back
// ("then" repair_required), the originally running peers are started again
// on the executables named by "installed". The terminal phase is recorded
// only when every eligible peer is local_ready; until then "pending" names
// each peer still not restored. "skipped" names peers the operator has since
// masked, disabled or unregistered, which are never started. The decision is
// kept on the terminal record as evidence.
type upgradeRestore struct {
	Then      string            `json:"then"`
	Code      string            `json:"code,omitempty"`
	Installed map[string]string `json:"installed"`
	Peers     []string          `json:"peers"`
	Pending   []upgradeFinding  `json:"pending,omitempty"`
	Skipped   []upgradeFinding  `json:"skipped,omitempty"`
}

var upgradeCode = regexp.MustCompile(`^[a-z_]{0,64}$`)

func (x *upgradeRestore) valid(r upgradeRecord) bool {
	if (x.Then != "rolled_back" && x.Then != "repair_required") || !upgradeCode.MatchString(x.Code) || len(x.Installed) != len(upgradeExecutables) || len(x.Peers) < 1 || len(x.Pending)+len(x.Skipped) > len(x.Peers) {
		return false
	}
	for _, e := range upgradeExecutables {
		if s := x.Installed[e.role]; s != "from" && s != "to" {
			return false
		}
	}
	prev := ""
	for _, p := range x.Peers {
		if p <= prev || r.Units[p] != "run" {
			return false
		}
		prev = p
	}
	for _, f := range append(append([]upgradeFinding(nil), x.Pending...), x.Skipped...) {
		if !f.valid() || f.Instance == "" {
			return false
		}
	}
	return true
}

// upgradeFinding names one instance and, where known, the store and record
// that a proof, revalidation or readiness check found.
type upgradeFinding struct {
	Instance string `json:"instance"`
	Kind     string `json:"kind"`
	Store    string `json:"store,omitempty"`
	Record   string `json:"record,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

var upgradeText = regexp.MustCompile(`^[ -~]{0,512}$`)

func (f upgradeFinding) valid() bool {
	return (f.Instance == "" || freshInstance(f.Instance)) && f.Kind != "" && upgradeText.MatchString(f.Kind) && upgradeText.MatchString(f.Store) && upgradeText.MatchString(f.Record) && upgradeText.MatchString(f.Detail)
}

var upgradeRecordFields = []string{"format", "id", "phase", "repository", "platform", "from", "to", "instances", "baseline_sha256", "staged_by"}

func upgradeSideValid(s upgradeSide, pins int) bool {
	if !bootstrapCommit.MatchString(s.SourceCommit) || len(s.DescriptorSHA256) < 1 || (pins > 0 && len(s.DescriptorSHA256) != pins) || len(s.Files) != len(upgradeExecutables)+len(upgradeTemplates) {
		return false
	}
	for _, p := range s.DescriptorSHA256 {
		if !bootstrapHash.MatchString(p) {
			return false
		}
	}
	for i, r := range upgradeRoles() {
		f := s.Files[i]
		if f.Role != r || f.Size < 1 || f.Size > 256<<20 || !bootstrapHash.MatchString(f.SHA256) {
			return false
		}
	}
	return true
}
func upgradeRoles() []string {
	out := []string{}
	for _, x := range upgradeExecutables {
		out = append(out, x.role)
	}
	for _, x := range upgradeTemplates {
		out = append(out, x.role)
	}
	return out
}
func (r upgradeRecord) valid(id string) bool {
	if r.Format != 1 || r.ID != id || !uuidV4.MatchString(r.ID) || !upgradePhases[r.Phase] || !repositoryPattern.MatchString(r.Repository) || (r.Platform != "linux-amd64" && r.Platform != "linux-arm64") || !upgradeSideValid(r.From, 0) || !upgradeSideValid(r.To, 1) || r.From.SourceCommit == r.To.SourceCommit || !bootstrapHash.MatchString(r.Baseline) || len(r.Instances) < 1 || len(r.Instances) > 4096 {
		return false
	}
	if r.StagedBy != "" && !bootstrapCommit.MatchString(r.StagedBy) {
		return false
	}
	for i := 2; i < len(r.To.Files); i++ {
		if r.To.Files[i] != r.From.Files[i] {
			return false
		}
	}
	prev := ""
	for _, v := range r.Instances {
		if !freshInstance(v.Name) || v.Name <= prev || !uuidV4.MatchString(v.PlanID) || !bootstrapHash.MatchString(v.PlanSHA256) || !bootstrapHash.MatchString(v.ConfigSHA256) || v.UID <= 0 || v.GID != v.UID || !upgradeJournalPhases[v.JournalPhase] || !digestPattern.MatchString(v.CurrentRelease) {
			return false
		}
		prev = v.Name
	}
	if !upgradeText.MatchString(r.Reason) || len(r.Repair) > 4096 || (r.Phase == "staged" && (r.Units != nil || r.Reason != "" || r.Repair != nil)) {
		return false
	}
	if r.Units != nil {
		if len(r.Units) != len(r.Instances) {
			return false
		}
		for _, v := range r.Instances {
			if u := r.Units[v.Name]; u != "run" && u != "inactive" && u != "masked" {
				return false
			}
		}
	}
	for _, f := range r.Repair {
		if !f.valid() {
			return false
		}
	}
	switch {
	case r.Base != "" && (!uuidV4.MatchString(r.Base) || r.Base == r.ID):
		return false
	case (r.Phase == "committed") != (r.Commit != nil):
		return false
	case r.Commit != nil && (r.Commit.Boundary < 1 || r.Commit.Boundary > 99 || r.Units == nil):
		return false
	case r.Phase == "restoring" && (r.Restore == nil || r.Units == nil):
		return false
	case r.Restore != nil && r.Phase != "restoring" && r.Phase != r.Restore.Then:
		return false
	case r.Restore != nil && !r.Restore.valid(r):
		return false
	}
	return true
}

// upgradeIntent is intent.json, the binding of a stage to its target
// descriptor pin, target bytes and installed bytes. It is written before the
// stage directory becomes discoverable, so every .tmp-<id> that a crash can
// leave names the only target that may complete it.
type upgradeIntent struct {
	Format int         `json:"format"`
	ID     string      `json:"id"`
	From   upgradeSide `json:"from"`
	To     upgradeSide `json:"to"`
	Base   string      `json:"base,omitempty"`
}

var upgradeIntentFields = []string{"format", "id", "from", "to"}

func (i upgradeIntent) valid(id string) bool {
	return i.Format == 1 && i.ID == id && uuidV4.MatchString(i.ID) && upgradeSideValid(i.From, 0) && upgradeSideValid(i.To, 1) && i.From.SourceCommit != i.To.SourceCommit && (i.Base == "" || (uuidV4.MatchString(i.Base) && i.Base != i.ID))
}
func upgradeIntentFor(t *upgradeTarget) []byte {
	return freshJSON(upgradeIntent{Format: 1, ID: t.record.ID, From: t.record.From, To: t.record.To, Base: t.record.Base})
}

// upgradeBound reports whether an intent binds the preflight's exact target,
// installed bytes and committed baseline.
func upgradeBound(i *upgradeIntent, t *upgradeTarget) bool {
	return bytes.Equal(freshJSON(i.From), freshJSON(t.record.From)) && bytes.Equal(freshJSON(i.To), freshJSON(t.record.To)) && i.Base == t.record.Base
}

func (s upgradeSide) file(role string) upgradeFile {
	for _, f := range s.Files {
		if f.Role == role {
			return f
		}
	}
	return upgradeFile{}
}

// upgradeBaseline is baseline.json: an advisory read-only scan of each
// instance while its writers may run. It is evidence for the operator, not
// the boundary proof; the later switch captures the authoritative inventory
// under the S5A fence.
type upgradeBaseline struct {
	Format    int                       `json:"format"`
	Advisory  bool                      `json:"advisory"`
	Instances []upgradeInstanceBaseline `json:"instances"`
}
type upgradeInstanceBaseline struct {
	Name     string            `json:"name"`
	Identity map[string]string `json:"identity"`
	Counters map[string]int64  `json:"counters"`
	Files    map[string]string `json:"files"`
}

type upgradeStageInput struct{ descriptor, pin, bundle, repository string }

// upgradeTarget is the verified outcome of a preflight; nothing is written.
type upgradeTarget struct {
	raw      []byte
	blobs    map[string][]byte // target admin and supervisor
	from     map[string][]byte // installed admin and supervisor
	record   upgradeRecord
	baseline []byte
}

// upgradeInstalled reads the installed host-wide executables and templates
// with their exact modes. A missing file is reported separately.
func (a *freshAdmin) upgradeInstalled() (map[string][]byte, error) {
	out := map[string][]byte{}
	read := func(path, name, role string, mode os.FileMode) error {
		d, e := a.fs.dir(path, false, a.fs.uid, 0755)
		if e != nil {
			return upgradeRefuse("installed_globals_missing", role)
		}
		defer d.f.Close()
		h, e := d.open(name, syscall.O_RDONLY, 0)
		if e != nil {
			return upgradeRefuse("installed_globals_missing", role)
		}
		defer h.Close()
		st, e := h.Stat()
		if e != nil || st.Mode().Perm() != mode {
			return upgradeRefuse("installed_globals_mismatch", role+" mode")
		}
		b, e := io.ReadAll(io.LimitReader(h, 256<<20+1))
		if e != nil || len(b) > 256<<20 {
			return upgradeRefuse("installed_globals_mismatch", role)
		}
		out[role] = b
		return nil
	}
	for _, x := range upgradeExecutables {
		if e := read(upgradeLibexec, x.name, x.role, 0555); e != nil {
			return nil, e
		}
	}
	for _, x := range upgradeTemplates {
		if e := read(upgradeUnits, x.installed, x.role, 0644); e != nil {
			return nil, e
		}
	}
	return out, nil
}

// upgradeRegistered enumerates registered instances: every configuration in
// /etc/tam-edge/instances must have a bootstrap plan directory and the
// reverse. Interrupted unpublished temporary entries and the archive and
// upgrade roots are not instances; any other entry is ambiguous.
func (a *freshAdmin) upgradeRegistered() ([]string, error) {
	configs := map[string]bool{}
	d, e := a.fs.dir("/etc/tam-edge/instances", false, a.fs.uid, 0700)
	if os.IsNotExist(e) {
		return nil, upgradeRefuse("no_instances", "no instance configuration directory")
	}
	if e != nil {
		return nil, upgradeRefuse("instance_set_mismatch", "unsafe instance configuration directory")
	}
	entries, e := d.f.ReadDir(4097)
	d.f.Close()
	if (e != nil && e != io.EOF) || len(entries) > 4096 {
		return nil, upgradeRefuse("instance_set_mismatch", "unreadable instance configuration directory")
	}
	for _, n := range entries {
		name, ok := strings.CutSuffix(n.Name(), ".json")
		switch {
		case ok && freshInstance(name) && n.Type().IsRegular():
			configs[name] = true
		case upgradeTempName.MatchString(n.Name()) && n.Type().IsRegular():
		default:
			return nil, upgradeRefuse("instance_set_mismatch", "unexpected entry in instance configuration directory")
		}
	}
	plans := map[string]bool{}
	b, e := a.fs.dir("/var/lib/tam-edge/bootstrap", false, a.fs.uid, 0700)
	if e != nil {
		return nil, upgradeRefuse("instance_set_mismatch", "bootstrap directory unavailable")
	}
	entries, e = b.f.ReadDir(4097)
	b.f.Close()
	if (e != nil && e != io.EOF) || len(entries) > 4096 {
		return nil, upgradeRefuse("instance_set_mismatch", "unreadable bootstrap directory")
	}
	for _, n := range entries {
		name := n.Name()
		switch {
		case freshInstance(name) && n.IsDir():
			plans[name] = true
		case name == "global.lock" && n.Type().IsRegular():
		case (name == ".abandoned" || name == ".supervisor-upgrade") && n.IsDir():
		case strings.HasPrefix(name, upgradeTemp) && uuidV4.MatchString(strings.TrimPrefix(name, upgradeTemp)) && n.IsDir():
			// An interrupted instance stage that was never published.
		default:
			return nil, upgradeRefuse("instance_set_mismatch", "unexpected entry in bootstrap directory")
		}
	}
	names := []string{}
	for n := range configs {
		if !plans[n] {
			return nil, upgradeRefuse("instance_set_mismatch", n+": configuration without bootstrap plan")
		}
		names = append(names, n)
	}
	for n := range plans {
		if !configs[n] {
			return nil, upgradeRefuse("instance_set_mismatch", n+": bootstrap plan without configuration")
		}
	}
	if len(names) == 0 {
		return nil, upgradeRefuse("no_instances", "no registered instance")
	}
	sort.Strings(names)
	return names, nil
}

// upgradePreflight validates the target bundle, the installed globals against
// every registered armed plan (or, after a commit, against the committed
// lineage), and each instance's read-only state. It writes nothing and
// changes no service.
func (a *freshAdmin) upgradePreflight(ctx context.Context, in upgradeStageInput, chain *upgradeChain) (*upgradeTarget, error) {
	desc, raw, blobs, part, e := a.verifyBundle(in.descriptor, in.pin, in.bundle, in.repository)
	if e != nil {
		return nil, upgradeRefuse(map[string]string{"descriptor": "descriptor_unverified", "bundle": "bundle_unverified", "template": "template_changed"}[part], "target "+part)
	}
	installed, e := a.upgradeInstalled()
	if e != nil {
		return nil, e
	}
	if e = chain.installedIs(installed); e != nil {
		return nil, e
	}
	// The verified target templates equal the compiled-in templates; the
	// installed ones must equal them too (unit replacement is a later slice).
	for _, x := range upgradeTemplates {
		if !bytes.Equal(installed[x.role], blobs[x.name]) {
			return nil, upgradeRefuse("template_changed", x.role+" installed template differs from target")
		}
	}
	names, e := a.upgradeRegistered()
	if e != nil {
		return nil, e
	}
	t := &upgradeTarget{raw: raw, blobs: map[string][]byte{}, from: map[string][]byte{}}
	rec := upgradeRecord{Format: 1, Phase: "staged", Repository: desc.Repository, Platform: desc.Platform, StagedBy: BootstrapBuildCommit}
	if !bootstrapCommit.MatchString(rec.StagedBy) {
		rec.StagedBy = ""
	}
	rec.To = upgradeSide{SourceCommit: desc.SourceCommit, DescriptorSHA256: []string{in.pin}}
	rec.From = upgradeSide{DescriptorSHA256: []string{}}
	for _, x := range upgradeExecutables {
		b := blobs[x.name]
		t.blobs[x.role] = b
		rec.To.Files = append(rec.To.Files, upgradeFile{x.role, int64(len(b)), freshHash(b)})
		t.from[x.role] = installed[x.role]
		rec.From.Files = append(rec.From.Files, upgradeFile{x.role, int64(len(installed[x.role])), freshHash(installed[x.role])})
	}
	for _, x := range upgradeTemplates {
		f := upgradeFile{x.role, int64(len(installed[x.role])), freshHash(installed[x.role])}
		rec.To.Files = append(rec.To.Files, f)
		rec.From.Files = append(rec.From.Files, f)
	}
	pins := map[string]bool{}
	baseline := upgradeBaseline{Format: 1, Advisory: true}
	// Every plan was staged from one source. After a commit that source is
	// the lineage root's "from" side, not the installed executables.
	planCommit := ""
	if chain != nil {
		planCommit = chain.root.From.SourceCommit
	}
	for _, name := range names {
		v, b, e := a.upgradeInstance(name, installed, chain)
		if e != nil {
			return nil, e
		}
		if planCommit == "" {
			planCommit = v.commit
		}
		if v.commit != planCommit || v.repository != desc.Repository || v.platform != desc.Platform || (chain != nil && !slices.Contains(chain.root.From.DescriptorSHA256, v.pin)) {
			return nil, upgradeRefuse("source_binding_mismatch", name+": plan source differs from other plans, the committed lineage or target")
		}
		pins[v.pin] = true
		rec.Instances = append(rec.Instances, v.instance)
		baseline.Instances = append(baseline.Instances, b)
	}
	if chain == nil {
		rec.From.SourceCommit = planCommit
		for p := range pins {
			rec.From.DescriptorSHA256 = append(rec.From.DescriptorSHA256, p)
		}
		sort.Strings(rec.From.DescriptorSHA256)
	} else {
		// The installed bytes are exactly the head's "to" side (installedIs),
		// so the new "from" side is that side, which links the lineage.
		read := rec.From.Files
		rec.Base = chain.head.ID
		rec.From = upgradeSide{SourceCommit: chain.head.To.SourceCommit, DescriptorSHA256: slices.Clone(chain.head.To.DescriptorSHA256), Files: slices.Clone(chain.head.To.Files)}
		if !bytes.Equal(freshJSON(rec.From.Files), freshJSON(read)) {
			return nil, upgradeRefuse("installed_globals_mismatch", "installed executables are not the committed baseline")
		}
		if desc.Repository != chain.head.Repository || desc.Platform != chain.head.Platform {
			return nil, upgradeRefuse("source_binding_mismatch", "target repository or platform differs from the committed lineage")
		}
	}
	if rec.From.SourceCommit == rec.To.SourceCommit {
		return nil, upgradeRefuse("target_already_installed", "target source commit is installed")
	}
	// Readiness is a read-only probe of each running supervisor.
	for _, name := range names {
		ready, e := a.host.Ready(ctx, name)
		if e != nil || !ready {
			return nil, upgradeRefuse("instance_not_ready", name)
		}
	}
	t.baseline = freshJSON(baseline)
	rec.Baseline = freshHash(t.baseline)
	t.record = rec
	return t, nil
}

type upgradeInstanceFacts struct {
	instance                          upgradeInstance
	commit, pin, repository, platform string
}

// upgradeInstance checks one registered instance: a bootstrap-bound config
// admitted by the supervisor startup gate (armed plan, armed adoption
// transaction), installed globals equal to the plan's staged copies, valid
// read-only broker state and a terminal runtime journal phase. With a
// committed lineage the plan's staged admin and supervisor must instead be
// the lineage root's "from" bytes, and only its staged unit templates are
// compared with the installed ones.
func (a *freshAdmin) upgradeInstance(name string, installed map[string][]byte, chain *upgradeChain) (upgradeInstanceFacts, upgradeInstanceBaseline, error) {
	var out upgradeInstanceFacts
	var base upgradeInstanceBaseline
	configs, e := a.fs.dir("/etc/tam-edge/instances", false, a.fs.uid, 0700)
	if e != nil {
		return out, base, upgradeRefuse("instance_set_mismatch", "instance configuration directory unavailable")
	}
	raw, e := configs.read(name+".json", 8192)
	configs.f.Close()
	var cfg managedConfig
	if e != nil || closedJSON(raw, &cfg) != nil || cfg.Instance != name {
		return out, base, upgradeRefuse("instance_unsupported", name+": unreadable configuration")
	}
	if cfg.BootstrapID == "" || cfg.BootstrapPlan == "" {
		return out, base, upgradeRefuse("instance_unsupported", name+": configuration is not bound to a bootstrap plan")
	}
	if e = authorizeBootstrapAt(a.fs, cfg); e != nil {
		if upgradeBusy(e) {
			return out, base, upgradeRefuse("busy", name+": bootstrap plan lease held")
		}
		return out, base, upgradeRefuse("instance_unsupported", name+": plan not armed or configuration not bound to it")
	}
	e = a.transaction(name, cfg.BootstrapID, func(d *managedDir, p *freshPlan, r *freshRecord) error {
		for _, f := range p.Descriptor.Files {
			want, ok := "", false
			if b, has := installed[f.Role]; has {
				want, ok = freshHash(b), true
			}
			if chain != nil && (f.Role == "admin" || f.Role == "supervisor") {
				want = chain.root.From.file(f.Role).SHA256
			}
			if ok && want != f.SHA256 {
				return upgradeRefuse("installed_globals_mismatch", name+": installed "+f.Role+" differs from plan")
			}
		}
		if chain == nil {
			if e := a.installedGlobals(d, p, true); e != nil {
				return upgradeRefuse("installed_globals_mismatch", name+": plan staged copy or installed mode differs")
			}
		} else if e := chain.planCopies(d, installed); e != nil {
			return upgradeRefuse("installed_globals_mismatch", name+": plan staged copy differs from the committed lineage root or installed templates")
		}
		out.commit, out.pin, out.repository, out.platform = p.Descriptor.SourceCommit, p.DescriptorPin, p.Descriptor.Repository, p.Descriptor.Platform
		out.instance = upgradeInstance{Name: name, PlanID: p.ID, PlanSHA256: r.Plan, ConfigSHA256: freshHash(raw), Adoption: p.Source != "", UID: r.UID, GID: r.GID}
		return nil
	})
	if e != nil {
		var r *upgradeRefusal
		if errors.As(e, &r) {
			return out, base, e
		}
		if upgradeBusy(e) {
			return out, base, upgradeRefuse("busy", name+": bootstrap plan lease held")
		}
		return out, base, upgradeRefuse("instance_unsupported", name+": plan unreadable")
	}
	control, e := a.fs.dir("/var/lib/tam-edge/control/"+name, false, a.fs.uid, 0700)
	if e != nil {
		return out, base, upgradeRefuse("instance_state_invalid", name+": control directory")
	}
	defer control.f.Close()
	releases, e := a.fs.dir("/opt/tam-edge/releases", false, a.fs.uid, 0755)
	if e != nil {
		return out, base, upgradeRefuse("instance_state_invalid", name+": release directory")
	}
	defer releases.f.Close()
	// Broker load only reads; the running supervisor keeps control.lock.
	b := managedBroker{cfg: cfg, control: control, releases: releases, trust: mustFreshTrust(cfg.PublisherKeys)}
	if e = b.load(); e != nil {
		return out, base, upgradeRefuse("instance_state_invalid", name+": control state")
	}
	if !upgradeJournalPhases[b.j.Phase] {
		return out, base, upgradeRefuse("instance_state_invalid", name+": unknown runtime journal phase")
	}
	switch b.j.Phase {
	case "idle", "committed", "rolled_back", "failed":
	default:
		return out, base, upgradeRefuse("runtime_update_in_progress", name+": "+b.j.Phase)
	}
	out.instance.JournalPhase = b.j.Phase
	out.instance.CurrentRelease = b.j.Current.Digest
	if b.state.Counter > math.MaxInt64 {
		return out, base, upgradeRefuse("instance_state_invalid", name+": counter")
	}
	key, e := control.read("identity.key", 4096)
	if e != nil {
		return out, base, upgradeRefuse("instance_state_invalid", name+": identity key")
	}
	base = upgradeInstanceBaseline{Name: name,
		Identity: map[string]string{"registration_id": b.state.RegistrationID, "device_id": b.state.DeviceID, "customer_id": b.state.CustomerID, "key_thumbprint": b.state.KeyThumbprint, "identity_key_sha256": freshHash(key), "config_sha256": freshHash(raw), "plan_sha256": out.instance.PlanSHA256, "journal_phase": b.j.Phase, "journal_current": b.j.Current.Digest, "journal_highest": b.j.Highest, "journal_highest_digest": b.j.HighestDigest},
		Counters: map[string]int64{"counter": int64(b.state.Counter), "policy": b.high.Policy, "report": b.high.Report, "report_dropped": b.high.Dropped, "report_outbox": int64(len(b.high.Outbox))},
		Files:    map[string]string{}}
	if e = upgradeScan(control.f, "control/", 0, base.Files); e != nil {
		return out, base, upgradeRefuse("baseline_unreadable", name+": control directory")
	}
	runtime, e := a.fs.dir("/var/lib/tam-edge/runtime/"+name, false, uint32(out.instance.UID), 0700)
	if e != nil {
		return out, base, upgradeRefuse("instance_state_invalid", name+": runtime directory")
	}
	defer runtime.f.Close()
	if e = upgradeScan(runtime.f, "runtime/", 0, base.Files); e != nil {
		return out, base, upgradeRefuse("baseline_unreadable", name+": runtime directory")
	}
	return out, base, nil
}

// upgradeScan records the SHA-256 of every regular file below dir without
// following links. Live writers may remove files during the scan; a vanished
// name is skipped because the scan is advisory.
func upgradeScan(dir *os.File, prefix string, depth int, out map[string]string) error {
	fd, e := syscall.Openat(int(dir.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	list := os.NewFile(uintptr(fd), prefix)
	names, e := list.Readdirnames(100001)
	list.Close()
	if (e != nil && e != io.EOF) || len(names) > 100000 {
		return errBootstrap
	}
	sort.Strings(names)
	for _, n := range names {
		if len(out) >= 100000 {
			return errBootstrap
		}
		fd, e := syscall.Openat(int(dir.Fd()), n, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		switch {
		case e == syscall.ENOENT:
			continue
		case e == syscall.ELOOP:
			out[prefix+n] = "symlink"
			continue
		case e == syscall.ENXIO:
			out[prefix+n] = "special"
			continue
		case e != nil:
			return e
		}
		f := os.NewFile(uintptr(fd), n)
		var st syscall.Stat_t
		if e = syscall.Fstat(fd, &st); e == nil {
			switch st.Mode & syscall.S_IFMT {
			case syscall.S_IFDIR:
				if depth >= 4 {
					e = errBootstrap
				} else {
					e = upgradeScan(f, prefix+n+"/", depth+1, out)
				}
			case syscall.S_IFREG:
				h := sha256.New()
				var c int64
				c, e = io.Copy(h, io.LimitReader(f, 64<<20+1))
				if e == nil && c > 64<<20 {
					e = errBootstrap
				}
				out[prefix+n] = hex.EncodeToString(h.Sum(nil))
			default:
				out[prefix+n] = "special"
			}
		}
		f.Close()
		if e != nil {
			return e
		}
	}
	return nil
}

// upgradeEntries lists the record root without creating it: published record
// directories by id, unpublished temporary directories by id, a count of
// interrupted reservation scratch directories (random .tmp-<hex> names that
// hold at most an intent and were never renamed to a stage id) and a count of
// entries that are none of these.
type upgradeEntries struct {
	published []string
	partial   []string
	scratch   int
	unknown   int
}

func (a *freshAdmin) upgradeList() (upgradeEntries, bool, error) {
	var out upgradeEntries
	d, e := a.fs.dir(upgradeBase, false, a.fs.uid, 0700)
	if os.IsNotExist(e) {
		return out, false, nil
	}
	if e != nil {
		return out, true, upgradeRefuse("upgrade_record_ambiguous", "unsafe upgrade record root")
	}
	entries, e := d.f.ReadDir(4097)
	d.f.Close()
	if (e != nil && e != io.EOF) || len(entries) > 4096 {
		return out, true, upgradeRefuse("upgrade_record_ambiguous", "unreadable upgrade record root")
	}
	for _, n := range entries {
		name := n.Name()
		switch {
		case uuidV4.MatchString(name) && n.IsDir():
			out.published = append(out.published, name)
		case strings.HasPrefix(name, upgradeTemp) && uuidV4.MatchString(strings.TrimPrefix(name, upgradeTemp)) && n.IsDir():
			out.partial = append(out.partial, strings.TrimPrefix(name, upgradeTemp))
		case upgradeTempName.MatchString(name) && n.IsDir():
			out.scratch++
		default:
			out.unknown++
		}
	}
	sort.Strings(out.published)
	sort.Strings(out.partial)
	return out, true, nil
}

// upgradeView is the read-only inspection of one record directory.
type upgradeView struct {
	ID         string   `json:"id"`
	State      string   `json:"state"`
	Phase      string   `json:"phase,omitempty"`
	FromCommit string   `json:"from_commit,omitempty"`
	ToCommit   string   `json:"to_commit,omitempty"`
	Descriptor string   `json:"descriptor_sha256,omitempty"`
	Instances  []string `json:"instances,omitempty"`
	Installed  string   `json:"installed,omitempty"`
	Candidates string   `json:"candidates,omitempty"`
	Current    *bool    `json:"instances_current,omitempty"`
	Findings   []string `json:"findings,omitempty"`
	Notes      []string `json:"notes,omitempty"`
	// Switch and rollback progress, read from the record and its
	// boundaries/ evidence without locks.
	Reason     string                `json:"reason,omitempty"`
	Units      map[string]string     `json:"units,omitempty"`
	Repair     []upgradeFinding      `json:"repair,omitempty"`
	Restore    *upgradeRestore       `json:"restore,omitempty"`
	Boundaries []upgradeBoundaryView `json:"boundaries,omitempty"`
	Base       string                `json:"base_upgrade,omitempty"`
	Commit     *upgradeCommit        `json:"commit,omitempty"`
	Next       string                `json:"next_action"`
	record     *upgradeRecord
}

// upgradeFiles names the exact content of a complete record directory.
var upgradeFiles = map[string][]string{"": {"baseline.json", "from", "intent.json", "to", "upgrade.json"}, "from": {"tam-edge-admin", "tam-edge-supervisor"}, "to": {"descriptor.json", "tam-edge-admin", "tam-edge-supervisor"}}

// upgradeInspect verifies a record directory read-only: exact entries, the
// record, its baseline, the retained from/to bytes, the target descriptor,
// the same-filesystem candidates and which bytes are installed.
func (a *freshAdmin) upgradeInspect(dirName, id string) upgradeView {
	v := upgradeView{ID: id, State: "damaged"}
	find := func(s string) { v.Findings = append(v.Findings, s) }
	d, e := a.fs.dir(upgradeBase+"/"+dirName, false, a.fs.uid, 0700)
	if e != nil {
		find("record directory unsafe or unreadable")
		return v
	}
	defer d.f.Close()
	dirs := map[string]*managedDir{"": d}
	for _, sub := range []string{"from", "to"} {
		x, e := a.fs.dir(upgradeBase+"/"+dirName+"/"+sub, false, a.fs.uid, 0700)
		if e != nil {
			find(sub + " directory missing or unsafe")
			continue
		}
		defer x.f.Close()
		dirs[sub] = x
	}
	for sub, want := range upgradeFiles {
		x := dirs[sub]
		if x == nil {
			continue
		}
		fd, e := syscall.Openat(int(x.f.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if e != nil {
			find("unreadable directory")
			continue
		}
		list := os.NewFile(uintptr(fd), sub)
		names, e := list.Readdirnames(65)
		list.Close()
		if e != nil && e != io.EOF {
			find("unreadable directory")
			continue
		}
		have := map[string]bool{}
		for _, n := range names {
			have[n] = true
		}
		for _, n := range want {
			if !have[n] {
				find("missing " + strings.TrimPrefix(sub+"/"+n, "/"))
			}
			delete(have, n)
		}
		for n := range have {
			if sub == "" && n == "boundaries" {
				// Switch and rollback evidence, checked by upgradeBoundaryViews.
				continue
			}
			if upgradeTempName.MatchString(n) {
				v.Notes = append(v.Notes, "interrupted temporary file in "+strings.TrimPrefix(sub+"/", "/"))
			} else {
				find("unexpected entry in " + strings.TrimPrefix(sub+"/", "/"))
			}
		}
	}
	raw, e := d.read("upgrade.json", 1<<20)
	var r upgradeRecord
	if e != nil || requiredObject(raw, upgradeRecordFields) != nil || bootstrapClosedJSON(raw, &r) != nil || !r.valid(id) {
		find("upgrade.json missing or invalid")
		sort.Strings(v.Findings)
		return v
	}
	v.record = &r
	v.Phase, v.FromCommit, v.ToCommit, v.Descriptor = r.Phase, r.From.SourceCommit, r.To.SourceCommit, r.To.DescriptorSHA256[0]
	for _, x := range r.Instances {
		v.Instances = append(v.Instances, x.Name)
	}
	if b, e := d.read("baseline.json", 64<<20); e != nil || freshHash(b) != r.Baseline {
		find("baseline.json differs from record")
	}
	if b, e := d.read("intent.json", 64<<10); e != nil || !bytes.Equal(b, freshJSON(upgradeIntent{Format: 1, ID: id, From: r.From, To: r.To, Base: r.Base})) {
		find("intent.json differs from record")
	}
	check := func(sub, name string, f upgradeFile) {
		x := dirs[sub]
		if x == nil {
			return
		}
		b, e := x.read(name, f.Size)
		if e != nil || int64(len(b)) != f.Size || freshHash(b) != f.SHA256 {
			find(sub + "/" + name + " differs from record")
		}
	}
	for _, x := range upgradeExecutables {
		check("from", x.name, r.From.file(x.role))
		check("to", x.name, r.To.file(x.role))
	}
	if x := dirs["to"]; x != nil {
		b, e := x.read("descriptor.json", 64<<10)
		desc, er := parseBootstrapDescriptor(b)
		if e != nil || er != nil || freshHash(b) != r.To.DescriptorSHA256[0] || desc.SourceCommit != r.To.SourceCommit || desc.Repository != r.Repository || desc.Platform != r.Platform {
			find("to/descriptor.json differs from record")
		} else {
			for _, f := range desc.Files {
				if w := r.To.file(f.Role); w.SHA256 != f.SHA256 || w.Size != f.Size {
					find("to/descriptor.json " + f.Role + " differs from record")
				}
			}
		}
	}
	// Candidates exist from staging until the switch consumes them.
	v.Candidates = "verified"
	lib, e := a.fs.dir(upgradeLibexec, false, a.fs.uid, 0755)
	if e != nil {
		find("installed executable directory unavailable")
		v.Candidates = "unverified"
	} else {
		defer lib.f.Close()
		var libst syscall.Stat_t
		syscall.Fstat(int(lib.f.Fd()), &libst)
		if r.Phase == "staged" {
			for _, x := range upgradeExecutables {
				f := r.To.file(x.role)
				h, e := lib.open(upgradeCandidate(x.name, id), syscall.O_RDONLY, 0)
				if e != nil {
					find("candidate " + x.role + " missing or unsafe")
					v.Candidates = "incomplete"
					continue
				}
				var st syscall.Stat_t
				syscall.Fstat(int(h.Fd()), &st)
				b, er := io.ReadAll(io.LimitReader(h, f.Size+1))
				h.Close()
				if er != nil || st.Mode&07777 != 0555 || st.Dev != libst.Dev || int64(len(b)) != f.Size || freshHash(b) != f.SHA256 {
					find("candidate " + x.role + " differs from record")
					v.Candidates = "incomplete"
				}
			}
		} else {
			v.Candidates = "not_applicable"
		}
		v.Installed = a.upgradeInstalledSide(lib, &r)
	}
	// Each phase fixes which side is installed, except while a crossing is
	// in progress, when the per-file renames may leave either side or both.
	want := upgradeInstalledWant[r.Phase]
	if r.Phase == "restoring" {
		want = upgradeSideName(r.Restore.Installed)
	}
	if want != "" && v.Installed != want {
		find("installed executables are not the recorded " + want + " bytes")
	} else if want == "" && !upgradeTerminal[r.Phase] && v.Installed != "from" && v.Installed != "to" && v.Installed != "mixed" {
		find("installed executables are neither the recorded from nor to bytes")
	}
	v.Reason, v.Units, v.Repair, v.Restore, v.Base, v.Commit = r.Reason, r.Units, r.Repair, r.Restore, r.Base, r.Commit
	v.Boundaries = a.upgradeBoundaryViews(id, dirs[""], find)
	if r.Commit != nil {
		if f := upgradeCommitEvidence(d, id, &r, v.Boundaries); f != "" {
			find(f)
		}
	}
	sort.Strings(v.Findings)
	if len(v.Findings) == 0 {
		v.State = r.Phase
	}
	return v
}

// upgradeSideName names a role -> side map as installedSide would.
func upgradeSideName(side map[string]string) string {
	if side["admin"] == side["supervisor"] {
		return side["admin"]
	}
	return "mixed"
}

// upgradeInstalledSide classifies the installed admin and supervisor bytes:
// from, to, mixed (one of each), or other/missing when either file is
// neither side.
func (a *freshAdmin) upgradeInstalledSide(lib *managedDir, r *upgradeRecord) string {
	side, unknown := "", ""
	for _, x := range upgradeExecutables {
		b, e := lib.read(x.name, 256<<20)
		got := "missing"
		if e == nil {
			switch freshHash(b) {
			case r.From.file(x.role).SHA256:
				got = "from"
			case r.To.file(x.role).SHA256:
				got = "to"
			default:
				got = "other"
			}
		}
		if got != "from" && got != "to" && unknown == "" {
			unknown = got
		}
		if side == "" {
			side = got
		} else if side != got {
			side = "mixed"
		}
	}
	if unknown != "" {
		return unknown
	}
	return side
}

// upgradeCurrentSet compares the record's instance set with the registered
// set read without leases or locks, so a running supervisor is never delayed.
func (a *freshAdmin) upgradeCurrentSet(r *upgradeRecord) bool {
	configs, e := a.fs.dir("/etc/tam-edge/instances", false, a.fs.uid, 0700)
	if e != nil {
		return false
	}
	defer configs.f.Close()
	entries, e := configs.f.ReadDir(4097)
	if e != nil && e != io.EOF {
		return false
	}
	names := []string{}
	for _, n := range entries {
		if name, ok := strings.CutSuffix(n.Name(), ".json"); ok && freshInstance(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) != len(r.Instances) {
		return false
	}
	for i, x := range r.Instances {
		if names[i] != x.Name {
			return false
		}
		raw, e := configs.read(x.Name+".json", 8192)
		if e != nil || freshHash(raw) != x.ConfigSHA256 {
			return false
		}
		d, e := a.fs.dir(freshBase+x.Name, false, a.fs.uid, 0700)
		if e != nil {
			return false
		}
		b, e := d.read("fresh.json", 4096)
		d.f.Close()
		var fr freshRecord
		if e != nil || bootstrapClosedJSON(b, &fr) != nil || fr.Plan != x.PlanSHA256 || fr.ID != x.PlanID || fr.Phase != "startup_armed" {
			return false
		}
	}
	return true
}

// upgradeMatches reports whether a record stages the same target from the
// same installed bytes for the same registered instances as a preflight.
func upgradeMatches(r *upgradeRecord, t *upgradeTarget) bool {
	if r.Base != t.record.Base || r.To.DescriptorSHA256[0] != t.record.To.DescriptorSHA256[0] || !bytes.Equal(freshJSON(r.From), freshJSON(t.record.From)) || !bytes.Equal(freshJSON(r.To), freshJSON(t.record.To)) || len(r.Instances) != len(t.record.Instances) {
		return false
	}
	for i, x := range r.Instances {
		y := t.record.Instances[i]
		if x.Name != y.Name || x.PlanID != y.PlanID || x.PlanSHA256 != y.PlanSHA256 || x.ConfigSHA256 != y.ConfigSHA256 || x.UID != y.UID {
			return false
		}
	}
	return true
}

// upgradeStageResult is the outcome reported by stage.
type upgradeStageResult struct {
	ID        string
	Retry     bool
	Resumed   bool
	Record    upgradeRecord
	Instances []string
}

// upgradeStage publishes one complete staged host upgrade record. The whole
// command holds bootstrap/global.lock, which also serializes admin
// reservation, staging and publication, so concurrent stages refuse busy.
//
// Publication order, after the free-space preflight: a scratch directory
// receives intent.json and is renamed to .tmp-<id>, so the stage is bound to
// its target from the moment it can be found. .tmp-<id> then receives the
// retained to/ and from/ bytes and the target descriptor, then the candidates
// /usr/libexec/.tam-edge-{admin,supervisor}.<id> are published (root 0555,
// same directory and therefore same filesystem as the installed files), then
// baseline.json and upgrade.json. Everything is read back, the directory is
// renamed to <id> without replacement, every record file, directory, parent
// and candidate is synced and the published record is read back again. A
// record is therefore published only complete and acknowledged only durable.
// An interrupted publication leaves .tmp-<id>, which a rerun with the bound
// target verifies byte for byte and completes with the same id; any other
// target, or an unbound .tmp-<id>, refuses.
func (a *freshAdmin) upgradeStage(ctx context.Context, in upgradeStageInput) (upgradeStageResult, error) {
	var out upgradeStageResult
	e := a.global(func() error {
		list, _, e := a.upgradeList()
		if e != nil {
			return e
		}
		if list.unknown > 0 {
			return upgradeRefuse("upgrade_record_ambiguous", "unexpected entry in upgrade record root")
		}
		if len(list.partial) > 1 || (len(list.partial) > 0 && len(list.published) > 0 && a.upgradeAnyOpen(list.published)) {
			return upgradeRefuse("upgrade_record_ambiguous", "more than one unresolved stage")
		}
		var staged *upgradeView
		committed := []upgradeView{}
		for _, id := range list.published {
			v := a.upgradeInspect(id, id)
			if v.record == nil {
				return upgradeRefuse("upgrade_record_ambiguous", id+": record unreadable")
			}
			switch v.record.Phase {
			case "rolled_back":
				continue
			case "committed":
				committed = append(committed, v)
			case "repair_required":
				return upgradeRefuse("upgrade_repair_unresolved", id)
			case "staged":
				if staged != nil || v.record.To.DescriptorSHA256[0] != in.pin {
					return upgradeRefuse("upgrade_unresolved", id+": staged")
				}
				staged = &v
			default:
				return upgradeRefuse("upgrade_unresolved", id+": "+v.record.Phase)
			}
		}
		// After a commit the newest committed record of one verified lineage
		// is the installed baseline (S5A §2.1); it must be durable before a
		// stage relies on it.
		chain, e := upgradeLineage(committed)
		if e != nil {
			return e
		}
		if chain != nil {
			if e = a.upgradeAcknowledge(chain.head.ID); e != nil {
				return e
			}
		}
		t, e := a.upgradePreflight(ctx, in, chain)
		if e != nil {
			return e
		}
		if staged != nil {
			if !upgradeMatches(staged.record, t) {
				return upgradeRefuse("upgrade_unresolved", staged.ID+": staged for a different installed state or instance set")
			}
			if len(staged.Findings) > 0 {
				return upgradeRefuse("upgrade_record_damaged", staged.ID)
			}
			// An earlier run may have renamed the record and stopped before
			// its parents were synced: a retry acknowledges only a durable
			// record that still reads back complete. It writes nothing, so it
			// needs no free space.
			if e := a.upgradeDurable(staged.ID); e != nil {
				return upgradeRefuse("publication_incomplete", staged.ID+": published record not yet durable; rerun the same command")
			}
			if e := a.upgradeVerified(staged.ID); e != nil {
				return e
			}
			out = upgradeStageResult{ID: staged.ID, Retry: true, Record: *staged.record}
			return nil
		}
		id := ""
		present := map[string]bool{}
		if len(list.partial) == 1 {
			id = list.partial[0]
			p := a.upgradePartial(id)
			switch {
			case p.intent == nil:
				return upgradeRefuse("partial_stage_unbound", id)
			case len(p.findings) > 0 || !upgradeBound(p.intent, t):
				return upgradeRefuse("partial_stage_conflict", id)
			}
			present = p.present
			out.Resumed = true
		} else if id, e = newUUIDv4(); e != nil {
			return e
		}
		t.record.ID = id
		if e = a.upgradeSpace(t, present); e != nil {
			return e
		}
		if e = a.upgradePublish(id, t, !out.Resumed); e != nil {
			var r *upgradeRefusal
			if errors.As(e, &r) {
				return e
			}
			return upgradeRefuse("publication_incomplete", id+": stage not complete or not yet durable; rerun the same command")
		}
		out.ID, out.Record = id, t.record
		return nil
	})
	if e != nil {
		var r *upgradeRefusal
		if !errors.As(e, &r) && upgradeBusy(e) {
			return out, upgradeRefuse("busy", "bootstrap global lock held by another administration")
		}
		if !errors.As(e, &r) {
			return out, upgradeRefuse("publication_incomplete", "stage interrupted; rerun the same command")
		}
		return out, e
	}
	for _, x := range out.Record.Instances {
		out.Instances = append(out.Instances, x.Name)
	}
	return out, nil
}

// upgradeAnyOpen reports whether any published record is neither rolled back
// nor committed.
func (a *freshAdmin) upgradeAnyOpen(ids []string) bool {
	for _, id := range ids {
		if v := a.upgradeInspect(id, id); v.record == nil || (v.record.Phase != "rolled_back" && v.record.Phase != "committed") {
			return true
		}
	}
	return false
}

// upgradeExpected maps each record path of a stage to its exact bytes.
func upgradeExpected(t *upgradeTarget) map[string][]byte {
	out := map[string][]byte{"to/descriptor.json": t.raw}
	for _, x := range upgradeExecutables {
		out["to/"+x.name] = t.blobs[x.role]
		out["from/"+x.name] = t.from[x.role]
	}
	return out
}

// upgradePartialView is the read-only inspection of an unpublished stage: its
// bound intent (nil when absent or invalid), the record paths and candidates
// already present and verified against that intent, and findings that make it
// unrecoverable by a rerun.
type upgradePartialView struct {
	intent    *upgradeIntent
	present   map[string]bool
	installed string
	findings  []string
}

// upgradePartial inspects .tmp-<id> and its candidates without writing.
// Retained files and candidates must equal the digests the intent binds;
// baseline.json and upgrade.json describe a superseded preflight and are
// rewritten by publication; unknown entries are findings.
func (a *freshAdmin) upgradePartial(id string) upgradePartialView {
	p := upgradePartialView{present: map[string]bool{}}
	find := func(s string) { p.findings = append(p.findings, s) }
	defer func() { sort.Strings(p.findings) }()
	dir := upgradeBase + "/" + upgradeTemp + id
	root, e := a.fs.dir(dir, false, a.fs.uid, 0700)
	if e != nil {
		find("stage directory unsafe or unreadable")
		return p
	}
	raw, e := root.read("intent.json", 64<<10)
	root.f.Close()
	var in upgradeIntent
	if e != nil || requiredObject(raw, upgradeIntentFields) != nil || bootstrapClosedJSON(raw, &in) != nil || !in.valid(id) {
		find("intent.json missing or invalid")
		return p
	}
	p.intent = &in
	p.present["intent.json"] = true
	want := map[string]upgradeFile{"to/descriptor.json": {Role: "descriptor", Size: 64 << 10, SHA256: in.To.DescriptorSHA256[0]}}
	for _, x := range upgradeExecutables {
		want["to/"+x.name], want["from/"+x.name] = in.To.file(x.role), in.From.file(x.role)
	}
	for _, sub := range []string{"", "from", "to"} {
		path := dir
		if sub != "" {
			path += "/" + sub
		}
		d, e := a.fs.dir(path, false, a.fs.uid, 0700)
		if os.IsNotExist(e) && sub != "" {
			continue
		}
		if e != nil {
			find(strings.TrimPrefix(sub+" directory unsafe", " "))
			continue
		}
		names, e := d.f.Readdirnames(65)
		if e != nil && e != io.EOF {
			find("unreadable directory")
		}
		for _, n := range names {
			rel := strings.TrimPrefix(sub+"/"+n, "/")
			f, ok := want[rel]
			switch {
			case sub == "" && (n == "from" || n == "to" || n == "intent.json" || n == "baseline.json" || n == "upgrade.json"):
			case upgradeTempName.MatchString(n):
			case ok:
				b, e := d.read(n, f.Size)
				if e != nil || (f.Role != "descriptor" && int64(len(b)) != f.Size) || freshHash(b) != f.SHA256 {
					find(rel + " differs from intent")
				} else {
					p.present[rel] = true
				}
			default:
				find("unexpected entry " + rel)
			}
		}
		d.f.Close()
	}
	lib, e := a.fs.dir(upgradeLibexec, false, a.fs.uid, 0755)
	if e != nil {
		find("installed executable directory unavailable")
		return p
	}
	defer lib.f.Close()
	var libst syscall.Stat_t
	syscall.Fstat(int(lib.f.Fd()), &libst)
	for _, x := range upgradeExecutables {
		f := in.To.file(x.role)
		h, e := lib.open(upgradeCandidate(x.name, id), syscall.O_RDONLY, 0)
		if os.IsNotExist(e) {
			continue
		}
		var st syscall.Stat_t
		var b []byte
		if e == nil {
			syscall.Fstat(int(h.Fd()), &st)
			b, e = io.ReadAll(io.LimitReader(h, f.Size+1))
			h.Close()
		}
		if e != nil || st.Mode&07777 != 0555 || st.Dev != libst.Dev || int64(len(b)) != f.Size || freshHash(b) != f.SHA256 {
			find("candidate " + x.role + " differs from intent")
		} else {
			p.present["candidate:"+x.role] = true
		}
	}
	p.installed = a.upgradeInstalledSide(lib, &upgradeRecord{From: in.From, To: in.To})
	if p.installed != "from" {
		find("installed executables are not the bound from bytes")
	}
	return p
}

// upgradeReserve makes the first discoverable entry of a stage. A scratch
// directory with a random .tmp-<hex> name receives intent.json (synced with
// its directory) and is then renamed to .tmp-<id> without replacement. A
// crash before the rename leaves only scratch, which is never resumed.
func (a *freshAdmin) upgradeReserve(base *managedDir, id string, intent []byte) error {
	scratch := randomName()
	if e := syscall.Mkdirat(int(base.f.Fd()), scratch, 0700); e != nil {
		return e
	}
	if e := a.point("upgrade:scratch"); e != nil {
		return e
	}
	d, e := a.fs.dir(upgradeBase+"/"+scratch, false, a.fs.uid, 0700)
	if e != nil {
		return e
	}
	defer d.f.Close()
	if e = d.write("intent.json", intent, 0600); e != nil {
		return e
	}
	if e = a.point("upgrade:intent"); e != nil {
		return e
	}
	if e = renameNoReplace(base, scratch, base, upgradeTemp+id); e != nil {
		return e
	}
	if e = a.point("upgrade:reserved"); e != nil {
		return e
	}
	return base.f.Sync()
}

// upgradeDurable syncs a published record: every record file and directory,
// the record root and its parent, both candidates and their directory. A
// success or retry is acknowledged only after this returns nil.
func (a *freshAdmin) upgradeDurable(id string) error {
	sync := func(label string, f *os.File) error {
		if e := a.point("upgrade:sync:" + label); e != nil {
			return e
		}
		return f.Sync()
	}
	for _, sub := range []string{"from", "to", ""} {
		path := upgradeBase + "/" + id
		if sub != "" {
			path += "/" + sub
		}
		d, e := a.fs.dir(path, false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		for _, n := range upgradeFiles[sub] {
			if sub == "" && (n == "from" || n == "to") {
				continue
			}
			h, e := d.open(n, syscall.O_RDONLY, 0)
			if e == nil {
				e = sync("record", h)
				h.Close()
			}
			if e != nil {
				d.f.Close()
				return e
			}
		}
		e = sync("record", d.f)
		d.f.Close()
		if e != nil {
			return e
		}
	}
	for _, x := range []struct{ label, path string }{{"root", upgradeBase}, {"bootstrap", "/var/lib/tam-edge/bootstrap"}} {
		d, e := a.fs.dir(x.path, false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		e = sync(x.label, d.f)
		d.f.Close()
		if e != nil {
			return e
		}
	}
	lib, e := a.fs.dir(upgradeLibexec, false, a.fs.uid, 0755)
	if e != nil {
		return e
	}
	defer lib.f.Close()
	for _, x := range upgradeExecutables {
		h, e := lib.open(upgradeCandidate(x.name, id), syscall.O_RDONLY, 0)
		if e == nil {
			e = sync("candidate", h)
			h.Close()
		}
		if e != nil {
			return e
		}
	}
	return sync("libexec", lib.f)
}

// upgradeVerified is the final read-back of a published, synced record.
func (a *freshAdmin) upgradeVerified(id string) error {
	if v := a.upgradeInspect(id, id); len(v.Findings) > 0 || v.State != "staged" {
		return upgradeRefuse("upgrade_record_damaged", id)
	}
	return nil
}

// upgradeCapacity is the identity and capacity of the filesystem holding a
// directory, in statfs units.
type upgradeCapacity struct{ Dev, Bsize, Blocks, Bavail uint64 }

func (a *freshAdmin) upgradeFacts(path string, mode uint32) (upgradeCapacity, error) {
	if a.capacity != nil {
		return a.capacity(path)
	}
	d, e := a.fs.dir(path, false, a.fs.uid, mode)
	if e != nil {
		return upgradeCapacity{}, e
	}
	defer d.f.Close()
	var st syscall.Stat_t
	var s syscall.Statfs_t
	if e = syscall.Fstat(int(d.f.Fd()), &st); e == nil {
		e = syscall.Fstatfs(int(d.f.Fd()), &s)
	}
	if e != nil || s.Bsize <= 0 {
		return upgradeCapacity{}, errBootstrap
	}
	return upgradeCapacity{uint64(st.Dev), uint64(s.Bsize), s.Blocks, s.Bavail}, nil
}

// upgradeHeadroom applies the diskReserve rule with checked arithmetic: the
// available bytes must cover max(64 MiB, 5% of capacity) + 4 MiB + need. It
// returns the reserve and the available bytes for the refusal detail.
func upgradeHeadroom(c upgradeCapacity, need uint64) (reserve, free uint64, ok bool) {
	hi, capacity := bits.Mul64(c.Blocks, c.Bsize)
	hi2, free := bits.Mul64(c.Bavail, c.Bsize)
	if hi != 0 || hi2 != 0 || c.Bsize == 0 || c.Bavail > c.Blocks {
		return 0, 0, false
	}
	reserve = max(uint64(64<<20), capacity/20) + 4<<20
	total, carry := bits.Add64(reserve, need, 0)
	return reserve, free, carry == 0 && free >= total
}

// upgradeNeed sums sizes rounded up to whole blocks, with checked arithmetic.
func upgradeNeed(bsize uint64, sizes []int64) (uint64, bool) {
	var need uint64
	for _, n := range sizes {
		if n < 0 || bsize == 0 {
			return 0, false
		}
		blocks := uint64(n) / bsize
		if uint64(n)%bsize != 0 {
			blocks++
		}
		hi, b := bits.Mul64(blocks, bsize)
		var carry uint64
		need, carry = bits.Add64(need, b, 0)
		if hi != 0 || carry != 0 {
			return 0, false
		}
	}
	return need, true
}

// upgradeSpace is the S5A §2.3 free-space preflight, before anything is
// written. The record filesystem needs every retained file not yet present
// and verified, the intent, baseline.json and upgrade.json (each written as a
// temporary file first) and four blocks for directories; the executable
// filesystem needs each candidate not yet present (written as a temporary
// file in the same directory and renamed). Each size is rounded up to whole
// blocks. When both directories are on one filesystem the needs are combined
// under one reserve; otherwise each filesystem keeps its own reserve.
func (a *freshAdmin) upgradeSpace(t *upgradeTarget, present map[string]bool) error {
	recordPath := upgradeBase
	if _, exists, e := a.upgradeList(); e != nil {
		return e
	} else if !exists {
		recordPath = "/var/lib/tam-edge/bootstrap"
	}
	rf, e := a.upgradeFacts(recordPath, 0700)
	if e != nil {
		return upgradeRefuse("capacity_unverified", "record filesystem")
	}
	ef, e := a.upgradeFacts(upgradeLibexec, 0755)
	if e != nil {
		return upgradeRefuse("capacity_unverified", "executable filesystem")
	}
	record := []int64{int64(len(freshJSON(t.record))), int64(len(t.baseline))}
	if !present["intent.json"] {
		record = append(record, int64(len(upgradeIntentFor(t))))
	}
	for rel, b := range upgradeExpected(t) {
		if !present[rel] {
			record = append(record, int64(len(b)))
		}
	}
	exec := []int64{}
	for _, x := range upgradeExecutables {
		if !present["candidate:"+x.role] {
			exec = append(exec, int64(len(t.blobs[x.role])))
		}
	}
	needR, ok := upgradeNeed(rf.Bsize, record)
	dirs, ok2 := upgradeNeed(rf.Bsize, []int64{1, 1, 1, 1})
	needR, carry := bits.Add64(needR, dirs, 0)
	if !ok || !ok2 || carry != 0 {
		return upgradeRefuse("capacity_unverified", "record filesystem")
	}
	needE, ok := upgradeNeed(ef.Bsize, exec)
	if !ok {
		return upgradeRefuse("capacity_unverified", "executable filesystem")
	}
	check := func(c upgradeCapacity, need uint64, what string) error {
		reserve, free, ok := upgradeHeadroom(c, need)
		if reserve == 0 {
			return upgradeRefuse("capacity_unverified", what)
		}
		if !ok {
			return upgradeRefuse("insufficient_space", fmt.Sprintf("%s: need %d bytes plus reserve %d, available %d", what, need, reserve, free))
		}
		return nil
	}
	if rf.Dev == ef.Dev {
		need, carry := bits.Add64(needR, needE, 0)
		if carry != 0 || rf.Bsize != ef.Bsize {
			return upgradeRefuse("capacity_unverified", "shared filesystem")
		}
		return check(rf, need, "shared record and executable filesystem")
	}
	if e = check(rf, needR, "record filesystem"); e != nil {
		return e
	}
	return check(ef, needE, "executable filesystem")
}

// upgradePublish writes and publishes the stage under global.lock. reserve
// is false when an existing bound .tmp-<id> is completed.
func (a *freshAdmin) upgradePublish(id string, t *upgradeTarget, reserve bool) error {
	temp := upgradeTemp + id
	base, e := a.fs.dir(upgradeBase, true, a.fs.uid, 0700)
	if e != nil {
		return e
	}
	defer base.f.Close()
	if reserve {
		if e = a.upgradeReserve(base, id, upgradeIntentFor(t)); e != nil {
			return e
		}
	}
	if e = a.point("upgrade:temp"); e != nil {
		return e
	}
	want := upgradeExpected(t)
	for _, sub := range []string{"to", "from"} {
		d, e := a.fs.dir(upgradeBase+"/"+temp+"/"+sub, true, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		for _, n := range upgradeFiles[sub] {
			if e = freshPublish(d, n, want[sub+"/"+n], 0600); e == nil {
				e = a.point("upgrade:" + sub + "/" + n)
			}
			if e != nil {
				d.f.Close()
				return e
			}
		}
		d.f.Close()
	}
	lib, e := a.fs.dir(upgradeLibexec, false, a.fs.uid, 0755)
	if e != nil {
		return e
	}
	defer lib.f.Close()
	for _, x := range upgradeExecutables {
		if e = freshPublish(lib, upgradeCandidate(x.name, id), t.blobs[x.role], 0555); e != nil {
			return e
		}
		if e = a.point("upgrade:candidate:" + x.role); e != nil {
			return e
		}
	}
	d, e := a.fs.dir(upgradeBase+"/"+temp, false, a.fs.uid, 0700)
	if e != nil {
		return e
	}
	defer d.f.Close()
	if e = d.write("baseline.json", t.baseline, 0600); e != nil {
		return e
	}
	if e = a.point("upgrade:baseline"); e != nil {
		return e
	}
	if e = d.write("upgrade.json", freshJSON(t.record), 0600); e != nil {
		return e
	}
	if e = a.point("upgrade:record"); e != nil {
		return e
	}
	// Publish only what reads back complete, including the candidates.
	if v := a.upgradeInspect(temp, id); len(v.Findings) > 0 || v.State != "staged" {
		return upgradeRefuse("stage_verification_failed", id)
	}
	if e = renameNoReplace(base, temp, base, id); e != nil {
		return e
	}
	if e = a.point("upgrade:renamed"); e != nil {
		return e
	}
	if e = a.upgradeDurable(id); e != nil {
		return e
	}
	if e = a.point("upgrade:synced"); e != nil {
		return e
	}
	return a.upgradeVerified(id)
}

// upgradeStatus is the read-only report. It takes no lock, creates nothing
// and never queries or changes a service.
type upgradeStatusReport struct {
	Format    int           `json:"format"`
	Command   string        `json:"command"`
	ReadOnly  bool          `json:"read_only"`
	Services  bool          `json:"services_changed"`
	Installed upgradeSums   `json:"installed"`
	Records   []upgradeView `json:"records"`
	Unknown   int           `json:"unknown_entries"`
	Scratch   int           `json:"interrupted_scratch"`
	Orphans   []string      `json:"orphan_candidates"`
	Next      string        `json:"next_action"`
}
type upgradeSums struct {
	Admin      string `json:"admin_sha256"`
	Supervisor string `json:"supervisor_sha256"`
}

func (a *freshAdmin) upgradeStatus(only string) (upgradeStatusReport, error) {
	out := upgradeStatusReport{Format: 1, Command: upgradeStatusCommand, ReadOnly: true, Records: []upgradeView{}, Orphans: []string{}}
	list, _, e := a.upgradeList()
	if e != nil {
		return out, e
	}
	out.Unknown, out.Scratch = list.unknown, list.scratch
	known := map[string]bool{}
	for _, id := range list.published {
		known[id] = true
		if only != "" && id != only {
			continue
		}
		v := a.upgradeInspect(id, id)
		if v.record != nil {
			cur := a.upgradeCurrentSet(v.record)
			v.Current = &cur
		}
		v.Next = upgradeNext(v)
		out.Records = append(out.Records, v)
	}
	for _, id := range list.partial {
		known[id] = true
		if only != "" && id != only {
			continue
		}
		out.Records = append(out.Records, a.upgradePartialStatus(id))
	}
	if only != "" && len(out.Records) == 0 {
		out.Records = append(out.Records, upgradeView{ID: only, State: "missing", Next: "no record with this id"})
	}
	if lib, e := a.fs.dir(upgradeLibexec, false, a.fs.uid, 0755); e == nil {
		for _, x := range upgradeExecutables {
			if b, e := lib.read(x.name, 256<<20); e == nil {
				if x.role == "admin" {
					out.Installed.Admin = freshHash(b)
				} else {
					out.Installed.Supervisor = freshHash(b)
				}
			}
		}
		names, e := lib.f.Readdirnames(65537)
		lib.f.Close()
		if e == nil || e == io.EOF {
			for _, n := range names {
				for _, x := range upgradeExecutables {
					if id, ok := strings.CutPrefix(n, "."+x.name+"."); ok && uuidV4.MatchString(id) && !known[id] {
						out.Orphans = append(out.Orphans, n)
					}
				}
			}
		}
	}
	sort.Strings(out.Orphans)
	switch {
	case len(out.Records) == 0:
		out.Next = "no supervisor upgrade recorded"
	case len(out.Records) == 1:
		out.Next = out.Records[0].Next
	default:
		out.Next = "inspect each record"
	}
	return out, nil
}

// upgradePartialStatus reports whether a rerun can complete an unpublished
// stage: only a bound intent whose present bytes and installed executables
// still match it is resumable, and only with the bound descriptor pin.
func (a *freshAdmin) upgradePartialStatus(id string) upgradeView {
	p := a.upgradePartial(id)
	v := upgradeView{ID: id, Findings: p.findings}
	if p.intent == nil {
		v.State = "partial_unbound"
		v.Next = "administrator review: this interrupted stage is not bound to a target, so stage refuses to resume or replace it; nothing was changed by status"
		return v
	}
	v.FromCommit, v.ToCommit, v.Descriptor, v.Installed = p.intent.From.SourceCommit, p.intent.To.SourceCommit, p.intent.To.DescriptorSHA256[0], p.installed
	if len(p.findings) > 0 {
		v.State = "partial_conflict"
		v.Next = "administrator review: this interrupted stage differs from its bound target, so stage refuses to resume or replace it; nothing was changed by status"
		return v
	}
	v.State = "partial"
	v.Next = "interrupted publication: rerun supervisor-upgrade-stage with the bundle whose descriptor pin is descriptor_sha256 to complete it; any other target refuses"
	return v
}

func upgradeNext(v upgradeView) string {
	switch {
	case v.State == "staged" && v.Current != nil && !*v.Current:
		return "registered instances changed since staging; the switch would refuse; administrator review"
	case v.State == "staged":
		return "staged; services and instance state unchanged; switch with supervisor-upgrade --upgrade " + v.ID
	case v.State == "damaged" && v.Phase == "committed":
		return "administrator review: this committed record or its commit evidence (findings) is damaged, so it no longer proves the upgrade decision; a repeated commit, a later commit and the next supervisor-upgrade-stage refuse upgrade_record_damaged; rollback is not offered; nothing was changed by status"
	case v.State == "damaged":
		return "administrator review; do not switch; nothing was changed by status"
	case v.State == "restoring":
		return "restoring the originally running peers on the executables already installed; restore.pending names each peer not yet local_ready; fix its cause and rerun supervisor-upgrade-rollback --upgrade " + v.ID + " (or supervisor-upgrade) to retry; no executable is replaced and nothing restores instance state"
	case (v.State == "rolled_back" || v.State == "repair_required") && v.Restore != nil && len(v.Restore.Skipped) > 0:
		return "terminal; restore.skipped names originally running peers left stopped because the operator masked, disabled or unregistered them; administrator review of those peers and of any repair findings"
	case v.State == "committed":
		return "committed; terminal record kept as evidence; rollback is no longer offered; while no later record has committed, its to executables are the installed baseline for the next supervisor-upgrade-stage"
	case v.State == "rolled_back":
		return "terminal record kept as evidence"
	case v.State == "repair_required":
		return "administrator review of the repair findings; affected instances are left stopped; nothing restores instance state"
	case v.State == "verified":
		return "switched and verified locally only, which is not Center acceptance; the coordinator checks Center evidence for every recorded instance, then runs supervisor-upgrade-commit --upgrade " + v.ID + "; supervisor-upgrade-rollback --upgrade " + v.ID + " returns to the from executables"
	case upgradeReverse[v.State]:
		return "rollback in progress; rerun supervisor-upgrade-rollback --upgrade " + v.ID
	}
	return "switch in progress; rerun supervisor-upgrade --upgrade " + v.ID + " to continue, or supervisor-upgrade-rollback --upgrade " + v.ID + " to return to the from executables"
}

// upgradeArgs parses the two supervisor upgrade commands. Stage takes the
// target authority; status optionally selects one record.
func upgradeArgs(cmd string, args []string) (map[string]string, error) {
	allowed := map[string]bool{}
	required := []string{}
	switch cmd {
	case upgradeStageCommand:
		required = []string{"bootstrap-descriptor", "descriptor-sha256", "bundle-dir", "repository"}
	case upgradeSwitchCommand, upgradeRollbackCommand, upgradeCommitCommand:
		required = []string{"upgrade"}
	default:
		allowed["upgrade"] = true
	}
	for _, n := range required {
		allowed[n] = true
	}
	values := map[string]string{}
	for i := 0; i < len(args); i += 2 {
		if i+1 >= len(args) || !strings.HasPrefix(args[i], "--") {
			return nil, errBootstrap
		}
		n := strings.TrimPrefix(args[i], "--")
		if !allowed[n] || values[n] != "" || args[i+1] == "" || strings.HasPrefix(args[i+1], "--") {
			return nil, errBootstrap
		}
		values[n] = args[i+1]
	}
	for _, n := range required {
		if values[n] == "" {
			return nil, errBootstrap
		}
	}
	if values["upgrade"] != "" && !uuidV4.MatchString(values["upgrade"]) {
		return nil, errBootstrap
	}
	return values, nil
}

// upgradeCLI runs a parsed supervisor upgrade command for runFreshCLI.
func (a *freshAdmin) upgradeCLI(ctx context.Context, cmd string, v map[string]string, out, errOut io.Writer) int {
	if cmd == upgradeStatusCommand {
		s, e := a.upgradeStatus(v["upgrade"])
		if e != nil {
			fmt.Fprintln(errOut, "supervisor upgrade status unavailable: upgrade record root is unsafe or unreadable; nothing was changed")
			return 2
		}
		return boolExit(printJSON(out, s))
	}
	if cmd == upgradeSwitchCommand || cmd == upgradeRollbackCommand {
		return a.upgradeSwitchCLI(ctx, cmd, v["upgrade"], out, errOut)
	}
	if cmd == upgradeCommitCommand {
		return a.upgradeCommitCLI(ctx, v["upgrade"], out, errOut)
	}
	r, e := a.upgradeStage(ctx, upgradeStageInput{v["bootstrap-descriptor"], v["descriptor-sha256"], v["bundle-dir"], v["repository"]})
	if e != nil {
		var ref *upgradeRefusal
		if !errors.As(e, &ref) {
			ref = &upgradeRefusal{"publication_incomplete", "stage interrupted; rerun the same command"}
		}
		printJSON(out, map[string]any{"format": 1, "command": cmd, "result": "refused", "refusal": ref.Code, "detail": ref.Detail, "services_changed": false, "state_preserved": true})
		fmt.Fprintln(errOut, "supervisor upgrade stage refused: "+ref.Code+"; services, instance state and installed executables unchanged; use supervisor-upgrade-status")
		return 2
	}
	candidates := []string{}
	for _, x := range upgradeExecutables {
		candidates = append(candidates, upgradeLibexec+"/"+upgradeCandidate(x.name, r.ID))
	}
	return boolExit(printJSON(out, map[string]any{"format": 1, "command": cmd, "result": "staged", "upgrade_id": r.ID, "phase": "staged", "retry": r.Retry, "resumed": r.Resumed, "from_commit": r.Record.From.SourceCommit, "to_commit": r.Record.To.SourceCommit, "instances": r.Instances, "record": upgradeBase + "/" + r.ID, "candidates": candidates, "baseline_advisory": true, "services_changed": false, "state_preserved": true, "network_state": "unverified", "next_action": "inspect with supervisor-upgrade-status; switch with supervisor-upgrade --upgrade " + r.ID}))
}
