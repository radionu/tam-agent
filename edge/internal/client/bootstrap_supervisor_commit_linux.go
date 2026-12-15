//go:build linux

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
)

// Explicit commit of an observed supervisor upgrade and the committed lineage
// that later stages start from (F12-S5B4, S5A §2.1 and §2.3 step 6).
//
// The coordinator runs supervisor-upgrade-commit only after it has checked
// Center evidence for every recorded instance. The edge cannot see that
// evidence: commit rechecks only what is local (the record, the exact forward
// proof and its observation, the installed "to" executables, each instance's
// registration and identity, live local readiness and the running rule) and
// then records "committed". It changes no service, executable, unit,
// configuration or instance file and deletes nothing; from/, to/ and
// boundaries/ stay as evidence. After the commit, supervisor-upgrade-rollback
// refuses, and the record's "to" executables are the installed baseline of the
// next stage for as long as it is the newest record of the committed lineage.
const upgradeCommitCommand = "supervisor-upgrade-commit"

// upgradeCommit is the commit decision kept in upgrade.json: the forward
// boundary whose exact proof and observation the commit relied on.
type upgradeCommit struct {
	Boundary int `json:"boundary"`
}

// upgradeChain is the committed lineage of the host. root is the first
// committed record, staged from the plans' staged copies; every later
// committed record names its predecessor as base and starts from exactly its
// "to" side. head, the newest, holds the installed baseline.
type upgradeChain struct {
	root, head *upgradeRecord
	ids        []string
}

func (c *upgradeChain) headID() string {
	if c == nil {
		return ""
	}
	return c.head.ID
}

// upgradeLineage orders committed records into one chain. Each must inspect
// clean. Exactly one may have no base; every other must name a committed
// record as base, no record may be the base of two, and each must start from
// its base's exact "to" side for the same repository and platform. A fork, an
// orphan, a second root or a broken link is ambiguous and refuses; no
// historic record is accepted merely because its bytes match.
func upgradeLineage(committed []upgradeView) (*upgradeChain, error) {
	if len(committed) == 0 {
		return nil, nil
	}
	next := map[string][]*upgradeRecord{}
	for _, v := range committed {
		if len(v.Findings) > 0 {
			return nil, upgradeRefuse("upgrade_record_damaged", v.ID+": committed record: "+v.Findings[0])
		}
		next[v.record.Base] = append(next[v.record.Base], v.record)
	}
	if len(next[""]) != 1 {
		return nil, upgradeRefuse("upgrade_lineage_ambiguous", "committed records do not have exactly one first upgrade")
	}
	c := &upgradeChain{root: next[""][0]}
	c.head = c.root
	c.ids = []string{c.root.ID}
	for len(c.ids) <= len(committed) {
		kids := next[c.head.ID]
		if len(kids) == 0 {
			break
		}
		if len(kids) > 1 {
			return nil, upgradeRefuse("upgrade_lineage_ambiguous", c.head.ID+": base of more than one committed record")
		}
		k := kids[0]
		if string(freshJSON(k.From)) != string(freshJSON(c.head.To)) || k.Repository != c.head.Repository || k.Platform != c.head.Platform {
			return nil, upgradeRefuse("upgrade_lineage_mismatch", k.ID+": from side is not the to side of its base "+c.head.ID)
		}
		c.head = k
		c.ids = append(c.ids, k.ID)
	}
	if len(c.ids) != len(committed) {
		return nil, upgradeRefuse("upgrade_lineage_ambiguous", "a committed record is not linked to the committed lineage")
	}
	return c, nil
}

// upgradeChainFor resolves the committed lineage from every published record
// except skip.
func (a *freshAdmin) upgradeChainFor(skip string) (*upgradeChain, error) {
	list, _, e := a.upgradeList()
	if e != nil {
		return nil, e
	}
	committed := []upgradeView{}
	for _, id := range list.published {
		if id == skip {
			continue
		}
		v := a.upgradeInspect(id, id)
		if v.record == nil {
			return nil, upgradeRefuse("upgrade_record_ambiguous", id+": record unreadable")
		}
		if v.record.Phase == "committed" {
			committed = append(committed, v)
		}
	}
	return upgradeLineage(committed)
}

// installedIs requires the installed executables and templates to be the
// head's "to" side. Without a lineage nothing is required here; the plans'
// staged copies are checked instead.
func (c *upgradeChain) installedIs(installed map[string][]byte) error {
	if c == nil {
		return nil
	}
	for _, x := range upgradeExecutables {
		if freshHash(installed[x.role]) != c.head.To.file(x.role).SHA256 {
			return upgradeRefuse("installed_globals_mismatch", "installed "+x.role+" is not the to bytes of committed upgrade "+c.head.ID)
		}
	}
	for _, x := range upgradeTemplates {
		if freshHash(installed[x.role]) != c.head.To.file(x.role).SHA256 {
			return upgradeRefuse("template_changed", x.role+" installed template differs from the committed lineage")
		}
	}
	return nil
}

// planCopies checks one plan's staged copies against the lineage: the admin
// and supervisor must be the root's "from" bytes the plan was armed with, and
// the unit templates must still be the installed ones.
func (c *upgradeChain) planCopies(d *managedDir, installed map[string][]byte) error {
	for _, x := range upgradeExecutables {
		b, e := d.read(x.name, 256<<20)
		if e != nil || freshHash(b) != c.root.From.file(x.role).SHA256 {
			return errBootstrap
		}
	}
	for _, x := range upgradeTemplates {
		b, e := d.read(x.name, 256<<20)
		if e != nil || string(b) != string(installed[x.role]) {
			return errBootstrap
		}
	}
	return nil
}

// upgradeAcknowledge syncs a record that an earlier run may have renamed into
// place without a durable directory sync, before anything relies on it.
func (a *freshAdmin) upgradeAcknowledge(id string) error {
	d, e := a.fs.dir(upgradeBase+"/"+id, false, a.fs.uid, 0700)
	if e != nil {
		return upgradeRefuse("upgrade_record_damaged", id)
	}
	defer d.f.Close()
	return (&upgradeRun{a: a, id: id, dir: d}).acknowledge()
}

// upgradeCommitOutcome is what a commit reports. Acknowledged is true once
// this run has durably acknowledged a committed record: synced the record an
// earlier run left committed, or persisted its own commit.
type upgradeCommitOutcome struct {
	Retry        bool
	Superseded   bool
	Acknowledged bool
	Boundary     int
	Notes        []upgradeFinding
}

// upgradeCommitRun commits one verified record under bootstrap/global.lock,
// which serializes it with stage, switch, rollback and admin reservation, so
// a concurrent rollback or commit refuses busy and then sees the outcome.
func (a *freshAdmin) upgradeCommitRun(ctx context.Context, id string) (upgradeCommitOutcome, error) {
	var out upgradeCommitOutcome
	e := a.global(func() error {
		r, e := a.upgradeOpenRecord(id)
		later := false
		if e != nil {
			// A repeated commit still answers while a later stage is
			// unresolved; only a clean committed record qualifies.
			v := a.upgradeInspect(id, id)
			if v.record == nil || v.record.Phase != "committed" || len(v.Findings) > 0 {
				return e
			}
			r, later = v.record, true
		}
		d, e := a.fs.dir(upgradeBase+"/"+id, false, a.fs.uid, 0700)
		if e != nil {
			return upgradeRefuse("upgrade_record_damaged", id)
		}
		defer d.f.Close()
		s := &upgradeRun{a: a, ctx: ctx, id: id, rec: r, dir: d}
		// A commit renamed into place by an interrupted run is acknowledged
		// before it is reported or relied on.
		if e = s.acknowledge(); e != nil {
			return e
		}
		switch p := r.Phase; {
		case p == "committed":
			out, e = s.recommit(later)
		case p == "verified":
			out, e = s.commit()
		case p == "staged":
			e = upgradeRefuse("not_verified", id+": staged; nothing was switched; run supervisor-upgrade first")
		case upgradeReverse[p]:
			e = upgradeRefuse("rollback_in_progress", id+": "+p+"; continue with supervisor-upgrade-rollback; a rollback cannot be committed")
		case upgradeTerminal[p]:
			e = upgradeRefuse("upgrade_terminal", id+": "+p+"; only a verified upgrade can be committed")
		default:
			e = upgradeRefuse("not_verified", id+": "+p+"; the switch has not reached verified; rerun supervisor-upgrade")
		}
		// s.rec is committed here only after acknowledge or a durable persist.
		out.Acknowledged = s.rec.Phase == "committed"
		out.Notes = append(out.Notes, s.notes...)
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

// recommit answers a repeated commit. While the record is the lineage head and
// no later record is unresolved, its "to" executables must still be installed
// and are settled again. Once a later record has committed, they are that
// record's "from" side, and while a later record is unresolved its crossing
// owns the installed bytes; then nothing is required of them.
func (s *upgradeRun) recommit(later bool) (upgradeCommitOutcome, error) {
	out := upgradeCommitOutcome{Retry: true, Boundary: s.rec.Commit.Boundary}
	chain, e := s.a.upgradeChainFor("")
	if e != nil {
		return out, e
	}
	if !slices.Contains(chain.ids, s.id) {
		return out, upgradeRefuse("upgrade_lineage_ambiguous", s.id+": not in the committed lineage")
	}
	if chain.head.ID != s.id {
		out.Superseded = true
		return out, nil
	}
	if later {
		s.notes = append(s.notes, upgradeFinding{Kind: "later_record", Detail: "another upgrade record or entry is unresolved; installed executables not checked"})
		return out, nil
	}
	return out, s.settle(map[string]string{"admin": "to", "supervisor": "to"}, "committed")
}

// commit moves a verified record to committed after rechecking, without
// locks on any writer and without touching a service:
//
//  1. the committed lineage still ends at the record's base;
//  2. the installed executables are the "to" bytes with mode 0555 (settled);
//  3. the latest boundary is forward, its proof is exact with "to" installed,
//     and its observation recorded every "run" supervisor local_ready;
//  4. the registered set, each configuration and its admission for the
//     recorded plan, arming and UIDs, and each control identity are those of
//     the boundary;
//  5. every "run" supervisor is local_ready now;
//  6. every instance passes the running rule against the boundary inventory:
//     no identity change, no lower counter, no changed pending bytes and no
//     resurrection. Disappeared records are reported, never refused.
//
// Only then is "committed" recorded. Any refusal leaves the record verified
// and rollback available.
func (s *upgradeRun) commit() (upgradeCommitOutcome, error) {
	var out upgradeCommitOutcome
	chain, e := s.a.upgradeChainFor(s.id)
	if e != nil {
		return out, e
	}
	if chain.headID() != s.rec.Base {
		return out, upgradeRefuse("upgrade_lineage_mismatch", s.id+": committed lineage no longer ends at the record's base")
	}
	if e = s.settle(map[string]string{"admin": "to", "supervisor": "to"}, "commit"); e != nil {
		return out, e
	}
	b, e := s.verifiedBoundary()
	if e != nil {
		return out, e
	}
	names, e := s.a.upgradeRegistered()
	if e != nil || !slices.Equal(names, upgradeNames(s.rec)) {
		return out, upgradeRefuse("instance_binding_changed", "registered instances differ from the record")
	}
	for i, x := range s.rec.Instances {
		if _, raw, e := s.a.upgradeConfig(x.Name); e != nil || freshHash(raw) != x.ConfigSHA256 {
			return out, upgradeRefuse("instance_binding_changed", x.Name+": configuration differs from the record")
		}
		if gone, hold := s.bound(x, b.Instances[i].Inventory.Identity); gone {
			return out, upgradeRefuse("instance_binding_changed", x.Name+": no longer registered")
		} else if hold != nil {
			s.notes = append(s.notes, *hold)
			return out, upgradeRefuse("instance_binding_changed", x.Name+": "+hold.Detail)
		}
	}
	for _, x := range s.rec.Instances {
		if s.rec.Units[x.Name] != "run" {
			continue
		}
		if ready, e := s.a.host.Ready(s.ctx, x.Name); e != nil || !ready {
			return out, upgradeRefuse("instance_not_ready", x.Name+": not local_ready; investigate, or roll back with supervisor-upgrade-rollback")
		}
	}
	var violations []upgradeFinding
	for i, x := range s.rec.Instances {
		inv, _, e := s.a.upgradeInventoryOf(x)
		if e != nil {
			return out, upgradeRefuse("instance_state_unreadable", x.Name+": state unreadable; rerun the same command")
		}
		v, notes := upgradeRunning(x.Name, b.Instances[i].Inventory, inv)
		violations = append(violations, v...)
		s.notes = append(s.notes, notes...)
	}
	if len(violations) > 0 {
		s.notes = append(violations, s.notes...)
		return out, upgradeRefuse("running_rule_violation", violations[0].Instance+": "+violations[0].Kind+" "+violations[0].Store+" "+violations[0].Record+"; see notes; administrator review")
	}
	if e = s.point("commit:checked"); e != nil {
		return out, e
	}
	if e = s.persist(func(r *upgradeRecord) {
		r.Phase, r.Reason, r.Commit = "committed", "committed after coordinator observation", &upgradeCommit{Boundary: b.N}
	}); e != nil {
		return out, e
	}
	out.Boundary = b.N
	return out, nil
}

func upgradeNames(r *upgradeRecord) []string {
	out := []string{}
	for _, x := range r.Instances {
		out = append(out, x.Name)
	}
	return out
}

// verifiedBoundary returns the forward boundary a verified record ended on,
// after checking that its proof is exact with the "to" executables installed
// and that its observation recorded the intent and every "run" supervisor
// local_ready.
func (s *upgradeRun) verifiedBoundary() (*upgradeBoundary, error) {
	b, e := s.latest()
	if e != nil {
		return nil, e
	}
	fail := func(detail string) (*upgradeBoundary, error) {
		return nil, upgradeRefuse("verification_evidence_missing", s.id+": "+detail)
	}
	if b == nil || b.Direction != "forward" {
		return fail("the latest boundary is not a forward boundary")
	}
	d, e := s.boundaries(false)
	if e != nil {
		return fail("boundaries directory")
	}
	defer d.f.Close()
	if detail := upgradeForwardEvidence(d, s.id, s.rec, b.N); detail != "" {
		return fail(detail)
	}
	return b, nil
}

// upgradeForwardEvidence checks forward boundary n of record r in its
// boundaries directory d: the boundary names the record's instances in order,
// its proof is exact with the "to" executables installed, and its
// observation recorded every instance with its recorded unit and every "run"
// supervisor local_ready. It reads only the record's own evidence, never the
// installed executables, so it holds for a superseded record too. It returns
// the first defect, or "".
func upgradeForwardEvidence(d *managedDir, id string, r *upgradeRecord, n int) string {
	b, e := upgradeReadBoundary(d, id, n, "forward")
	if e != nil || len(b.Instances) != len(r.Instances) {
		return fmt.Sprintf("boundary %d is not a forward boundary of this record", n)
	}
	for i, x := range r.Instances {
		if b.Instances[i].Name != x.Name {
			return fmt.Sprintf("boundary %d does not name %s as recorded", n, x.Name)
		}
	}
	var p upgradeProof
	raw, e := d.read(fmt.Sprintf("%02d-forward-proof.json", n), 16<<20)
	if e != nil || bootstrapClosedJSON(raw, &p) != nil || p.Format != 1 || p.ID != id || p.N != n || p.Direction != "forward" || !p.Exact || len(p.Findings) != 0 || p.Installed["admin"] != "to" || p.Installed["supervisor"] != "to" {
		return fmt.Sprintf("boundary %d has no exact forward proof", n)
	}
	var o upgradeObserved
	raw, e = d.read(fmt.Sprintf("%02d-forward-observed.json", n), 16<<20)
	if e != nil || bootstrapClosedJSON(raw, &o) != nil || o.Format != 1 || o.ID != id || o.N != n || o.Direction != "forward" || len(o.Instances) != len(r.Instances) {
		return fmt.Sprintf("boundary %d has no recorded observation", n)
	}
	for i, x := range r.Instances {
		if y := o.Instances[i]; y.Name != x.Name || y.Unit != r.Units[x.Name] || (y.Unit == "run" && !y.Ready) {
			return fmt.Sprintf("boundary %d observation does not show %s as recorded", n, x.Name)
		}
	}
	return ""
}

// upgradeCommitEvidence checks a committed record's decision against its own
// evidence: commit.boundary must be the record's last boundary and pass
// upgradeForwardEvidence. Without it a committed ancestor would lose its link
// to the upgrade decision, so inspection reports the record damaged, which
// status shows and which stops a repeated commit, a later commit and the next
// stage.
func upgradeCommitEvidence(root *managedDir, id string, r *upgradeRecord, views []upgradeBoundaryView) string {
	n := r.Commit.Boundary
	if n != len(views) {
		return fmt.Sprintf("commit boundary %d is not the record's last boundary", n)
	}
	d, e := upgradeSubdir(root, upgradeBoundaryDir)
	if e != nil {
		return fmt.Sprintf("commit boundary %d: boundaries directory missing or unsafe", n)
	}
	defer d.f.Close()
	if detail := upgradeForwardEvidence(d, id, r, n); detail != "" {
		return "commit " + detail
	}
	return ""
}

// upgradeCommitEffect states what a commit did and did not do.
const upgradeCommitEffect = "the record is terminal and supervisor-upgrade-rollback no longer applies to it; its to executables are the installed baseline for the next supervisor-upgrade-stage; from/, to/ and boundaries/ are kept as evidence; no service, executable, unit, configuration or instance state was changed"

// upgradeCommitCLI prints one bounded JSON result. Exit 0 only when the record
// is committed, including a repeated commit; 2 for every refusal.
func (a *freshAdmin) upgradeCommitCLI(ctx context.Context, id string, out, errOut io.Writer) int {
	o, e := a.upgradeCommitRun(ctx, id)
	view := a.upgradeInspect(id, id)
	view.Next = upgradeNext(view)
	notes := o.Notes
	if notes == nil {
		notes = []upgradeFinding{}
	}
	m := map[string]any{"format": 1, "command": upgradeCommitCommand, "upgrade_id": id, "phase": view.Phase, "state": view.State, "services_changed": false, "executables_changed": false, "state_preserved": true, "network_state": "unverified", "center_acceptance": "not_verified_by_edge", "notes": notes, "next_action": view.Next}
	if view.Reason != "" {
		m["reason"] = view.Reason
	}
	if e != nil {
		var ref *upgradeRefusal
		errors.As(e, &ref)
		state, said := upgradeCommitRefusedState(view.Phase, o.Acknowledged, ref.Code, id)
		m["result"], m["refusal"], m["detail"], m["commit_state"] = "refused", ref.Code, ref.Detail, state
		if state == "committed_unacknowledged" && ref.Code == "persistence_failed" {
			m["next_action"] = "the record shows committed but this is not durably acknowledged, so the commit is not complete and a crash could leave it verified; rerun supervisor-upgrade-commit --upgrade " + id + " until it reports result committed"
		}
		printJSON(out, m)
		fmt.Fprintln(errOut, upgradeCommitCommand+" refused: "+ref.Code+"; "+said+"; services, executables and instance state unchanged")
		return 2
	}
	m["result"], m["retry"], m["boundary"], m["superseded"], m["effect"], m["commit_state"] = "committed", o.Retry, o.Boundary, o.Superseded, upgradeCommitEffect, "committed_durable"
	return boolExit(printJSON(out, m))
}

// upgradeCommitRefusedState separates the phase a refused commit observes
// from what is durably acknowledged, for JSON commit_state and the stderr
// summary:
//
//   - not_committed: the record does not show committed;
//   - committed_durable: the record shows committed and this run durably
//     acknowledged it, so an earlier commit stands and this run changed
//     nothing;
//   - committed_unacknowledged: the record shows committed but this run did
//     not durably acknowledge it (a failed sync after the rename, or a
//     refusal before the acknowledgment), so completion is uncertain.
func upgradeCommitRefusedState(phase string, acknowledged bool, code, id string) (string, string) {
	retry := "rerun supervisor-upgrade-commit --upgrade " + id
	switch {
	case phase != "committed":
		return "not_committed", "nothing was committed; use supervisor-upgrade-status --upgrade " + id
	case acknowledged && code == "persistence_failed":
		return "committed_durable", "the record was already committed and is durable, but the installed executables are not durably acknowledged; " + retry
	case acknowledged:
		return "committed_durable", "the record was already committed and is durable; this run changed nothing; use supervisor-upgrade-status --upgrade " + id
	case code == "persistence_failed":
		return "committed_unacknowledged", "the record shows committed but is not durably acknowledged, so the commit is not complete; " + retry + " until it reports committed"
	case code == "busy":
		return "committed_unacknowledged", "the record shows committed but was not acknowledged by this run; " + retry + " once the other administration finishes"
	}
	return "committed_unacknowledged", "the record shows committed but was not acknowledged by this run; see supervisor-upgrade-status --upgrade " + id + " before any rerun"
}
