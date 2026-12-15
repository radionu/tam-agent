package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Volume capacity collector for the host_metrics `volumes` section
// (docs/host-metrics-collectors.md). It reads /proc/self/mountinfo, works
// out which mounts are visible from the parent IDs and exact mount point
// bytes only (never from line order or mount ID order), selects one visible
// mount per device number among the supported local filesystem types, and
// measures each with a bounded, identity-checked probe:
//
//	total     = f_blocks × f_frsize
//	used      = (f_blocks − f_bfree) × f_frsize
//	available = f_bavail × f_frsize
//	reserved  = (f_bfree − f_bavail) × f_frsize
//
// Callable foundations (F12-S4C): only the collector executor (F12-S4I2;
// created by the managed runtime since F12-S4I3) calls this collector.

const (
	hmProcMountinfo     = "/proc/self/mountinfo"
	hmMountinfoMaxBytes = 4 << 20 // bytes of one read
	hmMountinfoMaxLines = 16384
	hmMountinfoMaxLine  = 65536 // bytes per line, newline included
	hmMountinfoReads    = 3     // reads until two consecutive ones are identical
	hmMaxMountID        = 1<<31 - 1
	hmMaxExcludeMounts  = 32 // the configuration bound of exclude_mounts
	hmMaxSandboxPaths   = 32
	hmMaxConfigPath     = 256 // bytes, the configuration bound of one exclude_mounts entry

	hmVolumeProbeSlots   = 4               // outstanding probes per prober, across samples
	hmVolumeProbeTimeout = 5 * time.Second // observation deadline of one probe
	hmVolumeSampleBudget = 10 * time.Second
)

// hmVolumeFsTypes is the closed allowlist of measured filesystem types.
// Every other type (tmpfs, overlay, squashfs, autofs, nfs*, cifs, fuse.*,
// fuseblk, …) is never a candidate.
var hmVolumeFsTypes = []string{"btrfs", "exfat", "ext2", "ext3", "ext4", "f2fs", "vfat", "xfs", "zfs"}

var hmCapacity = hmRange{30, 3600}

const hmInventoryChanged = hmSourceError("inventory_changed")

// hmMount is one /proc/self/mountinfo line with its text fields decoded to
// the exact bytes the kernel escaped. Nothing is normalized.
type hmMount struct {
	id, parent   uint64
	major, minor uint64
	root, point  string
	fsType       string
	source       string
}

func (m hmMount) number() uint64 { return m.major<<20 | m.minor }

// hmReadMountinfo reads the file until two consecutive reads are byte
// identical (at most hmMountinfoReads reads). A longer file is produced over
// several read() calls with the namespace lock dropped in between, so one
// read can miss or repeat a mount that changes meanwhile; comparing reads
// narrows that race but does not remove it.
func hmReadMountinfo(open hmOpenFunc) ([]byte, error) {
	prev, err := hmReadMountinfoOnce(open)
	if err != nil {
		return nil, err
	}
	for i := 1; i < hmMountinfoReads; i++ {
		cur, err := hmReadMountinfoOnce(open)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(prev, cur) {
			return cur, nil
		}
		prev = cur
	}
	return nil, hmInventoryChanged
}

func hmReadMountinfoOnce(open hmOpenFunc) ([]byte, error) {
	f, err := open(hmProcMountinfo)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, hmMountinfoMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > hmMountinfoMaxBytes {
		return nil, hmTooLarge
	}
	return data, nil
}

// hmParseMountinfo checks every line; any violation refuses the whole read.
// A repeated mount ID can only come from ID reuse across a torn read.
func hmParseMountinfo(data []byte) ([]hmMount, error) {
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, hmMalformed
	}
	if bytes.Count(data, []byte{'\n'}) > hmMountinfoMaxLines {
		return nil, hmTooLarge
	}
	var mounts []hmMount
	ids := map[uint64]bool{}
	for _, line := range bytes.Split(data[:len(data)-1], []byte{'\n'}) {
		if len(line)+1 > hmMountinfoMaxLine {
			return nil, hmTooLarge
		}
		m, err := hmParseMountLine(string(line))
		if err != nil {
			return nil, err
		}
		if ids[m.id] {
			return nil, hmInventoryChanged
		}
		ids[m.id] = true
		mounts = append(mounts, m)
	}
	return mounts, nil
}

// hmParseMountLine parses "id parent maj:min root point options [optional
// fields…] - fstype source superoptions". Fields are separated by single
// spaces; the optional fields are skipped without interpretation; the
// super options (filesystem specific) are not parsed.
func hmParseMountLine(line string) (hmMount, error) {
	var m hmMount
	fields := strings.Split(line, " ")
	sep := -1
	for i := 6; i < len(fields); i++ {
		if fields[i] == "-" {
			sep = i
			break
		}
	}
	if sep < 0 || len(fields) < sep+4 || fields[sep+3] == "" {
		return m, hmMalformed
	}
	for _, f := range fields[:sep+3] {
		if f == "" {
			return m, hmMalformed
		}
	}
	var err error
	if m.id, err = hmDecimal(fields[0]); err != nil {
		return m, err
	}
	if m.parent, err = hmDecimal(fields[1]); err != nil {
		return m, err
	}
	major, minor, ok := strings.Cut(fields[2], ":")
	if !ok {
		return m, hmMalformed
	}
	if m.major, err = hmDecimal(major); err != nil {
		return m, err
	}
	if m.minor, err = hmDecimal(minor); err != nil {
		return m, err
	}
	if m.id > hmMaxMountID || m.parent > hmMaxMountID || m.major > hmMaxDiskMajor || m.minor > hmMaxDiskMinor {
		return m, hmMalformed
	}
	text := []*string{&m.root, &m.point, &m.fsType, &m.source}
	for i, raw := range []string{fields[3], fields[4], fields[sep+1], fields[sep+2]} {
		if *text[i], ok = hmUnescape(raw); !ok {
			return m, hmMalformed
		}
	}
	if m.point[0] != '/' {
		return m, hmMalformed
	}
	return m, nil
}

// hmUnescape decodes the kernel's octal escapes: a backslash followed by
// exactly three octal digits naming one of the escaped bytes (space, tab,
// newline, backslash, '#'). Any other backslash is not kernel output.
func hmUnescape(s string) (string, bool) {
	if strings.IndexByte(s, '\\') < 0 {
		return s, true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+3 >= len(s) {
			return "", false
		}
		v := 0
		for _, d := range []byte(s[i+1 : i+4]) {
			if d < '0' || d > '7' {
				return "", false
			}
			v = v<<3 | int(d-'0')
		}
		if !strings.ContainsRune(" \t\n\\#", rune(v)) {
			return "", false
		}
		b.WriteByte(byte(v))
		i += 3
	}
	return b.String(), true
}

// hmUnder reports whether path b is a or below a, segment by segment.
func hmUnder(a, b string) bool {
	return a == b || hmBelow(a, b)
}

// hmBelow reports whether path b is strictly below a ("/home" → "/home/x",
// never "/homes").
func hmBelow(a, b string) bool {
	if a == b {
		return false
	}
	if a == "/" {
		return strings.HasPrefix(b, "/")
	}
	return strings.HasPrefix(b, a+"/")
}

// Visibility of a mount in this namespace.
type hmVis uint8

const (
	hmVisUnknown hmVis = iota
	hmVisiting
	hmVisible
	hmHidden    // proven covered by another mount
	hmAmbiguous // the topology does not prove either
)

func hmWorse(a, b hmVis) hmVis { return max(a, b) }

// hmTopology answers visibility from parent IDs and exact mount point bytes
// (proc_pid_mountinfo(5): the top-most mount at a location is the one that
// is not the parent of another mount at the same location, and it is
// accessible only if the mount it sits in is itself not hidden).
type hmTopology struct {
	mounts   []hmMount
	byID     map[uint64]int
	children map[uint64][]int // by parent ID, boundary entries included
	reached  []hmVis
}

func newHMTopology(mounts []hmMount) (*hmTopology, bool) {
	t := &hmTopology{mounts: mounts, byID: map[uint64]int{}, children: map[uint64][]int{}, reached: make([]hmVis, len(mounts))}
	for i, m := range mounts {
		t.byID[m.id] = i
	}
	boundaryParents := map[uint64]bool{}
	for i, m := range mounts {
		t.children[m.parent] = append(t.children[m.parent], i)
		if t.boundary(i) {
			boundaryParents[m.parent] = true
		}
	}
	// One tree: every boundary entry (parent absent, or itself) must hang
	// off the same parent. Several unrelated roots cannot be ordered.
	return t, len(boundaryParents) == 1
}

// boundary: the parent is outside the process root (no record) or the
// entry is the root of the namespace tree (parent = itself).
func (t *hmTopology) boundary(i int) bool {
	m := t.mounts[i]
	_, ok := t.byID[m.parent]
	return !ok || m.parent == m.id
}

// covered: another mount sits on this mount's root at the same location.
func (t *hmTopology) covered(i int) bool {
	m := t.mounts[i]
	for _, c := range t.children[m.id] {
		if c != i && t.mounts[c].point == m.point {
			return true
		}
	}
	return false
}

// siblings checks the other mounts with the same parent: one at the same
// location is unexplained (ambiguous), one at a location above this mount
// point covers it (hidden).
func (t *hmTopology) siblings(i int) hmVis {
	m := t.mounts[i]
	worst := hmVisible
	for _, s := range t.children[m.parent] {
		other := t.mounts[s]
		if s == i || other.id == m.parent {
			continue
		}
		switch {
		case other.point == m.point:
			worst = hmWorse(worst, hmAmbiguous)
		case hmBelow(other.point, m.point):
			worst = hmWorse(worst, hmHidden)
		}
	}
	return worst
}

// reach: the location of this mount is reachable, ignoring what is mounted
// on top of it.
func (t *hmTopology) reach(i int) hmVis {
	switch t.reached[i] {
	case hmVisUnknown:
	case hmVisiting:
		return hmAmbiguous // parent cycle
	default:
		return t.reached[i]
	}
	t.reached[i] = hmVisiting
	m := t.mounts[i]
	r := hmVisible
	switch {
	case m.parent == m.id: // root of the namespace tree
	case t.boundary(i):
		r = t.siblings(i)
	default:
		r = t.siblings(i)
		p := t.byID[m.parent]
		parent := t.mounts[p]
		switch {
		case parent.point == m.point: // stacked on the parent
			r = hmWorse(r, t.reach(p))
		case hmBelow(parent.point, m.point):
			r = hmWorse(r, t.visible(p))
		default:
			r = hmAmbiguous
		}
	}
	t.reached[i] = r
	return r
}

func (t *hmTopology) visible(i int) hmVis {
	r := t.reach(i)
	if r == hmVisible && t.covered(i) {
		return hmHidden
	}
	return r
}

// hmVolumeConfig is the per-sample selection input. ExcludeMounts is the
// configuration's exclude_mounts (exact mount points). SandboxPaths is
// trusted caller context: the paths the caller's own sandbox is declared to
// overmount (for the runtime unit's ProtectHome=yes: /home, /root,
// /run/user). The collector never infers a sandbox.
type hmVolumeConfig struct {
	ExcludeMounts []string
	SandboxPaths  []string
}

var errHostMetricsMounts = errors.New("host metrics: invalid exclude_mounts or sandbox paths")

// hmConfigPath is the Center's exclude_mounts entry rule: valid UTF-8, at
// most 256 bytes, no control character, DEL, '*', '?', '[', ']' or '\', and
// "/" or absolute without empty, "." or ".." segment or trailing slash.
func hmConfigPath(p string) bool {
	if len(p) == 0 || len(p) > hmMaxConfigPath || !utf8.ValidString(p) || strings.ContainsAny(p, "*?[]\\\x7f") {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 {
			return false
		}
	}
	if p == "/" {
		return true
	}
	if p[0] != '/' {
		return false
	}
	for _, segment := range strings.Split(p[1:], "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func (c hmVolumeConfig) check() error {
	for _, list := range []struct {
		paths []string
		max   int
	}{{c.ExcludeMounts, hmMaxExcludeMounts}, {c.SandboxPaths, hmMaxSandboxPaths}} {
		if len(list.paths) > list.max {
			return errHostMetricsMounts
		}
		seen := map[string]bool{}
		for _, p := range list.paths {
			if !hmConfigPath(p) || seen[p] {
				return errHostMetricsMounts
			}
			seen[p] = true
		}
	}
	return nil
}

// hmVolumeText checks a mount point or source against the wire text rule.
func hmVolumeText(s string, lo, hi int) bool {
	if len(s) < lo || len(s) > hi || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r <= 0x1f || r >= 0x7f && r <= 0x9f || r == 0x200e || r == 0x200f || r >= 0x2028 && r <= 0x202e ||
			r >= 0x2066 && r <= 0x2069 || r == 0xfeff {
			return false
		}
	}
	return true
}

// hmRepresentable: the entry can be sent unchanged (wire volume rules).
func hmRepresentable(m hmMount) bool {
	if !hmVolumeText(m.point, 1, 512) || !hmVolumeText(m.source, 0, 256) || !hmFsType.MatchString(m.fsType) {
		return false
	}
	if m.point != "/" {
		for _, segment := range strings.Split(m.point[1:], "/") {
			if segment == "" || segment == "." || segment == ".." {
				return false
			}
		}
	}
	return true
}

// hmPreferMount orders representatives: mount root "/" first, then the
// shortest mount point, then byte order.
func hmPreferMount(a, b hmMount) int {
	if (a.root == "/") != (b.root == "/") {
		if a.root == "/" {
			return -1
		}
		return 1
	}
	if len(a.point) != len(b.point) {
		return len(a.point) - len(b.point)
	}
	return strings.Compare(a.point, b.point)
}

// hmVolumeProblem makes the inventory partial. The reported reason is the
// problem with the smallest mount point bytes, then the lowest rank.
type hmVolumeProblem struct {
	point  string
	reason string
}

var hmVolumeProblemRank = []string{"sandbox_hidden", "mount_hidden", "mount_ambiguous", "unrepresentable_name", "mount_point_conflict"}

// hmVolumeSelection is the outcome of mountinfo analysis, before probing.
type hmVolumeSelection struct {
	entries  []hmVolume
	mounts   []hmMount // the mount of each entry
	problems []hmVolumeProblem
}

// hmSelectVolumes applies the allowlist, the exclusions, visibility, the
// observed sandbox covers and the per-device dedupe. Entries are sorted by
// mount point bytes; visible ones have status "" (to be probed).
func hmSelectVolumes(t *hmTopology, cfg hmVolumeConfig) hmVolumeSelection {
	var sel hmVolumeSelection
	vis := make([]hmVis, len(t.mounts))
	visibility := func(i int) hmVis {
		if vis[i] == hmVisUnknown {
			vis[i] = t.visible(i)
		}
		return vis[i]
	}

	// A declared sandbox path is an observed cover only when a visible
	// mount of a non-candidate type sits exactly there.
	var covers []string
	for _, p := range cfg.SandboxPaths {
		for i, m := range t.mounts {
			if m.point == p && !slices.Contains(hmVolumeFsTypes, m.fsType) && visibility(i) == hmVisible {
				covers = append(covers, p)
				sel.problems = append(sel.problems, hmVolumeProblem{p, "sandbox_hidden"})
				break
			}
		}
	}

	groups := map[uint64][]int{}
	var numbers []uint64
	for i, m := range t.mounts {
		if !slices.Contains(hmVolumeFsTypes, m.fsType) || slices.Contains(cfg.ExcludeMounts, m.point) {
			continue
		}
		if _, ok := groups[m.number()]; !ok {
			numbers = append(numbers, m.number())
		}
		groups[m.number()] = append(groups[m.number()], i)
	}
	slices.Sort(numbers)

	best := func(members []int) hmMount {
		return t.mounts[slices.MinFunc(members, func(a, b int) int { return hmPreferMount(t.mounts[a], t.mounts[b]) })]
	}
	for _, n := range numbers {
		var visible, sandboxed []int
		worst := hmVisible
		for _, i := range groups[n] {
			v := visibility(i)
			switch {
			case v == hmVisible:
				visible = append(visible, i)
			case v == hmHidden && slices.ContainsFunc(covers, func(p string) bool { return hmUnder(p, t.mounts[i].point) }):
				sandboxed = append(sandboxed, i)
			default:
				worst = hmWorse(worst, v)
			}
		}
		var m hmMount
		status := ""
		switch {
		case len(visible) > 0:
			m = best(visible)
		case len(sandboxed) > 0:
			m, status = best(sandboxed), "sandbox_hidden"
		case worst == hmHidden:
			sel.problems = append(sel.problems, hmVolumeProblem{best(groups[n]).point, "mount_hidden"})
			continue
		default:
			sel.problems = append(sel.problems, hmVolumeProblem{best(groups[n]).point, "mount_ambiguous"})
			continue
		}
		if !hmRepresentable(m) {
			sel.problems = append(sel.problems, hmVolumeProblem{m.point, "unrepresentable_name"})
			continue
		}
		sel.entries = append(sel.entries, hmVolume{MountPoint: m.point, FsType: m.fsType, Source: m.source,
			Major: int64(m.major), Minor: int64(m.minor), Status: status})
		sel.mounts = append(sel.mounts, m)
	}

	// A hidden entry may not reuse the mount point of a listed one.
	order := make([]int, len(sel.entries))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		if c := strings.Compare(sel.entries[a].MountPoint, sel.entries[b].MountPoint); c != 0 {
			return c
		}
		return strings.Compare(sel.entries[a].Status, sel.entries[b].Status) // "" (visible) first
	})
	var entries []hmVolume
	var mounts []hmMount
	for _, i := range order {
		if len(entries) > 0 && entries[len(entries)-1].MountPoint == sel.entries[i].MountPoint {
			sel.problems = append(sel.problems, hmVolumeProblem{sel.entries[i].MountPoint, "mount_point_conflict"})
			continue
		}
		entries = append(entries, sel.entries[i])
		mounts = append(mounts, sel.mounts[i])
	}
	sel.entries, sel.mounts = entries, mounts
	return sel
}

func (s hmVolumeSelection) partialReason() string {
	if len(s.problems) == 0 {
		return ""
	}
	p := slices.MinFunc(s.problems, func(a, b hmVolumeProblem) int {
		if c := strings.Compare(a.point, b.point); c != 0 {
			return c
		}
		return slices.Index(hmVolumeProblemRank, a.reason) - slices.Index(hmVolumeProblemRank, b.reason)
	})
	return p.reason
}

// hmVolumeCapacity converts statfs counts into wire bytes with checked
// arithmetic. It never clamps: a contradiction or an unrepresentable value
// is a reason, and then no value is reported.
func hmVolumeCapacity(frsize int64, blocks, bfree, bavail uint64) (total, used, available, reserved int64, reason string) {
	switch {
	case frsize <= 0:
		return 0, 0, 0, 0, "invalid_block_size"
	case bfree > blocks || bavail > bfree:
		return 0, 0, 0, 0, string(hmInconsistent)
	case blocks == 0:
		return 0, 0, 0, 0, "zero_capacity"
	}
	var out [4]int64
	for i, count := range [4]uint64{blocks, blocks - bfree, bavail, bfree - bavail} {
		hi, lo := bits.Mul64(count, uint64(frsize))
		if hi != 0 || lo > maxInt53 {
			return 0, 0, 0, 0, string(hmOutOfRange)
		}
		out[i] = int64(lo)
	}
	if out[1]+out[2]+out[3] != out[0] {
		return 0, 0, 0, 0, string(hmInconsistent)
	}
	return out[0], out[1], out[2], out[3], ""
}

// hmVolumeProbeRequest names one selected mount to measure.
type hmVolumeProbeRequest struct {
	MountID      uint64
	Point        string // exact mountinfo bytes
	Major, Minor uint64
	FsType       string
}

// hmVolumeObservation is what the platform probe saw on one descriptor
// opened on the mount point: identity facts first, then statfs counts.
// Err is the first failing step's error; nothing after it is set.
type hmVolumeObservation struct {
	Err           error
	HaveMountID   bool // statx returned STATX_MNT_ID
	MountID       uint64
	HaveMountRoot bool // statx supports STATX_ATTR_MOUNT_ROOT
	MountRoot     bool
	DevMajor      uint64
	DevMinor      uint64
	Frsize        int64
	Blocks, Bfree uint64
	Bavail        uint64
}

// hmVolumeProbeFunc performs the potentially blocking calls for one mount
// (open, statx or fstat, fstatfs, close). It runs only on a prober slot.
type hmVolumeProbeFunc func(hmVolumeProbeRequest) hmVolumeObservation

// hmVolumeVerify turns an observation into the entry outcome. Capacity is
// accepted only when the descriptor is proven to be on the selected
// filesystem as far as the kernel reports it: the mount ID (statx
// STATX_MNT_ID) and mount-root attribute when available, and the device
// number except for btrfs, whose st_dev is the subvolume's anonymous device
// rather than the superblock device mountinfo shows.
func hmVolumeVerify(req hmVolumeProbeRequest, obs hmVolumeObservation) hmVolume {
	v := hmVolume{Status: "error"}
	switch {
	case obs.Err != nil:
		if errors.Is(obs.Err, fs.ErrPermission) {
			v.Status = "permission_denied"
		} else {
			v.Reason = hmErrnoReason(obs.Err)
		}
	case obs.HaveMountID && obs.MountID != req.MountID,
		obs.HaveMountRoot && !obs.MountRoot,
		req.FsType != "btrfs" && (obs.DevMajor != req.Major || obs.DevMinor != req.Minor):
		v.Reason = "identity_mismatch"
	case req.FsType == "btrfs" && !obs.HaveMountID:
		v.Reason = "identity_unverifiable"
	default:
		total, used, available, reserved, reason := hmVolumeCapacity(obs.Frsize, obs.Blocks, obs.Bfree, obs.Bavail)
		if reason != "" {
			v.Reason = reason
			break
		}
		v = hmVolume{Status: "ok", TotalBytes: total, UsedBytes: used, AvailableBytes: available, ReservedBytes: reserved}
	}
	return v
}

// hmVolumeProbeResult carries a finished probe back to the sample that
// started it.
type hmVolumeProbeResult struct {
	ticket uint64
	gen    uint64
	req    hmVolumeProbeRequest
	obs    hmVolumeObservation
}

// hmVolumeProber bounds the probes of a process: at most limit probe
// goroutines exist at any time, across samples, Reset and configuration
// changes, and a mount point or device with an outstanding probe is never
// probed again until that probe returns. A probe whose observation deadline
// passed keeps its slot until the kernel returns; a permanently blocked
// call holds one slot forever, and further probes are refused, not queued.
type hmVolumeProber struct {
	probe hmVolumeProbeFunc
	limit int
	mu    sync.Mutex
	next  uint64
	busy  map[uint64]hmVolumeProbeRequest // outstanding, by ticket
	freed chan struct{}                   // closed and replaced whenever a slot is released
}

func newHMVolumeProber(probe hmVolumeProbeFunc, limit int) *hmVolumeProber {
	return &hmVolumeProber{probe: probe, limit: limit, busy: map[uint64]hmVolumeProbeRequest{}, freed: make(chan struct{})}
}

// hmDefaultVolumeProber is shared by every collector of the process, so a
// new collector never brings a fresh budget while old probes are pending.
var hmDefaultVolumeProber = sync.OnceValue(func() *hmVolumeProber {
	return newHMVolumeProber(hmProbeVolume, hmVolumeProbeSlots)
})

type hmProbeStart uint8

const (
	hmProbeStarted hmProbeStart = iota
	hmProbePending              // an outstanding probe uses the mount point or device
	hmProbeFull                 // every slot is taken
)

// start launches one probe. The result is sent to out, which must have room
// for every probe started with it, so the goroutine never blocks after its
// calls return.
func (p *hmVolumeProber) start(req hmVolumeProbeRequest, gen uint64, out chan<- hmVolumeProbeResult) (uint64, hmProbeStart) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, other := range p.busy {
		if other.Point == req.Point || other.Major == req.Major && other.Minor == req.Minor {
			return 0, hmProbePending
		}
	}
	if len(p.busy) >= p.limit {
		return 0, hmProbeFull
	}
	p.next++
	ticket := p.next
	p.busy[ticket] = req
	go func() {
		defer p.release(ticket)
		out <- hmVolumeProbeResult{ticket: ticket, gen: gen, req: req, obs: p.probe(req)}
	}()
	return ticket, hmProbeStarted
}

func (p *hmVolumeProber) release(ticket uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.busy, ticket)
	close(p.freed)
	p.freed = make(chan struct{})
}

// released returns a channel closed at the next slot release.
func (p *hmVolumeProber) released() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.freed
}

// outstanding is the number of probe goroutines that have not returned.
func (p *hmVolumeProber) outstanding() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.busy)
}

// hmVolume is one wire volume entry. Values are marshalled only for "ok",
// reason only for "error".
type hmVolume struct {
	MountPoint     string
	FsType         string
	Source         string
	Major          int64
	Minor          int64
	Status         string
	Reason         string
	TotalBytes     int64
	UsedBytes      int64
	AvailableBytes int64
	ReservedBytes  int64
}

func (v hmVolume) MarshalJSON() ([]byte, error) {
	type ident struct {
		MountPoint string `json:"mount_point"`
		FsType     string `json:"fs_type"`
		Source     string `json:"source"`
		Major      int64  `json:"major"`
		Minor      int64  `json:"minor"`
		Status     string `json:"status"`
	}
	id := ident{v.MountPoint, v.FsType, v.Source, v.Major, v.Minor, v.Status}
	switch v.Status {
	case "ok":
		return json.Marshal(struct {
			ident
			TotalBytes     int64 `json:"total_bytes"`
			UsedBytes      int64 `json:"used_bytes"`
			AvailableBytes int64 `json:"available_bytes"`
			ReservedBytes  int64 `json:"reserved_bytes"`
		}{id, v.TotalBytes, v.UsedBytes, v.AvailableBytes, v.ReservedBytes})
	case "error":
		return json.Marshal(struct {
			ident
			Reason string `json:"reason"`
		}{id, v.Reason})
	}
	return json.Marshal(id)
}

// hmVolumesSection is the wire `volumes` section. For "ok": inventory,
// items (never null), reason only for inventory "partial". For
// "unavailable": reason.
type hmVolumesSection struct {
	Status    string
	Reason    string
	IntervalS int
	Inventory string
	Items     []hmVolume
}

func (s hmVolumesSection) MarshalJSON() ([]byte, error) {
	if s.Status != "ok" {
		return json.Marshal(struct {
			Status    string `json:"status"`
			IntervalS int    `json:"interval_s"`
			Reason    string `json:"reason"`
		}{s.Status, s.IntervalS, s.Reason})
	}
	items := s.Items
	if items == nil {
		items = []hmVolume{}
	}
	return json.Marshal(struct {
		Status    string     `json:"status"`
		IntervalS int        `json:"interval_s"`
		Inventory string     `json:"inventory"`
		Items     []hmVolume `json:"items"`
		Reason    string     `json:"reason,omitempty"`
	}{s.Status, s.IntervalS, s.Inventory, items, s.Reason})
}

// hmVolumeSectionBudget is the largest marshalled `volumes` section that
// fits a body carrying only this section with the largest possible item,
// configuration version and clock. Packing it with other sections is a
// later integration step.
var hmVolumeSectionBudget = func() int {
	envelope, err := json.Marshal(map[string]any{
		"item_id":    "00000000-0000-4000-8000-000000000000",
		"config_seq": int64(maxInt53),
		"clock":      map[string]any{"offset_ms": -maxClockMs, "uncertainty_ms": maxClockMs},
		"volumes":    json.RawMessage("0"),
	})
	if err != nil {
		panic(err)
	}
	return hostMetricsMaxBody - (len(envelope) - 1)
}()

// hostVolumeCollector measures volume capacity. Sample and Reset are
// serialized; a sample waits at most budget for its probes, which run on
// the shared prober's slots.
type hostVolumeCollector struct {
	mu      sync.Mutex
	open    hmOpenFunc
	prober  *hmVolumeProber
	timeout time.Duration // per-probe observation deadline
	budget  time.Duration // whole-sample probe deadline
	gen     uint64
	now     func() time.Time
	timer   func(time.Duration) (<-chan time.Time, func() bool)
}

func hmRealTimer(d time.Duration) (<-chan time.Time, func() bool) {
	t := time.NewTimer(d)
	return t.C, t.Stop
}

// newHostVolumeCollector returns a collector. A nil open reads the real
// /proc/self/mountinfo; a nil prober uses the process-wide prober with the
// Linux probe and hmVolumeProbeSlots slots.
func newHostVolumeCollector(open hmOpenFunc, prober *hmVolumeProber) *hostVolumeCollector {
	if open == nil {
		open = hmOpenProc
	}
	if prober == nil {
		prober = hmDefaultVolumeProber()
	}
	return &hostVolumeCollector{open: open, prober: prober, timeout: hmVolumeProbeTimeout, budget: hmVolumeSampleBudget,
		now: time.Now, timer: hmRealTimer}
}

// Reset starts a new generation: results of earlier samples are never
// accepted. It does not touch the prober, so outstanding probes keep their
// slots and their mount points stay blocked.
func (c *hostVolumeCollector) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
}

// checkCapacity validates the key against the wire bounds of the volumes
// section (interval 30 … 3600 s).
func (k hostMetricsSampleKey) checkCapacity() error {
	if !uuidV4.MatchString(k.ItemID) || k.ConfigSeq < 1 || k.ConfigSeq > maxInt53 ||
		k.IntervalS < int(hmCapacity[0]) || k.IntervalS > int(hmCapacity[1]) {
		return errHostMetricsKey
	}
	return nil
}

// Sample reads mountinfo, selects the volumes and probes them, then returns
// the section. The error is only for an invalid key or configuration (no
// read happens). See docs/host-metrics-collectors.md for the outcome and
// inventory rules.
func (c *hostVolumeCollector) Sample(key hostMetricsSampleKey, cfg hmVolumeConfig) (hmVolumesSection, error) {
	if err := key.checkCapacity(); err != nil {
		return hmVolumesSection{}, err
	}
	if err := cfg.check(); err != nil {
		return hmVolumesSection{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	unavailable := func(reason string) hmVolumesSection {
		return hmVolumesSection{Status: "unavailable", Reason: reason, IntervalS: key.IntervalS}
	}
	data, err := hmReadMountinfo(c.open)
	if err != nil {
		return unavailable(hmReadReason(err)), nil
	}
	mounts, err := hmParseMountinfo(data)
	if err != nil {
		return unavailable(hmReadReason(err)), nil
	}
	topology, ok := newHMTopology(mounts)
	if !ok {
		return unavailable("mount_topology_ambiguous"), nil
	}
	sel := hmSelectVolumes(topology, cfg)
	section := hmVolumesSection{Status: "ok", IntervalS: key.IntervalS, Inventory: "complete"}
	if reason := sel.partialReason(); reason != "" {
		section.Inventory, section.Reason = "partial", reason
	}
	entries, mounts := sel.entries, sel.mounts
	if len(entries) > hostMetricsMaxVols {
		entries, mounts = entries[:hostMetricsMaxVols], mounts[:hostMetricsMaxVols]
		if section.Inventory == "complete" {
			section.Inventory = "truncated"
		}
	}
	c.probe(entries, mounts)

	// The longest prefix that fits the single-section body budget, sized
	// with the longer of the inventory values it may end up with.
	worst := hmVolumesSection{Status: "ok", IntervalS: key.IntervalS, Inventory: "truncated", Reason: section.Reason}
	if section.Reason != "" {
		worst.Inventory = "partial"
	}
	base, err := json.Marshal(worst)
	if err != nil {
		return unavailable("internal_error"), nil
	}
	n, used := 0, len(base)
	for ; n < len(entries); n++ {
		data, err := json.Marshal(entries[n])
		if err != nil {
			return unavailable("internal_error"), nil
		}
		add := len(data)
		if n > 0 {
			add++
		}
		if used+add > hmVolumeSectionBudget {
			break
		}
		used += add
	}
	if n < len(entries) {
		entries = entries[:n]
		if section.Inventory == "complete" {
			section.Inventory = "truncated"
		}
	}
	section.Items = entries
	return section, nil
}

// hmProbeRunning is a probe a sample started and still waits for. Only a
// result for exactly this ticket, generation and request is accepted.
type hmProbeRunning struct {
	entry    int
	gen      uint64
	ticket   uint64
	req      hmVolumeProbeRequest
	deadline time.Time
}

func (r hmProbeRunning) accepts(res hmVolumeProbeResult) bool {
	return res.ticket == r.ticket && res.gen == r.gen && res.req == r.req
}

// probe measures the visible entries (status "") on the prober's slots and
// fills their outcome. Nothing waits beyond c.budget.
func (c *hostVolumeCollector) probe(entries []hmVolume, mounts []hmMount) {
	var queue []int
	for i := range entries {
		if entries[i].Status == "" {
			queue = append(queue, i)
		}
	}
	if len(queue) == 0 {
		return
	}
	gen := c.gen
	results := make(chan hmVolumeProbeResult, len(queue))
	active := map[uint64]hmProbeRunning{}
	set := func(i int, outcome hmVolume) {
		e := &entries[i]
		e.Status, e.Reason = outcome.Status, outcome.Reason
		e.TotalBytes, e.UsedBytes, e.AvailableBytes, e.ReservedBytes = outcome.TotalBytes, outcome.UsedBytes, outcome.AvailableBytes, outcome.ReservedBytes
	}
	start := c.now()
	end := start.Add(c.budget)
	next := 0
	for {
		// Taken before trying to start, so a release in between is seen.
		freed := c.prober.released()
		// The time is read again after every start, so no probe is launched
		// once the sample deadline has passed, however long a start took.
		now := c.now()
		for next < len(queue) && now.Before(end) {
			i := queue[next]
			m := mounts[i]
			req := hmVolumeProbeRequest{MountID: m.id, Point: m.point, Major: m.major, Minor: m.minor, FsType: m.fsType}
			ticket, how := c.prober.start(req, gen, results)
			if how == hmProbeFull {
				break
			}
			next++
			if how == hmProbePending {
				set(i, hmVolume{Status: "timeout"})
			} else {
				deadline := now.Add(c.timeout)
				if deadline.After(end) {
					deadline = end
				}
				active[ticket] = hmProbeRunning{entry: i, gen: gen, ticket: ticket, req: req, deadline: deadline}
			}
			now = c.now()
		}
		if len(active) == 0 && (next == len(queue) || !now.Before(end)) {
			break
		}
		wake := end
		for _, r := range active {
			if r.deadline.Before(wake) {
				wake = r.deadline
			}
		}
		fired, stop := c.timer(wake.Sub(now))
		select {
		case res := <-results:
			// Accepted only if received before the probe's and the sample's
			// observation deadlines. The time is read after the receive, so a
			// result that completed in time but is received late (the select
			// may also pick it over a fired timer) is a timeout.
			if r, ok := active[res.ticket]; ok && r.accepts(res) {
				if at := c.now(); at.Before(r.deadline) && at.Before(end) {
					set(r.entry, hmVolumeVerify(r.req, res.obs))
				} else {
					set(r.entry, hmVolume{Status: "timeout"})
				}
				delete(active, res.ticket)
			}
		case <-freed:
		case <-fired:
		}
		stop()
		now = c.now()
		for ticket, r := range active {
			if !now.Before(r.deadline) {
				set(r.entry, hmVolume{Status: "timeout"})
				delete(active, ticket)
			}
		}
	}
	for _, i := range queue[next:] {
		set(i, hmVolume{Status: "error", Reason: "probe_slots_exhausted"})
	}
}
