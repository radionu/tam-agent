//go:build linux

package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

// Pre-stage repair handles exactly one proven pre-adoption state: the RC2
// bootstrap downloader created the shared /var/lib/tam-edge 0700 and only its
// private bootstrap-downloads below it, and no stage has run. It is separate from
// adoption-repair-traversal (an armed plan) and needs no instance or plan. Only
// the parent's mode changes; downloaded assets are never moved, rewritten,
// deleted or executed, and the legacy client is never touched.
const (
	prestageCommand   = "prestage-repair-shared-parent"
	prestageDownloads = "bootstrap-downloads"
	prestageIntent    = "shared-parent-repair.intent"
	prestageDone      = "shared-parent-repair.done"
	prestageTemp      = "shared-parent-repair.tmp"
	prestageIncoming  = 4
)

// incoming-* names are Python tempfile.mkdtemp(prefix='incoming-') names.
var prestageIncomingName = regexp.MustCompile(`^incoming-[a-z0-9_]{8}$`)

// The record is deterministic for one parent inode and one exact inventory, so
// a resumed command republishes identical bytes.
type prestageRepair struct {
	Format          int    `json:"format"`
	Command         string `json:"command"`
	ParentDevice    uint64 `json:"parent_device"`
	ParentInode     uint64 `json:"parent_inode"`
	DownloadsDevice uint64 `json:"downloads_device"`
	DownloadsInode  uint64 `json:"downloads_inode"`
	ModeBefore      uint32 `json:"mode_before"`
	ModeAfter       uint32 `json:"mode_after"`
	Downloads       int    `json:"downloads"`
	Inventory       string `json:"inventory_sha256"`
}

// Host proofs that no managed account or unit exists. Neither may create,
// change, start or stop anything.
type prestageHost interface {
	ManagedAccountsAbsent() error
	ManagedUnitsAbsent(context.Context) error
}

func (a *freshAdmin) repairPrestage(ctx context.Context) error {
	host, ok := a.host.(prestageHost)
	if !ok {
		return errBootstrap
	}
	parent, e := traversalWalk(a.fs, traversalParent)
	if e != nil {
		return errBootstrap
	}
	defer parent.f.Close()
	// Exclusive for the whole repair; a concurrent repair refuses unchanged.
	if syscall.Flock(int(parent.f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errBootstrap
	}
	want, mode, downloads, e := a.prestageProve(ctx, host, parent)
	if e != nil {
		return e
	}
	defer downloads.f.Close()
	intent, intentErr := prestageRecord(downloads, prestageIntent)
	done, doneErr := prestageRecord(downloads, prestageDone)
	if (intentErr != nil && !os.IsNotExist(intentErr)) || (doneErr != nil && !os.IsNotExist(doneErr)) || (doneErr == nil && intentErr != nil) {
		return errBootstrap
	}
	if intentErr == nil && !bytes.Equal(intent, freshJSON(want)) {
		return errBootstrap
	}
	if doneErr == nil {
		// Completed: only re-prove the exact repaired layout.
		if mode != traversalAfter || !bytes.Equal(done, intent) {
			return errBootstrap
		}
		return nil
	}
	// Only the exact RC2 defect starts a repair; a 0755 parent without this
	// command's intent was not produced here and refuses.
	if intentErr != nil && mode != traversalBefore {
		return errBootstrap
	}
	if e = a.point("prestage-verified"); e != nil {
		return e
	}
	if e = a.prestagePublish(downloads, prestageIntent, freshJSON(want)); e != nil {
		return e
	}
	if e = a.point("prestage-intent"); e != nil {
		return e
	}
	if mode == traversalBefore {
		// The downloader and stage do not take this lock, so the whole bound
		// state is proven again immediately before the parent is widened.
		if e = a.prestageReprove(ctx, host, parent, want, traversalBefore); e != nil {
			return e
		}
		r := traversalRepair{ParentDevice: want.ParentDevice, ParentInode: want.ParentInode}
		if e = traversalWiden(a.fs, parent, r); e != nil {
			return e
		}
	}
	if e = a.point("prestage-parent"); e != nil {
		return e
	}
	// done is published only for the state that is still exactly bound.
	if e = a.prestageReprove(ctx, host, parent, want, traversalAfter); e != nil {
		return e
	}
	return a.prestagePublish(downloads, prestageDone, freshJSON(want))
}

// prestageProve proves the complete bound state from the held parent
// descriptor: its identity, ACL and mode, its exact entries, the private
// downloads directory, managed-state absence and the full download inventory.
func (a *freshAdmin) prestageProve(ctx context.Context, host prestageHost, parent *managedDir) (prestageRepair, uint32, *managedDir, error) {
	var pst, dst syscall.Stat_t
	if syscall.Fstat(int(parent.f.Fd()), &pst) != nil || traversalACL(int(parent.f.Fd())) != nil {
		return prestageRepair{}, 0, nil, errBootstrap
	}
	mode := pst.Mode & 07777
	if mode != traversalBefore && mode != traversalAfter {
		return prestageRepair{}, 0, nil, errBootstrap
	}
	if _, e := parent.f.Seek(0, io.SeekStart); e != nil {
		return prestageRepair{}, 0, nil, errBootstrap
	}
	names, e := parent.f.Readdirnames(-1)
	if e != nil || len(names) != 1 || names[0] != prestageDownloads {
		return prestageRepair{}, 0, nil, errBootstrap
	}
	df, e := traversalChild(int(parent.f.Fd()), prestageDownloads, int64(a.fs.uid), 0700)
	if e != nil {
		return prestageRepair{}, 0, nil, errBootstrap
	}
	fail := func(e error) (prestageRepair, uint32, *managedDir, error) {
		df.Close()
		return prestageRepair{}, 0, nil, e
	}
	if syscall.Fstat(int(df.Fd()), &dst) != nil {
		return fail(errBootstrap)
	}
	if e = a.prestageAbsent(ctx, host); e != nil {
		return fail(e)
	}
	count, inventory, e := prestageInventory(a.fs.uid, df)
	if e != nil {
		return fail(e)
	}
	want := prestageRepair{Format: 1, Command: prestageCommand, ParentDevice: uint64(pst.Dev), ParentInode: pst.Ino, DownloadsDevice: uint64(dst.Dev), DownloadsInode: dst.Ino, ModeBefore: traversalBefore, ModeAfter: traversalAfter, Downloads: count, Inventory: inventory}
	return want, mode, &managedDir{df, a.fs.uid}, nil
}

// prestageReprove requires the freshly proven state, the parent mode and the
// durable intent to be exactly what the intent bound. Any change refuses.
func (a *freshAdmin) prestageReprove(ctx context.Context, host prestageHost, parent *managedDir, want prestageRepair, mode uint32) error {
	got, now, downloads, e := a.prestageProve(ctx, host, parent)
	if e != nil {
		return e
	}
	defer downloads.f.Close()
	intent, e := prestageRecord(downloads, prestageIntent)
	if e != nil || now != mode || !bytes.Equal(freshJSON(got), freshJSON(want)) || !bytes.Equal(intent, freshJSON(want)) {
		return errBootstrap
	}
	return nil
}

// prestageAbsent proves no stage, plan, configuration, installed global, unit or
// account exists. Anything managed or ambiguous refuses.
func (a *freshAdmin) prestageAbsent(ctx context.Context, host prestageHost) error {
	for _, p := range []string{"/etc/tam-edge", "/opt/tam-edge", "/run/tam-edge", "/usr/libexec/tam-edge-admin", "/usr/libexec/tam-edge-supervisor"} {
		if e := prestageMissing(a.fs, p); e != nil {
			return e
		}
	}
	for _, base := range []string{"/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient", "/run/systemd/generator.early", "/etc/systemd/system", "/etc/systemd/system.attached", "/run/systemd/system", "/run/systemd/system.attached", "/run/systemd/generator", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/run/systemd/generator.late"} {
		if e := prestageNoUnits(a.fs, base); e != nil {
			return e
		}
	}
	if host.ManagedAccountsAbsent() != nil || host.ManagedUnitsAbsent(ctx) != nil {
		return errBootstrap
	}
	return nil
}

// prestageMissing proves path does not exist, without following links.
func prestageMissing(fs freshFS, path string) error {
	d, e := traversalWalk(fs, filepath.Dir(path))
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return errBootstrap
	}
	defer d.f.Close()
	// A link yields ELOOP and any other object opens; only ENOENT is absence.
	fd, e := syscall.Openat(int(d.f.Fd()), filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e == nil {
		syscall.Close(fd)
	}
	if e != syscall.ENOENT {
		return errBootstrap
	}
	return nil
}

// prestageNoUnits refuses any tam-edge* unit, drop-in or dependency link in a
// unit search directory, including one level of *.wants/*.requires/*.upholds/*.d.
// No unit file name has these suffixes, so such an entry that is a symlink,
// a non-directory or unreadable is ambiguous and refuses rather than being
// treated as absence.
func prestageNoUnits(fs freshFS, base string) error {
	d, e := traversalWalk(fs, base)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return errBootstrap
	}
	defer d.f.Close()
	names, e := d.f.Readdirnames(65536)
	if e != nil && e != io.EOF || len(names) >= 65536 {
		return errBootstrap
	}
	for _, n := range names {
		if strings.HasPrefix(n, "tam-edge") {
			return errBootstrap
		}
		if !strings.HasSuffix(n, ".wants") && !strings.HasSuffix(n, ".requires") && !strings.HasSuffix(n, ".upholds") && !strings.HasSuffix(n, ".d") {
			continue
		}
		fd, e := syscall.Openat(int(d.f.Fd()), n, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return errBootstrap
		}
		sub := os.NewFile(uintptr(fd), n)
		inner, e := sub.Readdirnames(65536)
		sub.Close()
		if e != nil && e != io.EOF || len(inner) >= 65536 {
			return errBootstrap
		}
		for _, x := range inner {
			if strings.HasPrefix(x, "tam-edge") {
				return errBootstrap
			}
		}
	}
	return nil
}

// prestageRecord reads one exact private repair record.
func prestageRecord(d *managedDir, n string) ([]byte, error) {
	h, e := d.open(n, syscall.O_RDONLY, 0)
	if e != nil {
		if os.IsNotExist(e) {
			return nil, e
		}
		return nil, errBootstrap
	}
	st, e := h.Stat()
	h.Close()
	if e != nil || st.Mode().Perm() != 0600 {
		return nil, errBootstrap
	}
	b, e := d.read(n, 4096)
	var v prestageRepair
	if e != nil || bootstrapClosedJSON(b, &v) != nil {
		return nil, errBootstrap
	}
	return b, nil
}

// prestagePublish is exclusive or exact-byte idempotent. Its one fixed
// temporary name is reused, so an interruption leaves no unbounded residue.
func (a *freshAdmin) prestagePublish(d *managedDir, n string, b []byte) error {
	if old, e := prestageRecord(d, n); e == nil {
		if !bytes.Equal(old, b) {
			return errBootstrap
		}
		return nil
	} else if !os.IsNotExist(e) {
		return e
	}
	if e := diskReserve(d, int64(len(b))); e != nil {
		return e
	}
	h, e := d.open(prestageTemp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_TRUNC, 0600)
	if e != nil {
		return errBootstrap
	}
	defer h.Close()
	if _, e = h.Write(b); e != nil {
		return e
	}
	if e = h.Chmod(0600); e != nil {
		return e
	}
	if e = h.Sync(); e != nil {
		return e
	}
	if e = a.point("prestage-temp:" + n); e != nil {
		return e
	}
	if e = syscall.Renameat(int(d.f.Fd()), prestageTemp, int(d.f.Fd()), n); e != nil {
		return e
	}
	return d.f.Sync()
}

type prestageEntry struct {
	Path   string `json:"path"`
	Dir    bool   `json:"dir"`
	Mode   uint32 `json:"mode"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
}

// prestageInventory proves bootstrap-downloads holds only complete downloader
// outputs (plus this command's own records) and returns their count and an
// exact digest of names, types, modes, inodes, sizes and content hashes.
func prestageInventory(uid uint32, downloads *os.File) (int, string, error) {
	names, e := downloads.Readdirnames(64)
	if e != nil && e != io.EOF || len(names) >= 64 {
		return 0, "", errBootstrap
	}
	sort.Strings(names)
	var out []prestageEntry
	count := 0
	for _, n := range names {
		switch {
		case n == prestageIntent || n == prestageDone || n == prestageTemp:
			// Records are verified exactly by the caller; the temporary is bounded.
			if _, e := prestageFile(int(downloads.Fd()), n, uid, 0600, 4096); e != nil {
				return 0, "", errBootstrap
			}
		case prestageIncomingName.MatchString(n):
			count++
			if count > prestageIncoming {
				return 0, "", errBootstrap
			}
			entries, e := prestageDownload(int(downloads.Fd()), n, uid)
			if e != nil {
				return 0, "", errBootstrap
			}
			out = append(out, entries...)
		default:
			return 0, "", errBootstrap
		}
	}
	h := sha256.Sum256(freshJSON(out))
	return count, hex.EncodeToString(h[:]), nil
}

// prestageDownload verifies one incoming-* directory is exactly the layout the
// downloader leaves after success: the descriptor, its four pinned assets and
// optionally the three runtime files selected from the bounded manifest.
func prestageDownload(dir int, n string, uid uint32) ([]prestageEntry, error) {
	stage, top, e := prestageDir(dir, n, n, uid)
	if e != nil {
		return nil, e
	}
	defer stage.Close()
	names, e := stage.Readdirnames(8)
	if e != nil && e != io.EOF {
		return nil, errBootstrap
	}
	sort.Strings(names)
	if len(names) != 2 && len(names) != 3 || names[0] != "assets" || names[1] != "bootstrap-descriptor.json" || len(names) == 3 && names[2] != "runtime" {
		return nil, errBootstrap
	}
	out := []prestageEntry{top}
	raw, entry, e := prestageRead(int(stage.Fd()), n+"/bootstrap-descriptor.json", "bootstrap-descriptor.json", uid, 0600, 64<<10)
	if e != nil {
		return nil, e
	}
	out = append(out, entry)
	d, e := parseBootstrapDescriptor(raw)
	if e != nil {
		return nil, e
	}
	assets, top, e := prestageDir(int(stage.Fd()), "assets", n+"/assets", uid)
	if e != nil {
		return nil, e
	}
	defer assets.Close()
	out = append(out, top)
	files := map[string]bootstrapFile{}
	for _, f := range d.Files {
		files[f.Name] = f
	}
	got, e := prestageFiles(assets, n+"/assets", uid, len(files), func(name string) (uint32, int64, string, bool) {
		f, ok := files[name]
		mode := uint32(0600)
		if name == "tam-edge-admin" {
			mode = 0700
		}
		return mode, f.Size, f.SHA256, ok
	})
	if e != nil {
		return nil, e
	}
	out = append(out, got...)
	if len(names) == 2 {
		return out, nil
	}
	runtime, top, e := prestageDir(int(stage.Fd()), "runtime", n+"/runtime", uid)
	if e != nil {
		return nil, e
	}
	defer runtime.Close()
	out = append(out, top)
	manifest, _, e := prestageRead(int(runtime.Fd()), "", "tam-edge-runtime.manifest.json", uid, 0600, 16384)
	if e != nil {
		return nil, e
	}
	// The same bounded selector as the downloader; not a signature check.
	var m struct {
		Artifacts []struct {
			OS     string `json:"os"`
			Arch   string `json:"arch"`
			Name   string `json:"name"`
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		} `json:"artifacts"`
	}
	arch := strings.TrimPrefix(d.Platform, "linux-")
	if json.Unmarshal(manifest, &m) != nil || len(m.Artifacts) > 2 {
		return nil, errBootstrap
	}
	native := "tam-edge-linux-" + arch
	var size int64
	var digest string
	for _, x := range m.Artifacts {
		if x.OS == "linux" && x.Arch == arch {
			if digest != "" || x.Name != native || x.Size < 1 || x.Size > 256<<20 || !bootstrapHash.MatchString(x.SHA256) {
				return nil, errBootstrap
			}
			size, digest = x.Size, x.SHA256
		}
	}
	if digest == "" {
		return nil, errBootstrap
	}
	got, e = prestageFiles(runtime, n+"/runtime", uid, 3, func(name string) (uint32, int64, string, bool) {
		switch name {
		case "tam-edge-runtime.manifest.json":
			return 0600, -16384, "", true
		case "tam-edge-runtime.manifest.json.jws":
			return 0600, -1024, "", true
		case native:
			return 0600, size, digest, true
		}
		return 0, 0, "", false
	})
	if e != nil {
		return nil, e
	}
	return append(out, got...), nil
}

// prestageFiles requires exactly want regular files, each accepted by spec:
// a positive size is exact and pinned by digest; a negative size is a bound.
func prestageFiles(d *os.File, path string, uid uint32, want int, spec func(string) (uint32, int64, string, bool)) ([]prestageEntry, error) {
	names, e := d.Readdirnames(want + 1)
	if e != nil && e != io.EOF || len(names) != want {
		return nil, errBootstrap
	}
	sort.Strings(names)
	var out []prestageEntry
	for _, x := range names {
		mode, size, digest, ok := spec(x)
		if !ok {
			return nil, errBootstrap
		}
		max := size
		if size < 0 {
			max = -size
		}
		entry, e := prestageFile(int(d.Fd()), x, uid, mode, max)
		if e != nil || size > 0 && (entry.Size != size || entry.SHA256 != digest) {
			return nil, errBootstrap
		}
		entry.Path = path + "/" + x
		out = append(out, entry)
	}
	return out, nil
}

func prestageDir(dir int, n, path string, uid uint32) (*os.File, prestageEntry, error) {
	f, e := traversalChild(dir, n, int64(uid), 0700)
	if e != nil {
		return nil, prestageEntry{}, errBootstrap
	}
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil {
		f.Close()
		return nil, prestageEntry{}, errBootstrap
	}
	return f, prestageEntry{Path: path, Dir: true, Mode: 0700, Device: uint64(st.Dev), Inode: st.Ino}, nil
}

func prestageRead(dir int, path, n string, uid uint32, mode uint32, max int64) ([]byte, prestageEntry, error) {
	fd, e := syscall.Openat(dir, n, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, prestageEntry{}, errBootstrap
	}
	f := os.NewFile(uintptr(fd), n)
	defer f.Close()
	entry, e := prestageCheck(f, uid, mode, max)
	if e != nil {
		return nil, entry, e
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) != entry.Size {
		return nil, entry, errBootstrap
	}
	h := sha256.Sum256(b)
	entry.SHA256 = hex.EncodeToString(h[:])
	entry.Path = path
	return b, entry, nil
}

// prestageFile hashes one exact private regular file without retaining it.
func prestageFile(dir int, n string, uid uint32, mode uint32, max int64) (prestageEntry, error) {
	fd, e := syscall.Openat(dir, n, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return prestageEntry{}, errBootstrap
	}
	f := os.NewFile(uintptr(fd), n)
	defer f.Close()
	entry, e := prestageCheck(f, uid, mode, max)
	if e != nil {
		return entry, e
	}
	h := sha256.New()
	c, e := io.Copy(h, io.LimitReader(f, max+1))
	if e != nil || c != entry.Size {
		return entry, errBootstrap
	}
	entry.SHA256 = hex.EncodeToString(h.Sum(nil))
	return entry, nil
}

func prestageCheck(f *os.File, uid uint32, mode uint32, max int64) (prestageEntry, error) {
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != uid || st.Nlink != 1 || st.Mode&07777 != mode || st.Size < 0 || st.Size > max || traversalACL(int(f.Fd())) != nil {
		return prestageEntry{}, errBootstrap
	}
	return prestageEntry{Mode: mode, Device: uint64(st.Dev), Inode: st.Ino, Size: st.Size}, nil
}

// ManagedAccountsAbsent proves no tam-edge-* user, group or supplementary
// membership exists. It creates nothing.
func (h freshSystemHost) ManagedAccountsAbsent() error {
	for _, path := range []string{"/etc/passwd", "/etc/group"} {
		rows, e := h.readRows(path)
		if e != nil {
			return e
		}
		for _, r := range rows {
			if len(r) < 3 || strings.HasPrefix(r[0], "tam-edge") {
				return errBootstrap
			}
			if path == "/etc/group" {
				if len(r) != 4 {
					return errBootstrap
				}
				for _, member := range strings.Split(r[3], ",") {
					if strings.HasPrefix(member, "tam-edge") {
						return errBootstrap
					}
				}
			}
		}
	}
	return nil
}

// ManagedUnitsAbsent proves systemd has no tam-edge* unit loaded, in any state.
// It only lists. Unit files are proven absent by the unit directory scan, since
// list-unit-files exits nonzero for an empty match on some systemd versions.
func (h freshSystemHost) ManagedUnitsAbsent(ctx context.Context) error {
	out, e := h.control(ctx, "list-units", "--all", "--plain", "--no-legend", "--no-pager", "tam-edge*")
	if e != nil || out != "" {
		return errBootstrap
	}
	return nil
}

var _ prestageHost = freshSystemHost{}
