//go:build linux

package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// BootstrapBuildCommit is stamped by the reviewed bootstrap build. It is not trust.
var BootstrapBuildCommit string

const freshBase = "/var/lib/tam-edge/bootstrap/"

type freshPlan struct {
	Format        int                 `json:"format"`
	ID            string              `json:"id"`
	Instance      string              `json:"instance"`
	Descriptor    bootstrapDescriptor `json:"descriptor"`
	DescriptorPin string              `json:"descriptor_pin"`
	Config        managedConfig       `json:"config"`
	Release       releaseRef          `json:"release"`
	Source        string              `json:"source,omitempty"`
}
type freshRecord struct {
	Format   int    `json:"format"`
	ID       string `json:"id"`
	Plan     string `json:"plan"`
	Instance string `json:"instance"`
	Phase    string `json:"phase"`
	UID      int    `json:"uid"`
	GID      int    `json:"gid"`
}

func (r freshRecord) valid() bool {
	if r.Format != 1 || !uuidV4.MatchString(r.ID) || !bootstrapHash.MatchString(r.Plan) || !freshInstance(r.Instance) {
		return false
	}
	switch r.Phase {
	case "staged":
		return r.UID == 0 && r.GID == 0
	case "installing", "prepared", "startup_armed":
		return r.UID > 0 && r.GID == r.UID
	}
	return false
}
func freshInstance(s string) bool { return len(s) <= 23 && instancePattern.MatchString(s) }
func freshHash(b []byte) string   { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func freshJSON(v any) []byte      { b, _ := json.Marshal(v); return b }

// The root capability is / in production and a private temporary tree in tests.
// No path-prefix bypass or fixture flag exists in the executable.
type freshFS struct {
	root *os.File
	uid  uint32
}

func (f freshFS) dir(path string, create bool, owner uint32, mode uint32) (*managedDir, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errBootstrap
	}
	fd, e := syscall.Openat(int(f.root.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, n := range parts {
		last := i == len(parts)-1
		next, e := syscall.Openat(fd, n, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if os.IsNotExist(e) && create {
			m := uint32(0755)
			if last {
				m = mode
			}
			if e = syscall.Mkdirat(fd, n, m); e == nil {
				next, e = syscall.Openat(fd, n, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
				if e == nil && last && owner != f.uid {
					e = syscall.Fchown(next, int(owner), int(owner))
				}
				if e == nil {
					e = syscall.Fchmod(next, m)
				}
				if e == nil {
					e = syscall.Fsync(next)
				}
				if e == nil {
					e = syscall.Fsync(fd)
				}
			}
		}
		syscall.Close(fd)
		if e != nil {
			if next >= 0 {
				syscall.Close(next)
			}
			return nil, e
		}
		fd = next
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || st.Mode&0022 != 0 || (!last && st.Uid != f.uid) || (last && (st.Uid != owner || st.Mode&07777 != mode)) {
			syscall.Close(fd)
			return nil, errBootstrap
		}
	}
	return &managedDir{os.NewFile(uintptr(fd), path), owner}, nil
}
func (f freshFS) input(path string, cap int64, private bool) ([]byte, error) {
	d, e := f.dir(filepath.Dir(path), false, f.uid, 0700)
	// Transported input directories may be public but must still be protected.
	if e != nil {
		d, e = f.dir(filepath.Dir(path), false, f.uid, 0755)
	}
	if e != nil {
		return nil, e
	}
	defer d.f.Close()
	h, e := d.open(filepath.Base(path), syscall.O_RDONLY, 0)
	if e != nil {
		return nil, e
	}
	defer h.Close()
	st, e := h.Stat()
	if e != nil || (private && st.Mode().Perm() != 0600) {
		return nil, errBootstrap
	}
	b, e := io.ReadAll(io.LimitReader(h, cap+1))
	if e != nil || int64(len(b)) > cap {
		return nil, errBootstrap
	}
	return b, nil
}

// Publish is exclusive or exact-byte idempotent. It never replaces global code,
// configuration, existing identity, or another transaction's evidence.
func freshPublish(d *managedDir, n string, b []byte, mode uint32) error {
	old, e := d.open(n, syscall.O_RDONLY, 0)
	if e == nil {
		defer old.Close()
		st, e := old.Stat()
		if e != nil || st.Mode().Perm() != os.FileMode(mode) {
			return errBootstrap
		}
		v, e := io.ReadAll(io.LimitReader(old, int64(len(b))+1))
		if e != nil || !bytes.Equal(v, b) {
			return errBootstrap
		}
		return nil
	}
	if !os.IsNotExist(e) {
		return e
	}
	if e = diskReserve(d, int64(len(b))); e != nil {
		return e
	}
	tmp := randomName()
	h, e := d.open(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer h.Close()
	if _, e = h.Write(b); e != nil {
		return e
	}
	if e = h.Chmod(os.FileMode(mode)); e != nil {
		return e
	}
	if e = h.Sync(); e != nil {
		return e
	}
	// Callers hold the transaction or short global publication lock.
	if e = syscall.Renameat(int(d.f.Fd()), tmp, int(d.f.Fd()), n); e != nil {
		return e
	}
	return d.f.Sync()
}
func fdString(f *os.File) string { return fmtInt(int(f.Fd())) }

// OS mutations are isolated behind one adapter; tests never invoke host tools.
type freshHost interface {
	Reserve(string) (int, int, error)
	Account(string, int, int) error
	Activate(context.Context, string) error
	Ready(context.Context, string) (bool, error)
	Stopped(context.Context, string) (bool, error)
	Absent(string) error
}
type freshAdmin struct {
	fs        freshFS
	host      freshHost
	transport func(string) *transport
	fault     func(string) error
	// capacity replaces the supervisor upgrade's filesystem facts in tests.
	capacity func(path string) (upgradeCapacity, error)
	// timing replaces the supervisor switch's stop and readiness bounds in
	// tests.
	timing *upgradeTiming
}

func (a *freshAdmin) point(s string) error {
	if a.fault != nil {
		return a.fault(s)
	}
	return nil
}
func (a *freshAdmin) global(fn func() error) error {
	d, e := a.fs.dir("/var/lib/tam-edge/bootstrap", true, a.fs.uid, 0700)
	if e != nil {
		return e
	}
	defer d.f.Close()
	h, e := d.lock("global.lock")
	if e != nil {
		return e
	}
	defer h.Close()
	return fn()
}
func (a *freshAdmin) transaction(instance, id string, fn func(*managedDir, *freshPlan, *freshRecord) error) error {
	return a.lease(instance, id, false, fn)
}

// lease is transaction with an explicit retirement mode. Only abandonment may
// lease a directory that already carries its durable abandonment marker.
func (a *freshAdmin) lease(instance, id string, retiring bool, fn func(*managedDir, *freshPlan, *freshRecord) error) error {
	if !freshInstance(instance) || !uuidV4.MatchString(id) {
		return errBootstrap
	}
	d, e := a.fs.dir(freshBase+instance, false, a.fs.uid, 0700)
	if e != nil {
		return e
	}
	defer d.f.Close()
	return a.leased(d, instance, id, retiring, fn)
}
func (a *freshAdmin) leased(d *managedDir, instance, id string, retiring bool, fn func(*managedDir, *freshPlan, *freshRecord) error) error {
	if !freshInstance(instance) || !uuidV4.MatchString(id) {
		return errBootstrap
	}
	// Each dir() opens an independent file description. Directory flock needs
	// no writable descriptor or lock-file creation, so supervisor admission also
	// works under ProtectSystem=strict without adding a bootstrap write path.
	if e := syscall.Flock(int(d.f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return e
	}
	defer syscall.Flock(int(d.f.Fd()), syscall.LOCK_UN)
	p, r, e := a.planAt(d, instance, id, retiring)
	if e != nil {
		return e
	}
	return fn(d, p, r)
}

// planAt reads and binds plan.json and fresh.json of a plan directory whose
// lease the caller holds.
func (a *freshAdmin) planAt(d *managedDir, instance, id string, retiring bool) (*freshPlan, *freshRecord, error) {
	// A description opened before an abandonment rename still reaches the
	// archived inode. Only the inode currently named by the path may proceed,
	// and the in-directory marker refuses even if the archive is moved back.
	if !a.current(d, instance) || (!retiring && abandonMarked(d)) {
		return nil, nil, errBootstrap
	}
	var p freshPlan
	var r freshRecord
	b, e := d.read("plan.json", 96<<10)
	if e != nil || requiredObject(b, []string{"format", "id", "instance", "descriptor", "descriptor_pin", "config", "release"}) != nil || bootstrapClosedJSON(b, &p) != nil || p.Format != 1 || p.ID != id || p.Instance != instance {
		return nil, nil, errBootstrap
	}
	v, e := d.read("fresh.json", 4096)
	if e != nil || requiredObject(v, []string{"format", "id", "plan", "instance", "phase", "uid", "gid"}) != nil || bootstrapClosedJSON(v, &r) != nil || !r.valid() || r.ID != id || r.Instance != instance || freshHash(b) != r.Plan {
		return nil, nil, errBootstrap
	}
	return &p, &r, nil
}

// current reports whether the instance path still names the leased inode.
func (a *freshAdmin) current(d *managedDir, instance string) bool {
	x, e := a.fs.dir(freshBase+instance, false, a.fs.uid, 0700)
	if e != nil {
		return false
	}
	defer x.f.Close()
	var held, named syscall.Stat_t
	return syscall.Fstat(int(d.f.Fd()), &held) == nil && syscall.Fstat(int(x.f.Fd()), &named) == nil && held.Dev == named.Dev && held.Ino == named.Ino
}

// Destination resources a never-prepared plan must not have created.
func (a *freshAdmin) destinationAbsent(instance string) error {
	for _, path := range []string{"/var/lib/tam-edge/control/" + instance, "/var/lib/tam-edge/runtime/" + instance, "/opt/tam-edge/instances/" + instance} {
		d, er := a.fs.dir(path, false, a.fs.uid, 0700)
		if er == nil {
			d.f.Close()
			return errBootstrap
		}
		if !os.IsNotExist(er) {
			return errBootstrap
		}
	}
	if _, er := a.fs.input("/etc/tam-edge/instances/"+instance+".json", 8192, false); !os.IsNotExist(er) {
		return errBootstrap
	}
	return nil
}

type freshStageInput struct{ instance, descriptor, pin, bundle, keys, manifest, signature, artifact, audience, telemetry, repository string }

func freshTrust(keys []string) (map[string]ed25519.PublicKey, error) {
	if len(keys) < 1 || len(keys) > 2 {
		return nil, errBootstrap
	}
	out := map[string]ed25519.PublicKey{}
	for _, s := range keys {
		v, e := canonicalB64(s)
		if e != nil || len(v) != 32 {
			return nil, errBootstrap
		}
		k := ed25519.PublicKey(v)
		id := thumbprint(k)
		if out[id] != nil {
			return nil, errBootstrap
		}
		out[id] = k
	}
	return out, nil
}

// Inspect ELF and Go build metadata without executing any candidate. Go release
// builds must carry exact source stamps; runtime also carries its signed version.
func freshExecutable(b []byte, arch, kind, commit, version string) error {
	e, e1 := elf.NewFile(bytes.NewReader(b))
	if e1 != nil {
		return errBootstrap
	}
	defer e.Close()
	machine := elf.EM_X86_64
	if arch == "arm64" {
		machine = elf.EM_AARCH64
	}
	if e.Class != elf.ELFCLASS64 || e.Data != elf.ELFDATA2LSB || e.Machine != machine || (e.Type != elf.ET_EXEC && e.Type != elf.ET_DYN) {
		return errBootstrap
	}
	info, err := buildinfo.Read(bytes.NewReader(b))
	if err != nil || info.Path != "github.com/radionu/tam-logcenter/edge/cmd/"+kind {
		return errBootstrap
	}
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	if settings["GOOS"] != "linux" || settings["GOARCH"] != arch {
		return errBootstrap
	}
	stamp := func(name, value string) bool {
		fields := strings.Fields(settings["-ldflags"])
		for i, s := range fields {
			s = strings.Trim(s, "'\"")
			if s == "-X" && i+1 < len(fields) {
				s = strings.Trim(fields[i+1], "'\"")
			} else {
				s = strings.TrimPrefix(s, "-X=")
			}
			if s == "github.com/radionu/tam-logcenter/edge/internal/client."+name+"="+value {
				return true
			}
		}
		return false
	}
	if kind == "tam-edge" {
		if !stamp("RuntimeBuildCommit", commit) || !stamp("RuntimeBuildVersion", version) {
			return errBootstrap
		}
	} else if !stamp("BootstrapBuildCommit", commit) {
		return errBootstrap
	}
	return nil
}

// verifyBundle checks a bootstrap descriptor against its independently conveyed
// pin and the exact four-file bundle it names: file set, sizes, digests, ELF and
// Go build metadata with the descriptor's source stamp, and unit templates equal
// to the compiled-in templates. No candidate is executed. On refusal the failing
// part is "descriptor", "bundle" or "template".
func (a *freshAdmin) verifyBundle(descriptor, pin, dir, repository string) (*bootstrapDescriptor, []byte, map[string][]byte, string, error) {
	if !bootstrapHash.MatchString(pin) || !repositoryPattern.MatchString(repository) {
		return nil, nil, nil, "descriptor", errBootstrap
	}
	raw, e := a.fs.input(descriptor, 64<<10, false)
	if e != nil || freshHash(raw) != pin {
		return nil, nil, nil, "descriptor", errBootstrap
	}
	desc, e := parseBootstrapDescriptor(raw)
	if e != nil || desc.Platform != "linux-"+runtimeArch() || desc.Repository != repository {
		return nil, nil, nil, "descriptor", errBootstrap
	}
	bundle, e := a.fs.dir(dir, false, a.fs.uid, 0700)
	if e != nil {
		bundle, e = a.fs.dir(dir, false, a.fs.uid, 0755)
	}
	if e != nil {
		return nil, nil, nil, "bundle", errBootstrap
	}
	names, e := bundle.f.Readdirnames(5)
	bundle.f.Close()
	if (e != nil && e != io.EOF) || len(names) != 4 {
		return nil, nil, nil, "bundle", errBootstrap
	}
	allowed := map[string]bool{}
	for _, f := range desc.Files {
		allowed[f.Name] = true
	}
	for _, n := range names {
		if !allowed[n] {
			return nil, nil, nil, "bundle", errBootstrap
		}
	}
	blobs := map[string][]byte{}
	for _, f := range desc.Files {
		b, e := a.fs.input(filepath.Join(dir, f.Name), f.Size, false)
		if e != nil || int64(len(b)) != f.Size || freshHash(b) != f.SHA256 {
			return nil, nil, nil, "bundle", errBootstrap
		}
		blobs[f.Name] = b
		if f.Role == "admin" || f.Role == "supervisor" {
			if freshExecutable(b, runtimeArch(), f.Name, desc.SourceCommit, "") != nil {
				return nil, nil, nil, "bundle", errBootstrap
			}
		}
	}
	if !bytes.Equal(blobs["tam-edge-supervisor@.service"], []byte(freshSupervisorUnit)) || !bytes.Equal(blobs["tam-edge-runtime@.service"], []byte(freshRuntimeUnit)) {
		return nil, nil, nil, "template", errBootstrap
	}
	return desc, raw, blobs, "", nil
}
func (a *freshAdmin) stage(in freshStageInput) (string, error) { return a.stageSource(in, nil) }
func (a *freshAdmin) stageSource(in freshStageInput, source *adoptionSource) (string, error) {
	if !freshInstance(in.instance) || !secureAudience(in.audience) || !secureAudience(in.telemetry) {
		return "", errBootstrap
	}
	desc, _, blobs, _, e := a.verifyBundle(in.descriptor, in.pin, in.bundle, in.repository)
	if e != nil {
		return "", errBootstrap
	}
	kb, e := a.fs.input(in.keys, 4096, false)
	var keys []string
	if e != nil || closedJSON(kb, &keys) != nil {
		return "", errBootstrap
	}
	trust, e := freshTrust(keys)
	if e != nil {
		return "", e
	}
	mb, e := a.fs.input(in.manifest, 16384, false)
	if e != nil {
		return "", errBootstrap
	}
	sb, e := a.fs.input(in.signature, 1024, false)
	if e != nil {
		return "", errBootstrap
	}
	sig := strings.TrimSpace(string(sb))
	m, digest, e := verifyRuntimeManifest(mb, sig, trust)
	if e != nil {
		return "", errBootstrap
	}
	var artifact runtimeArtifact
	for _, v := range m.Artifacts {
		if v.OS == "linux" && v.Arch == runtimeArch() {
			artifact = v
		}
	}
	if artifact.Size == 0 || filepath.Base(in.artifact) != artifact.Name {
		return "", errBootstrap
	}
	rb, e := a.fs.input(in.artifact, artifact.Size, false)
	if e != nil || int64(len(rb)) != artifact.Size || freshHash(rb) != artifact.SHA256 || freshExecutable(rb, runtimeArch(), "tam-edge", m.SourceCommit, m.Version) != nil {
		return "", errBootstrap
	}
	blobs["initial-runtime"] = rb
	id, e := newUUIDv4()
	if e != nil {
		return "", e
	}
	p := freshPlan{1, id, in.instance, *desc, in.pin, managedConfig{Instance: in.instance, BootstrapID: id, Audience: in.audience, Telemetry: in.telemetry, Repository: in.repository, PublisherKeys: keys}, releaseRef{digest, mb, sig}, ""}
	if source != nil {
		p.Source = freshHash(freshJSON(source))
	}
	pb := freshJSON(p)
	r := freshRecord{Format: 1, ID: id, Instance: in.instance, Plan: freshHash(pb), Phase: "staged"}

	temp := ".tmp-" + id
	e = a.global(func() error {
		base, e := a.fs.dir("/var/lib/tam-edge/bootstrap", false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		defer base.f.Close()
		if e = syscall.Mkdirat(int(base.f.Fd()), temp, 0700); e != nil {
			return e
		}
		return base.f.Sync()
	})
	if e != nil {
		return "", e
	}
	staged, e := a.fs.dir(freshBase+temp, false, a.fs.uid, 0700)
	if e != nil {
		return "", e
	}
	defer staged.f.Close()
	if source != nil {
		if e = freshPublish(staged, "source.json", freshJSON(source), 0600); e != nil {
			return "", e
		}
		j := bootstrapJournal{root: &bootstrapRoot{staged.f, a.fs.uid}}
		if e = j.create(bootstrapTransaction{Format: 1, ID: id, PlanSHA256: r.Plan, Phase: bootstrapStaged, Authority: bootstrapSource}); e != nil {
			return "", e
		}
	}
	if e = freshPublish(staged, "plan.json", pb, 0600); e != nil {
		return "", e
	}
	for n, b := range blobs {
		if e = freshPublish(staged, n, b, 0600); e != nil {
			return "", e
		}
	}
	if e = freshPublish(staged, "fresh.json", freshJSON(r), 0600); e != nil {
		return "", e
	}
	if e = a.point("stage-published"); e != nil {
		return "", e
	}
	e = a.global(func() error {
		if source != nil {
			if e := a.reserveAdoption(source); e != nil {
				return e
			}
		}
		if er := a.destinationAbsent(in.instance); er != nil {
			return er
		}
		base, er := a.fs.dir("/var/lib/tam-edge/bootstrap", false, a.fs.uid, 0700)
		if er != nil {
			return er
		}
		defer base.f.Close()
		fd, er := syscall.Openat(int(base.f.Fd()), in.instance, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if er == nil {
			syscall.Close(fd)
			return errBootstrap
		}
		if !os.IsNotExist(er) {
			return errBootstrap
		}
		if er = syscall.Renameat(int(base.f.Fd()), temp, int(base.f.Fd()), in.instance); er != nil {
			return er
		}
		return base.f.Sync()
	})
	return id, e
}
func (a *freshAdmin) verifyStaged(d *managedDir, p *freshPlan) error {
	trust, e := freshTrust(p.Config.PublisherKeys)
	if e != nil {
		return e
	}
	m, digest, e := verifyRuntimeManifest(p.Release.Manifest, p.Release.Signature, trust)
	if e != nil || digest != p.Release.Digest {
		return errBootstrap
	}
	for _, f := range p.Descriptor.Files {
		b, e := d.read(f.Name, f.Size)
		if e != nil || int64(len(b)) != f.Size || freshHash(b) != f.SHA256 {
			return errBootstrap
		}
	}
	for _, v := range m.Artifacts {
		if v.OS == "linux" && v.Arch == runtimeArch() {
			b, e := d.read("initial-runtime", v.Size)
			if e != nil || int64(len(b)) != v.Size || freshHash(b) != v.SHA256 {
				return errBootstrap
			}
			return nil
		}
	}
	return errBootstrap
}
func (a *freshAdmin) install(instance, id string) error { return a.prepare(instance, id, false) }
func (a *freshAdmin) prepare(instance, id string, adoption bool) error {
	return a.transaction(instance, id, func(d *managedDir, p *freshPlan, r *freshRecord) error {
		if (p.Source != "") != adoption {
			return errBootstrap
		}
		if r.Phase != "startup_armed" {
			if e := a.verifyStaged(d, p); e != nil {
				return e
			}
		}
		if r.Phase == "startup_armed" {
			return errBootstrap
		}
		if e := a.unitConflicts(instance); e != nil {
			return e
		}
		if e := a.global(func() error { return a.installedGlobals(d, p, false) }); e != nil {
			return e
		}
		if r.Phase == "staged" {
			if e := a.global(func() error {
				uid, gid, e := a.host.Reserve("tam-edge-" + instance)
				if e != nil {
					return e
				}
				r.UID = uid
				r.GID = gid
				r.Phase = "installing"
				return a.saveRecord(d, *r)
			}); e != nil {
				return e
			}
		}
		if r.Phase != "installing" && r.Phase != "prepared" {
			return errBootstrap
		}
		if e := a.global(func() error { return a.host.Account("tam-edge-"+instance, r.UID, r.GID) }); e != nil {
			return e
		}
		if e := a.point("account"); e != nil {
			return e
		}
		for _, s := range []struct {
			path        string
			owner, mode uint32
		}{
			{"/var/lib/tam-edge/control/" + instance, a.fs.uid, 0700}, {"/var/lib/tam-edge/staging", a.fs.uid, 0700}, {"/var/lib/tam-edge/runtime/" + instance, uint32(r.UID), 0700}, {"/opt/tam-edge/releases", a.fs.uid, 0755}, {"/opt/tam-edge/instances/" + instance, a.fs.uid, 0755}, {"/etc/tam-edge/instances", a.fs.uid, 0700}, {"/usr/libexec", a.fs.uid, 0755}, {"/etc/systemd/system", a.fs.uid, 0755}} {
			dir, e := a.fs.dir(s.path, true, s.owner, s.mode)
			if e != nil {
				return errBootstrap
			}
			dir.f.Close()
		}
		if e := a.point("directories"); e != nil {
			return e
		}
		// Global publication is serialized and exact; conflicting templates/code refuse.
		if e := a.global(func() error {
			for _, v := range []struct {
				src, path, name string
				mode            uint32
			}{{"tam-edge-supervisor", "/usr/libexec", "tam-edge-supervisor", 0555}, {"tam-edge-admin", "/usr/libexec", "tam-edge-admin", 0555}, {"tam-edge-supervisor@.service", "/etc/systemd/system", "tam-edge-supervisor@.service", 0644}, {"tam-edge-runtime@.service", "/etc/systemd/system", "tam-edge@.service", 0644}, {"initial-runtime", "/opt/tam-edge/releases", releaseName(p.Release), 0555}} {
				dir, e := a.fs.dir(v.path, false, a.fs.uid, 0755)
				if e != nil {
					return e
				}
				var lease *os.File
				if v.src == "initial-runtime" {
					lease, e = dir.lock("install.lock")
					if e != nil {
						dir.f.Close()
						return e
					}
				}
				b, e := d.read(v.src, 256<<20)
				if e == nil {
					e = freshPublish(dir, v.name, b, v.mode)
				}
				if lease != nil {
					lease.Close()
				}
				dir.f.Close()
				if e != nil {
					return e
				}
			}
			return nil
		}); e != nil {
			return e
		}
		if e := a.point("publication"); e != nil {
			return e
		}
		cfg := p.Config
		cfg.UID = r.UID
		cfg.GID = r.GID
		cfg.BootstrapPlan = r.Plan
		configs, e := a.fs.dir("/etc/tam-edge/instances", false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		defer configs.f.Close()
		if e = freshPublish(configs, instance+".json", freshJSON(cfg), 0600); e != nil {
			return e
		}
		control, e := a.fs.dir("/var/lib/tam-edge/control/"+instance, false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		defer control.f.Close()
		m, _, e := verifyRuntimeManifest(p.Release.Manifest, p.Release.Signature, mustFreshTrust(cfg.PublisherKeys))
		if e != nil {
			return e
		}
		j := managedJournal{Format: 1, Phase: "idle", Current: p.Release, Highest: m.Version, HighestDigest: p.Release.Digest, Generation: p.ID}
		if e = freshPublish(control, "journal.json", freshJSON(j), 0600); e != nil {
			return e
		}
		if e = freshPublish(control, "highwater.json", freshJSON(managedHighwater{Format: 1, Outbox: []reportEvent{}}), 0600); e != nil {
			return e
		}
		if e := a.point("config"); e != nil {
			return e
		}
		r.Phase = "prepared"
		return a.saveRecord(d, *r)
	})
}
func mustFreshTrust(k []string) map[string]ed25519.PublicKey { v, _ := freshTrust(k); return v }

// Authorization uses the durable fresh record and byte-bound immutable plan.
// Legacy S2b configs omit both fields; a partial reference is always refused.
func authorizeBootstrapAt(fs freshFS, cfg managedConfig) error {
	if cfg.BootstrapID == "" && cfg.BootstrapPlan == "" {
		// Compatibility is only for instances with no bootstrap reservation. Removing
		// both fields from a prepared C2 config must not turn it into a legacy bypass.
		d, e := fs.dir(freshBase+cfg.Instance, false, fs.uid, 0700)
		if e == nil {
			d.f.Close()
			return errBootstrap
		}
		if os.IsNotExist(e) {
			return nil
		}
		return errBootstrap
	}
	a := freshAdmin{fs: fs}
	return a.transaction(cfg.Instance, cfg.BootstrapID, func(d *managedDir, p *freshPlan, r *freshRecord) error {
		if p.Source != "" {
			if _, e := loadAdoptionSource(d, p); e != nil {
				return e
			}
			j := bootstrapJournal{root: &bootstrapRoot{d.f, fs.uid}}
			t, e := j.load()
			if e != nil || !t.Armed || t.Phase != bootstrapArmed || t.PlanSHA256 != r.Plan || t.ID != r.ID {
				return errBootstrap
			}
		}
		expected := p.Config
		expected.UID = r.UID
		expected.GID = r.GID
		expected.BootstrapPlan = r.Plan
		if r.Phase != "startup_armed" || r.Plan != cfg.BootstrapPlan || !bytes.Equal(freshJSON(expected), freshJSON(cfg)) {
			return errBootstrap
		}
		return nil
	})
}
func authorizeBootstrap(cfg managedConfig) error {
	f, e := os.Open("/")
	if e != nil {
		return errBootstrap
	}
	defer f.Close()
	return authorizeBootstrapAt(freshFS{f, 0}, cfg)
}
func (a *freshAdmin) enroll(instance, id, token string) error {
	return a.transaction(instance, id, func(_ *managedDir, p *freshPlan, r *freshRecord) error {
		if p.Source != "" || r.Phase != "prepared" {
			return errBootstrap
		}
		control, e := a.fs.dir("/var/lib/tam-edge/control/"+instance, false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		defer control.f.Close()
		lock, e := control.lock(lockFile)
		if e != nil {
			return e
		}
		defer lock.Close()
		// /proc descriptor path preserves the protected directory capability in the
		// existing state/protocol implementation, without a second enrollment client.
		sd := &stateDir{path: "/proc/self/fd/" + fdString(control.f)}
		for _, v := range []struct {
			n   string
			cap int64
		}{{keyFile, 4096}, {stateFile, 16384}} {
			b, e := control.read(v.n, v.cap)
			_ = b
			if e != nil && !os.IsNotExist(e) {
				return errBootstrap
			}
		}
		if _, er := control.read("enrollment-intent.json", 24<<10); er == nil {
			if token != "" {
				return errBootstrap
			}
			if er = a.finishPending(control); er != nil {
				return er
			}
		} else if !os.IsNotExist(er) {
			return errBootstrap
		}
		key, st, e := sd.load(p.Config.Audience)
		if errors.Is(e, errNoState) {
			if validToken(token) != nil {
				return errBootstrap
			}
			key, st, e = a.startPending(control, sd, p.Config.Audience, token)
		} else if e == nil {
			if token != "" {
				return errBootstrap
			}
			if st.Status == statusEnrolled {
				return nil
			}
			if st.Status != statusPending {
				return errBootstrap
			}
		}
		if e != nil {
			return errBootstrap
		}
		// Key, token and request id are durable before even the metadata request.
		if e = a.point("pending"); e != nil {
			return e
		}
		t := a.transport(p.Config.Audience)
		if _, e = t.meta(); e != nil {
			return errBootstrap
		}
		body, e := enrollmentJWS(key, st, time.Now)
		if e != nil {
			return errBootstrap
		}
		res, e := t.do(http.MethodPost, "/enrollments", []byte(body), http.Header{"Content-Type": {"application/jose"}})
		if e != nil || res.status >= 500 || res.status == 429 {
			return errBootstrap
		}
		if e = enrollmentAnswer(sd, t, key, st, res, time.Now, io.Discard); e != nil {
			return errBootstrap
		}
		return nil
	})
}
func (a *freshAdmin) activation(ctx context.Context, instance, id string) error {
	return a.activateMode(ctx, instance, id, false)
}
func (a *freshAdmin) activateMode(ctx context.Context, instance, id string, adoption bool) error {
	// Commit the barrier under the transaction lock; release before supervisor
	// startup, which independently takes that lock to read the durable decision.
	e := a.transaction(instance, id, func(d *managedDir, p *freshPlan, r *freshRecord) error {
		if (p.Source != "") != adoption {
			return errBootstrap
		}
		if adoption {
			j := bootstrapJournal{root: &bootstrapRoot{d.f, a.fs.uid}}
			t, e := j.load()
			if e != nil || !t.Armed || t.PlanSHA256 != r.Plan || t.ID != id {
				return errBootstrap
			}
		}
		if r.Phase != "prepared" && r.Phase != "startup_armed" {
			return errBootstrap
		}
		if r.Phase != "startup_armed" {
			if e := a.verifyStaged(d, p); e != nil {
				return e
			}
		}
		cfg := p.Config
		cfg.UID = r.UID
		cfg.GID = r.GID
		cfg.BootstrapPlan = r.Plan
		configs, e := a.fs.dir("/etc/tam-edge/instances", false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		raw, e := configs.read(instance+".json", 8192)
		configs.f.Close()
		if e != nil || !bytes.Equal(raw, freshJSON(cfg)) {
			return errBootstrap
		}
		control, e := a.fs.dir("/var/lib/tam-edge/control/"+instance, false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		defer control.f.Close()
		releases, e := a.fs.dir("/opt/tam-edge/releases", false, a.fs.uid, 0755)
		if e != nil {
			return e
		}
		defer releases.f.Close()
		b := managedBroker{cfg: cfg, control: control, releases: releases, trust: mustFreshTrust(cfg.PublisherKeys)}
		if r.Phase == "prepared" {
			if e = a.unitConflicts(instance); e != nil {
				return e
			}
			if e = a.installedGlobals(d, p, true); e != nil {
				return e
			}
			h, e := control.lock("control.lock")
			if e != nil {
				return e
			}
			defer h.Close()
			if e = b.load(); e != nil {
				return e
			}
			if b.j.Current.Digest != p.Release.Digest {
				return errBootstrap
			}
			r.Phase = "startup_armed"
			if e = a.saveRecord(d, *r); e != nil {
				return e
			}
		}
		return nil
	})
	if e != nil {
		return e
	}
	if e = a.point("armed"); e != nil {
		return e
	}
	// An uncertain start is not rolled back; recovery always keeps destination.
	if e = a.host.Activate(ctx, instance); e != nil {
		return errBootstrap
	}
	ctx, cancel := context.WithTimeout(ctx, healthDeadline+10*time.Second)
	defer cancel()
	for {
		ready, e := a.host.Ready(ctx, instance)
		if e == nil && ready {
			return nil
		}
		if sleepContext(ctx, time.Second) != nil {
			return errBootstrap
		}
	}
}

// The private creation intent makes the two-file legacy state format resumable
// without generating a replacement key after an interrupted local preparation.
// It is removed and directory-synced before any request can leave the process.
type freshPending struct {
	Key   []byte      `json:"key"`
	State clientState `json:"state"`
}

func (a *freshAdmin) startPending(control *managedDir, sd *stateDir, audience, token string) (ed25519.PrivateKey, *clientState, error) {
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return nil, nil, e
	}
	id, e := newUUIDv4()
	if e != nil {
		return nil, nil, e
	}
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return nil, nil, e
	}
	st := clientState{Version: 1, Audience: audience, RequestID: id, EnrollmentToken: token, Status: statusPending, KeyThumbprint: thumbprint(key.Public().(ed25519.PublicKey))}
	pending := freshPending{pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), st}
	if e = freshPublish(control, "enrollment-intent.json", freshJSON(pending), 0600); e != nil {
		return nil, nil, e
	}
	if e = a.point("intent"); e != nil {
		return nil, nil, e
	}
	if e = a.finishPending(control); e != nil {
		return nil, nil, e
	}
	return sd.load(audience)
}
func (a *freshAdmin) finishPending(control *managedDir) error {
	raw, e := control.read("enrollment-intent.json", 24<<10)
	var p freshPending
	if e != nil || bootstrapClosedJSON(raw, &p) != nil || validateState(&p.State) != nil || p.State.Status != statusPending || p.State.Counter != 0 {
		return errBootstrap
	}
	block, rest := pem.Decode(p.Key)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return errBootstrap
	}
	v, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return errBootstrap
	}
	key, ok := v.(ed25519.PrivateKey)
	if !ok || thumbprint(key.Public().(ed25519.PublicKey)) != p.State.KeyThumbprint {
		return errBootstrap
	}
	if e = freshPublish(control, keyFile, p.Key, 0600); e != nil {
		return e
	}
	if e = a.point("pending-key"); e != nil {
		return e
	}
	if e = freshPublish(control, stateFile, freshJSON(p.State), 0600); e != nil {
		return e
	}
	if e = syscall.Unlinkat(int(control.f.Fd()), "enrollment-intent.json"); e != nil {
		return e
	}
	return control.f.Sync()
}

func (a *freshAdmin) saveRecord(d *managedDir, r freshRecord) error {
	if !r.valid() {
		return errBootstrap
	}
	n := randomName()
	h, e := d.open(n, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer h.Close()
	point := func(s string) error { return a.point("record:" + r.Phase + ":" + s) }
	if e = point("before-write"); e != nil {
		return e
	}
	if _, e = h.Write(freshJSON(r)); e != nil {
		return e
	}
	if e = point("before-file-sync"); e != nil {
		return e
	}
	if e = h.Sync(); e != nil {
		return e
	}
	if e = point("before-rename"); e != nil {
		return e
	}
	if e = syscall.Renameat(int(d.f.Fd()), n, int(d.f.Fd()), "fresh.json"); e != nil {
		return e
	}
	if e = point("before-directory-sync"); e != nil {
		return e
	}
	if e = d.f.Sync(); e != nil {
		return e
	}
	return point("after-directory-sync")
}

// Refuse custom instance fragments and drop-ins in the supported system unit
// search locations. C2 does not merge administrator-supplied execution hooks.
func (a *freshAdmin) unitConflicts(instance string) error {
	for _, base := range []string{"/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient", "/run/systemd/generator.early", "/etc/systemd/system", "/etc/systemd/system.attached", "/run/systemd/system", "/run/systemd/system.attached", "/run/systemd/generator", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/run/systemd/generator.late"} {
		d, e := a.fs.dir(base, false, a.fs.uid, 0755)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			d, e = a.fs.dir(base, false, a.fs.uid, 0700)
		}
		if e != nil {
			return errBootstrap
		}
		names := []string{"service.d", "tam-.service.d", "tam-edge-.service.d", "tam-edge@.service.d", "tam-edge-supervisor@.service.d", "tam-edge@" + instance + ".service.d", "tam-edge-supervisor@" + instance + ".service.d", "tam-edge@" + instance + ".service", "tam-edge-supervisor@" + instance + ".service"}
		for _, n := range names {
			fd, er := syscall.Openat(int(d.f.Fd()), n, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
			if er == nil {
				syscall.Close(fd)
				d.f.Close()
				return errBootstrap
			}
			if !os.IsNotExist(er) {
				d.f.Close()
				return errBootstrap
			}
		}
		d.f.Close()
	}
	return nil
}
func (a *freshAdmin) installedGlobals(staged *managedDir, p *freshPlan, required bool) error {
	for _, v := range []struct {
		src, path, name string
		mode            os.FileMode
	}{{"tam-edge-admin", "/usr/libexec", "tam-edge-admin", 0555}, {"tam-edge-supervisor", "/usr/libexec", "tam-edge-supervisor", 0555}, {"tam-edge-supervisor@.service", "/etc/systemd/system", "tam-edge-supervisor@.service", 0644}, {"tam-edge-runtime@.service", "/etc/systemd/system", "tam-edge@.service", 0644}} {
		d, e := a.fs.dir(v.path, false, a.fs.uid, 0755)
		if os.IsNotExist(e) && !required {
			continue
		}
		if e != nil {
			return e
		}
		h, e := d.open(v.name, syscall.O_RDONLY, 0)
		if os.IsNotExist(e) && !required {
			d.f.Close()
			continue
		}
		if e != nil {
			d.f.Close()
			return e
		}
		st, e := h.Stat()
		if e != nil || st.Mode().Perm() != v.mode {
			h.Close()
			d.f.Close()
			return errBootstrap
		}
		expected, e := staged.read(v.src, 256<<20)
		if e != nil {
			h.Close()
			d.f.Close()
			return e
		}
		actual, e := io.ReadAll(io.LimitReader(h, int64(len(expected))+1))
		h.Close()
		d.f.Close()
		if e != nil || !bytes.Equal(expected, actual) {
			return errBootstrap
		}
	}
	return nil
}
