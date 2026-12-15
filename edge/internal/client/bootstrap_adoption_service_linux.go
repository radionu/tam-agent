//go:build linux

package client

import (
	"bytes"
	"context"
	_ "embed"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Source support is deliberately limited to the pinned installer's direct
// heartbeat runner. No shell, parser evaluation or source execution is used.
const adoptionRelease = "ae4cda290ab18ff5db871b85e0063a835e27fec8"

type adoptionSystemHost struct {
	fs        freshFS
	host      freshSystemHost
	processes func(*adoptionSource, int) error
	evidence  func(context.Context, string) (string, error)
}

func adoptionProperties(raw string) (map[string]string, error) {
	if len(raw) > 65536 {
		return nil, errBootstrap
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			return nil, errBootstrap
		}
		if _, ok := out[k]; ok {
			return nil, errBootstrap
		}
		out[k] = v
	}
	return out, nil
}

const adoptionPropertiesList = "Id,Names,LoadState,FragmentPath,DropInPaths,Transient,Type,User,Group,DynamicUser,UMask,Restart,WorkingDirectory,RootDirectory,RootImage,Environment,EnvironmentFiles,PassEnvironment,UnsetEnvironment,ExecStart,ExecStartPre,ExecStartPost,ExecStop,ExecStopPost,ExecReload,Triggers,TriggeredBy,MainPID,ControlPID,ControlGroup,Job,ActiveState,SubState,UnitFileState,KillMode,SendSIGKILL,RemainAfterExit"

//go:embed adoption_systemd_evidence.py
var adoptionEvidenceHelper string

// One native bus connection holds RefUnit before show and every typed read.
// The reference is connection-scoped, including cancellation/process death.
func (h adoptionSystemHost) properties(ctx context.Context, unit string) (map[string]string, error) {
	if !adoptionUnit.MatchString(unit) {
		return nil, errBootstrap
	}
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var raw string
	var e error
	if h.evidence != nil {
		raw, e = h.evidence(bounded, unit)
	} else {
		cmd := exec.CommandContext(bounded, "/usr/bin/python3", "-I", "-S", "-c", adoptionEvidenceHelper, unit, adoptionPropertiesList)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = time.Second
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
		var out adoptionOutput
		cmd.Stdout, cmd.Stderr = &out, io.Discard
		e = cmd.Run()
		raw = out.b.String()
	}
	if e != nil || bounded.Err() != nil || len(raw) > 65536 {
		return nil, errBootstrap
	}
	var v struct {
		Show   string            `json:"show"`
		Object string            `json:"object"`
		Arrays map[string]string `json:"arrays"`
	}
	if bootstrapClosedJSON([]byte(raw), &v) != nil || v.Object != adoptionObject(unit) || len(v.Arrays) != len(adoptionArrayTypes) {
		return nil, errBootstrap
	}
	p, e := adoptionProperties(v.Show)
	if e != nil || p["Id"] != unit || p["Names"] != unit {
		return nil, errBootstrap
	}
	for k, sig := range adoptionArrayTypes {
		if v.Arrays[k] != sig+" 0" {
			return nil, errBootstrap
		}
		if value, present := p[k]; present && value != "" {
			return nil, errBootstrap
		}
		p[k] = ""
	}
	if len(p) != len(strings.Split(adoptionPropertiesList, ",")) {
		return nil, errBootstrap
	}
	for _, k := range strings.Split(adoptionPropertiesList, ",") {
		if _, ok := p[k]; !ok {
			return nil, errBootstrap
		}
	}
	return p, nil
}

var adoptionArrayTypes = map[string]string{
	"EnvironmentFiles": "a(sb)", "ExecStartPre": "a(sasbttttuii)",
	"ExecStartPost": "a(sasbttttuii)", "ExecStop": "a(sasbttttuii)",
	"ExecStopPost": "a(sasbttttuii)", "ExecReload": "a(sasbttttuii)",
}

func adoptionObject(unit string) string {
	return "/org/freedesktop/systemd1/unit/" + strings.NewReplacer("-", "_2d", ".", "_2e").Replace(unit)
}

func adoptionReadlink(d *managedDir, n string) (string, syscall.Stat_t, error) {
	var st syscall.Stat_t
	// O_PATH pins the link itself without following it; readlinkat with an empty
	// name reads that pinned link, independent of directory-entry replacement.
	fd, e := syscall.Openat(int(d.f.Fd()), n, 0x200000|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return "", st, e
	}
	defer syscall.Close(fd)
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFLNK || st.Uid != d.uid || st.Nlink != 1 {
		return "", st, errBootstrap
	}
	buf := make([]byte, 4096)
	empty := []byte{0}
	count, _, errno := syscall.Syscall6(syscall.SYS_READLINKAT, uintptr(fd), uintptr(unsafe.Pointer(&empty[0])), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if errno != 0 || count == 0 || count >= uintptr(len(buf)) {
		return "", st, errBootstrap
	}
	return string(buf[:count]), st, nil
}
func (h adoptionSystemHost) executable(s *adoptionSource, bind bool) error {
	if filepath.Base(s.Executable) != "tam-edge-testclient" {
		return errBootstrap
	}
	d, e := h.fs.dir(filepath.Dir(s.Executable), false, h.fs.uid, 0700)
	if e != nil {
		return e
	}
	defer d.f.Close()
	link, ls, e := adoptionReadlink(d, "tam-edge-testclient")
	if e != nil {
		return e
	}
	want := "releases/" + adoptionRelease + "/tam-edge-testclient-linux-" + runtimeArch()
	if link != want {
		return errBootstrap
	}
	parent, e := h.fs.dir(filepath.Join(filepath.Dir(s.Executable), filepath.Dir(want)), false, h.fs.uid, 0755)
	if e != nil {
		return e
	}
	defer parent.f.Close()
	f, e := parent.open(filepath.Base(want), syscall.O_RDONLY|syscall.O_NOATIME, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	var before, after syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &before) != nil || before.Mode&07777 != 0755 {
		return errBootstrap
	}
	size := int64(11110012)
	hash := "12f774512bf7fb8a87accf61c882360aa56f67be897c48c81cc2f6ab9d67a473"
	if runtimeArch() == "arm64" {
		size = 10276881
		hash = "592bbe49526ea8f5ea06cb9a396d1343798b28c389ed36f06759430064304919"
	}
	b, e := io.ReadAll(io.LimitReader(f, size+1))
	if e != nil || int64(len(b)) != size || freshHash(b) != hash || syscall.Fstat(int(f.Fd()), &after) != nil || before != after {
		return errBootstrap
	}
	probe, e := parent.open(filepath.Base(want), syscall.O_RDONLY|syscall.O_NOATIME, 0)
	if e != nil {
		return e
	}
	var ps syscall.Stat_t
	e = syscall.Fstat(int(probe.Fd()), &ps)
	probe.Close()
	if e != nil || ps != after {
		return errBootstrap
	}
	again, als, e := adoptionReadlink(d, "tam-edge-testclient")
	if e != nil || again != link || !adoptionSameLinkStat(als, ls) {
		return errBootstrap
	}
	if bind {
		s.Link = link
		s.LinkDevice = uint64(ls.Dev)
		s.LinkInode = ls.Ino
		s.TargetDevice = uint64(before.Dev)
		s.TargetInode = before.Ino
		s.TargetHash = hash
		s.TargetSize = size
	} else if s.Link != link || s.LinkDevice != uint64(ls.Dev) || s.LinkInode != ls.Ino || s.TargetDevice != uint64(before.Dev) || s.TargetInode != before.Ino || s.TargetHash != hash || s.TargetSize != size {
		return errBootstrap
	}
	return nil
}
func (h adoptionSystemHost) validate(s *adoptionSource, p map[string]string, fenced bool, id, marker string) error {
	for _, k := range strings.Split(adoptionPropertiesList, ",") {
		if _, ok := p[k]; !ok {
			return errBootstrap
		}
	}
	if len(p) != len(strings.Split(adoptionPropertiesList, ",")) {
		return errBootstrap
	}
	exact := map[string]string{"Id": s.Unit, "Names": s.Unit, "LoadState": "loaded", "FragmentPath": s.Fragment, "Transient": "no", "Type": "simple", "User": "root", "Group": "", "DynamicUser": "no", "Restart": "on-failure", "RootDirectory": "", "RootImage": "", "Environment": "", "EnvironmentFiles": "", "PassEnvironment": "", "UnsetEnvironment": "", "ExecStartPre": "", "ExecStartPost": "", "ExecStop": "", "ExecStopPost": "", "ExecReload": "", "Triggers": "", "TriggeredBy": "", "KillMode": "control-group", "SendSIGKILL": "yes", "RemainAfterExit": "no"}
	for k, v := range exact {
		if got, ok := p[k]; !ok || got != v {
			return errBootstrap
		}
	}
	drop := ""
	if fenced {
		drop = "/etc/systemd/system/" + s.Unit + ".d/90-tam-adoption.conf"
	}
	if p["DropInPaths"] != drop || p["WorkingDirectory"] != filepath.Dir(filepath.Dir(s.Executable)) {
		return errBootstrap
	}
	// systemctl's ExecStart representation is bounded and compared as a whole;
	// only its runtime pid/time status suffix is allowed to vary.
	prefix := "{ path=" + s.Executable + " ; argv[]=" + s.Executable + " heartbeat run --state-dir " + s.State + " ; ignore_errors=no ; "
	exec := p["ExecStart"]
	if !strings.HasPrefix(exec, prefix) || !strings.HasSuffix(exec, " }") || strings.Count(exec, "{") != 1 || strings.Count(exec, "}") != 1 {
		return errBootstrap
	}
	tail := strings.TrimSuffix(strings.TrimPrefix(exec, prefix), " }")
	tailSeen := map[string]bool{}
	for _, part := range strings.Split(tail, " ; ") {
		k, _, ok := strings.Cut(part, "=")
		if tailSeen[k] {
			return errBootstrap
		}
		tailSeen[k] = true
		if !ok || (k != "start_time" && k != "stop_time" && k != "pid" && k != "code" && k != "status") {
			return errBootstrap
		}
	}
	if len(tailSeen) != 5 {
		return errBootstrap
	}
	// Exact fragment bytes are immutable evidence. All execution-affecting unit
	// directives are also restricted, so an omitted show property is no bypass.
	b, e := h.fs.input(s.Fragment, 16384, false)
	if e != nil || freshHash(b) != s.FragmentHash {
		return errBootstrap
	}
	if e = adoptionFragment(b, s); e != nil {
		return e
	}
	// The fragment permits only the observed explicit private mask. With no
	// directive, require systemd's ordinary default, refusing manager overrides.
	mask := "0022"
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "UMask=0077" {
			mask = "0077"
		}
	}
	if p["UMask"] != mask {
		return errBootstrap
	}
	if fenced {
		b, e = h.fs.input(marker, 4096, true)
		if e != nil || !bytes.Equal(b, []byte(id)) {
			return errBootstrap
		}
		b, e = h.fs.input(drop, 4096, false)
		if e != nil || !bytes.Equal(b, adoptionDropin(marker)) {
			return errBootstrap
		}
	}
	return h.executable(s, false)
}
func adoptionFragment(b []byte, s *adoptionSource) error {
	section := ""
	seen := map[string]bool{}
	allowed := map[string]bool{"Unit.Description": true, "Unit.After": true, "Unit.Wants": true, "Install.WantedBy": true}
	required := map[string]string{"Service.Type": "simple", "Service.User": "root", "Service.WorkingDirectory": filepath.Dir(filepath.Dir(s.Executable)), "Service.ExecStart": s.Executable + " heartbeat run --state-dir " + s.State, "Service.Restart": "on-failure"}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")
			if section != "Unit" && section != "Service" && section != "Install" {
				return errBootstrap
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		key := section + "." + k
		if !ok || seen[key] || strings.ContainsAny(v, "\\\x00\r") {
			return errBootstrap
		}
		seen[key] = true
		if want, ok := required[key]; ok {
			if v != want {
				return errBootstrap
			}
		} else if key == "Service.UMask" {
			if v != "0077" {
				return errBootstrap
			}
		} else if key == "Service.RestartSec" {
			n, e := strconv.Atoi(strings.TrimSuffix(v, "s"))
			if e != nil || n < 1 || n > 300 {
				return errBootstrap
			}
		} else if (key == "Unit.After" || key == "Unit.Wants") && v != "network-online.target" {
			return errBootstrap
		} else if key == "Install.WantedBy" && v != "multi-user.target" {
			return errBootstrap
		} else if !allowed[key] {
			return errBootstrap
		}
	}
	for k := range required {
		if !seen[k] {
			return errBootstrap
		}
	}
	return nil
}
func (h adoptionSystemHost) Inspect(ctx context.Context, unit, state, exe string) (*adoptionSource, error) {
	if !adoptionUnit.MatchString(unit) || !adoptionSafePath(state) || !adoptionSafePath(exe) {
		return nil, errBootstrap
	}
	s := &adoptionSource{Unit: unit, State: state, Executable: exe, Fragment: "/etc/systemd/system/" + unit}
	b, e := h.fs.input(s.Fragment, 16384, false)
	if e != nil {
		return nil, e
	}
	s.FragmentHash = freshHash(b)
	if e = h.executable(s, true); e != nil {
		return nil, e
	}
	p, e := h.properties(ctx, unit)
	if e != nil {
		return nil, e
	}
	s.Enabled = p["UnitFileState"]
	s.Active = p["ActiveState"]
	if (s.Enabled != "enabled" && s.Enabled != "disabled") || (s.Active != "active" && s.Active != "inactive") {
		return nil, errBootstrap
	}
	if e = h.validate(s, p, false, "", ""); e != nil {
		return nil, e
	}
	pid, e := strconv.Atoi(p["MainPID"])
	if e != nil || pid < 0 {
		return nil, errBootstrap
	}
	if e = h.writers(s, pid); e != nil {
		return nil, e
	}
	return s, nil
}
func adoptionDropin(marker string) []byte {
	return []byte("[Unit]\nConditionPathExists=!" + marker + "\n")
}
func (h adoptionSystemHost) Fence(ctx context.Context, s *adoptionSource, id, marker string) error {
	// The intent is already durable. Publish exact marker/drop-in before disable
	// or stop; never mask/overwrite a locally owned fragment.
	p, e := h.properties(ctx, s.Unit)
	if e != nil {
		return e
	}
	fenced := p["DropInPaths"] != ""
	if e = h.validate(s, p, fenced, id, marker); e != nil {
		return e
	}
	d, e := h.fs.dir(filepath.Dir(marker), false, h.fs.uid, 0700)
	if e != nil {
		return e
	}
	e = freshPublish(d, filepath.Base(marker), []byte(id), 0600)
	d.f.Close()
	if e != nil {
		return e
	}
	d, e = h.fs.dir("/etc/systemd/system/"+s.Unit+".d", true, h.fs.uid, 0755)
	if e != nil {
		return e
	}
	e = freshPublish(d, "90-tam-adoption.conf", adoptionDropin(marker), 0644)
	d.f.Close()
	if e != nil {
		return e
	}
	if _, e = h.host.control(ctx, "daemon-reload"); e != nil {
		return e
	}
	p, e = h.properties(ctx, s.Unit)
	if e != nil {
		return e
	}
	if e = h.validate(s, p, true, id, marker); e != nil {
		return e
	}
	if _, e = h.host.control(ctx, "disable", s.Unit); e != nil {
		return e
	}
	bounded, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if _, e = h.host.control(bounded, "stop", s.Unit); e != nil {
		return e
	}
	return h.Check(ctx, s, id, marker)
}
func (h adoptionSystemHost) Check(ctx context.Context, s *adoptionSource, id, marker string) error {
	p, e := h.properties(ctx, s.Unit)
	if e != nil {
		return e
	}
	if e = h.validate(s, p, true, id, marker); e != nil {
		return e
	}
	if p["UnitFileState"] != "disabled" || p["MainPID"] != "0" || p["ControlPID"] != "0" || (p["ActiveState"] != "inactive" && p["ActiveState"] != "failed") || p["Job"] != "" {
		return errBootstrap
	}
	// A stopped service may retain an empty cgroup. Require cgroup v2 evidence
	// if a path remains; an unreadable or populated group is an ambiguity.
	cg := p["ControlGroup"]
	if cg != "" {
		if !adoptionSafePath(cg) {
			return errBootstrap
		}
		b, e := os.ReadFile("/sys/fs/cgroup" + cg + "/cgroup.events")
		if e != nil && !os.IsNotExist(e) {
			return errBootstrap
		}
		if e == nil && !strings.Contains("\n"+string(b), "\npopulated 0\n") {
			return errBootstrap
		}
	}
	return h.writers(s, 0)
}
func (h adoptionSystemHost) writers(s *adoptionSource, allow int) error {
	if h.processes != nil {
		return h.processes(s, allow)
	}
	return adoptionProcesses(s, allow)
}
func adoptionProcesses(s *adoptionSource, allow int) error {
	entries, e := os.ReadDir("/proc")
	if e != nil {
		return errBootstrap
	}
	for _, n := range entries {
		pid, e := strconv.Atoi(n.Name())
		if e != nil || pid <= 0 {
			continue
		}
		var st syscall.Stat_t
		e = syscall.Stat("/proc/"+n.Name()+"/exe", &st)
		if e != nil {
			if os.IsNotExist(e) || e == syscall.ESRCH {
				continue
			}
			return errBootstrap
		}
		if uint64(st.Dev) != s.TargetDevice || st.Ino != s.TargetInode {
			continue
		}
		if pid != allow {
			return errBootstrap
		}
		b, e := os.ReadFile("/proc/" + n.Name() + "/cmdline")
		if e != nil || string(b) != s.Executable+"\x00heartbeat\x00run\x00--state-dir\x00"+s.State+"\x00" {
			return errBootstrap
		}
		env, e := os.ReadFile("/proc/" + n.Name() + "/environ")
		if e != nil || len(env) > 1<<20 {
			return errBootstrap
		}
		// The source's Go transport uses a fixed client, but loader/Go runtime
		// variables and unexpected inherited settings are outside this adapter.
		for _, v := range bytes.Split(env, []byte{0}) {
			if len(v) == 0 {
				continue
			}
			k, _, ok := strings.Cut(string(v), "=")
			if !ok {
				return errBootstrap
			}
			switch k {
			case "PATH", "LANG", "LANGUAGE", "LC_ALL", "HOME", "USER", "LOGNAME", "SHELL", "PWD", "INVOCATION_ID", "JOURNAL_STREAM", "SYSTEMD_EXEC_PID", "MEMORY_PRESSURE_WATCH", "MEMORY_PRESSURE_WRITE":
			default:
				return errBootstrap
			}
		}
	}
	return nil
}

var _ adoptionHost = adoptionSystemHost{}

type adoptionOutput struct{ b bytes.Buffer }

func (w *adoptionOutput) Write(b []byte) (int, error) {
	if w.b.Len()+len(b) > 65536 {
		return 0, errBootstrap
	}
	return w.b.Write(b)
}
func (h adoptionSystemHost) control(ctx context.Context, args ...string) (string, error) {
	if h.host.systemctl != nil {
		return h.host.systemctl(ctx, args...)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	var out adoptionOutput
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if cmd.Run() != nil {
		return "", errBootstrap
	}
	return strings.TrimSpace(out.b.String()), nil
}

// readlinkat can update the symlink's access time. That is not link replacement;
// modification/change times, inode, owner, type and link count must still match.
func adoptionSameLinkStat(a, b syscall.Stat_t) bool { a.Atim = b.Atim; return a == b }
