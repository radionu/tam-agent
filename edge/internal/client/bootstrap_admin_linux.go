//go:build linux

package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func fmtInt(n int) string { return strconv.Itoa(n) }

type freshSystemHost struct {
	fs        freshFS
	rows      func(string) ([][]string, error)
	tool      func(context.Context, string, ...string) error
	verifying bool
	systemctl func(context.Context, ...string) (string, error)
	snapshot  func(context.Context, string) (ipcResponse, error)
}

func (h freshSystemHost) readRows(path string) ([][]string, error) {
	if h.rows != nil {
		return h.rows(path)
	}
	return accountRows(path)
}
func (h freshSystemHost) runTool(ctx context.Context, path string, args ...string) error {
	if h.tool != nil {
		return h.tool(ctx, path, args...)
	}
	return freshTool(ctx, path, args...)
}

// Numeric bindings are reserved durably before groupadd/useradd. Recovery accepts
// only exact static, nonlogin, no-home, no-supplementary-group bindings.
func accountRows(path string) ([][]string, error) {
	b, e := os.ReadFile(path)
	if e != nil || len(b) > 4<<20 {
		return nil, errBootstrap
	}
	var rows [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line != "" {
			rows = append(rows, strings.Split(line, ":"))
		}
	}
	return rows, nil
}
func (h freshSystemHost) Reserve(name string) (int, int, error) {
	users, e := h.readRows("/etc/passwd")
	if e != nil {
		return 0, 0, e
	}
	groups, e := h.readRows("/etc/group")
	if e != nil {
		return 0, 0, e
	}
	used := map[int]bool{}
	for _, rows := range [][][]string{users, groups} {
		for _, row := range rows {
			if len(row) < 3 || row[0] == name {
				return 0, 0, errBootstrap
			}
			n, e := strconv.Atoi(row[2])
			if e != nil {
				return 0, 0, errBootstrap
			}
			used[n] = true
		}
	}
	d, e := h.fs.dir("/var/lib/tam-edge/bootstrap", false, h.fs.uid, 0700)
	if e != nil {
		return 0, 0, e
	}
	defer d.f.Close()
	names, e := d.f.ReadDir(4096)
	if e != nil && e != io.EOF {
		return 0, 0, e
	}
	if len(names) >= 4096 {
		return 0, 0, errBootstrap
	}
	for _, n := range names {
		if !freshInstance(n.Name()) || !n.IsDir() {
			continue
		}
		x, e := h.fs.dir(freshBase+n.Name(), false, h.fs.uid, 0700)
		if e != nil {
			return 0, 0, e
		}
		b, e := x.read("fresh.json", 4096)
		x.f.Close()
		var r freshRecord
		if e != nil || bootstrapClosedJSON(b, &r) != nil || !r.valid() {
			return 0, 0, errBootstrap
		}
		used[r.UID] = true
		used[r.GID] = true
	}
	for id := 60000; id >= 50000; id-- {
		if !used[id] {
			return id, id, nil
		}
	}
	return 0, 0, errBootstrap
}

// Absent proves that no user, group or supplementary membership uses the
// instance account name; a never-prepared plan has reserved none.
func (h freshSystemHost) Absent(name string) error {
	for _, path := range []string{"/etc/passwd", "/etc/group"} {
		rows, e := h.readRows(path)
		if e != nil {
			return e
		}
		for _, r := range rows {
			if len(r) < 3 || r[0] == name {
				return errBootstrap
			}
			if path == "/etc/group" {
				if len(r) != 4 {
					return errBootstrap
				}
				for _, member := range strings.Split(r[3], ",") {
					if member == name {
						return errBootstrap
					}
				}
			}
		}
	}
	return nil
}
func freshTool(ctx context.Context, tool string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, tool, args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/bin", "LANG=C"}
	c.Stdout = io.Discard
	c.Stderr = io.Discard
	if c.Run() != nil {
		return errBootstrap
	}
	return nil
}
func (h freshSystemHost) Account(name string, uid, gid int) error {
	users, e := h.readRows("/etc/passwd")
	if e != nil {
		return e
	}
	groups, e := h.readRows("/etc/group")
	if e != nil {
		return e
	}
	haveGroup, haveUser := false, false
	for _, r := range groups {
		if len(r) != 4 {
			return errBootstrap
		}
		n, e := strconv.Atoi(r[2])
		if e != nil {
			return errBootstrap
		}
		if r[0] == name || n == gid {
			if r[0] != name || n != gid || r[3] != "" {
				return errBootstrap
			}
			haveGroup = true
		}
		for _, member := range strings.Split(r[3], ",") {
			if member == name {
				return errBootstrap
			}
		}
	}
	for _, r := range users {
		if len(r) != 7 {
			return errBootstrap
		}
		n, e := strconv.Atoi(r[2])
		if e != nil {
			return errBootstrap
		}
		if r[0] != name && r[3] == fmtInt(gid) {
			return errBootstrap
		}
		if r[0] == name || n == uid {
			if r[0] != name || n != uid || r[3] != fmtInt(gid) || r[5] != "/nonexistent" || r[6] != "/usr/sbin/nologin" {
				return errBootstrap
			}
			haveUser = true
		}
	}
	if h.verifying && (!haveGroup || !haveUser) {
		return errBootstrap
	}
	if !haveGroup {
		if e = h.runTool(context.Background(), "/usr/sbin/groupadd", "--system", "--gid", fmtInt(gid), name); e != nil {
			return e
		}
	}
	if !haveUser {
		if e = h.runTool(context.Background(), "/usr/sbin/useradd", "--system", "--uid", fmtInt(uid), "--gid", fmtInt(gid), "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--groups", "", "--password", "!", "--comment", "TAM edge static runtime", name); e != nil {
			return e
		}
	}
	if !haveGroup || !haveUser {
		if h.verifying {
			return errBootstrap
		}
		h.verifying = true
		return h.Account(name, uid, gid)
	}
	return nil
}
func (h freshSystemHost) control(ctx context.Context, args ...string) (string, error) {
	if h.systemctl != nil {
		return h.systemctl(ctx, args...)
	}
	return (systemdService{}).command(ctx, args...)
}
func (h freshSystemHost) pid(ctx context.Context, unit string) (int, error) {
	raw, e := h.control(ctx, "show", "--property=MainPID", "--value", unit)
	if e != nil {
		return 0, e
	}
	pid, e := strconv.Atoi(raw)
	if e != nil || pid < 0 {
		return 0, errBootstrap
	}
	return pid, nil
}
func (h freshSystemHost) Activate(ctx context.Context, instance string) error {
	unit := "tam-edge-supervisor@" + instance + ".service"
	if _, e := h.control(ctx, "daemon-reload"); e != nil {
		return e
	}
	for _, u := range []string{unit, "tam-edge@" + instance + ".service"} {
		raw, e := h.control(ctx, "show", "--property=FragmentPath,DropInPaths", u)
		if e != nil || !freshUnitProperties(raw, u) {
			return errBootstrap
		}
	}
	if _, e := h.control(ctx, "enable", unit); e != nil {
		return e
	}
	if _, e := h.control(ctx, "start", unit); e != nil {
		return e
	}
	enabled, e := h.control(ctx, "is-enabled", unit)
	if e != nil || enabled != "enabled" {
		return errBootstrap
	}
	return nil
}
func (h freshSystemHost) Ready(ctx context.Context, instance string) (bool, error) {
	unit := "tam-edge-supervisor@" + instance + ".service"
	pid, e := h.pid(ctx, unit)
	if e != nil || pid == 0 {
		return false, errBootstrap
	}
	var r ipcResponse
	if h.snapshot != nil {
		r, e = h.snapshot(ctx, instance)
	} else {
		r, e = ipcCall(ctx, "/run/tam-edge/"+instance+"/broker.sock", ipcRequest{Operation: "status"})
	}
	if e != nil || r.Error != "" {
		return false, errBootstrap
	}
	var v struct {
		Instance   string `json:"instance"`
		LocalReady bool   `json:"local_ready"`
		Generation string `json:"generation"`
	}
	if json.Unmarshal(freshJSON(r.Snapshot), &v) != nil || v.Instance != instance || v.Generation == "" {
		return false, errBootstrap
	}
	again, e := h.pid(ctx, unit)
	if e != nil || again != pid {
		return false, errBootstrap
	}
	return v.LocalReady, nil
}
func (h freshSystemHost) Stopped(ctx context.Context, instance string) (bool, error) {
	for _, name := range []string{"tam-edge@", "tam-edge-supervisor@"} {
		unit := name + instance + ".service"
		loaded, e := h.control(ctx, "list-units", "--all", "--plain", "--no-legend", "--no-pager", unit)
		if e != nil {
			return false, e
		}
		if loaded == "" {
			continue
		}
		raw, e := h.control(ctx, "show", "--all", "--property=MainPID,ActiveState,Job", unit)
		if e != nil {
			return false, e
		}
		ok, e := systemdStopped(raw)
		if e != nil || !ok {
			return false, errBootstrap
		}
	}
	return true, nil
}

type freshStatus struct {
	Authority      string `json:"authority,omitempty"`
	Format         int    `json:"format"`
	Command        string `json:"command"`
	Instance       string `json:"instance"`
	PlanID         string `json:"plan_id"`
	Phase          string `json:"phase"`
	LocalReady     bool   `json:"local_ready"`
	Network        string `json:"network_state"`
	StatePreserved bool   `json:"state_preserved"`
	Next           string `json:"next_action"`
}

func (a *freshAdmin) status(ctx context.Context, instance, id string) (freshStatus, error) {
	out := freshStatus{Format: 1, Command: "status", Instance: instance, PlanID: id, Network: "unverified", StatePreserved: true}
	audience := ""
	e := a.transaction(instance, id, func(_ *managedDir, p *freshPlan, r *freshRecord) error {
		if p.Source != "" {
			return errBootstrap
		}
		audience = p.Config.Audience
		out.Phase = r.Phase
		switch r.Phase {
		case "staged", "installing":
			out.Next = "recover"
		case "prepared":
			out.Next = "enroll"
		case "startup_armed":
			out.Next = "activate or recover"
		}
		return nil
	})
	if e != nil {
		return out, e
	}
	if out.Phase != "startup_armed" {
		stopped, er := a.host.Stopped(ctx, instance)
		if er != nil || !stopped {
			out.Phase = "repair_required"
			out.Next = "inspect actual service state; execution authorization is absent"
			return out, nil
		}
	}
	if out.Phase == "prepared" {
		d, e := a.fs.dir("/var/lib/tam-edge/control/"+instance, false, a.fs.uid, 0700)
		if e != nil {
			return out, e
		}
		defer d.f.Close()
		if _, er := d.read("enrollment-intent.json", 24<<10); er == nil {
			out.Phase = "enrollment_pending"
			out.Next = "enroll without a new token"
			return out, nil
		} else if !os.IsNotExist(er) {
			return out, errBootstrap
		}
		b, e := d.read(stateFile, 16384)
		if e == nil {
			var st clientState
			if bootstrapClosedJSON(b, &st) != nil || validateState(&st) != nil {
				return out, errBootstrap
			}
			sd := &stateDir{path: "/proc/self/fd/" + fdString(d.f)}
			if _, _, er := sd.load(audience); er != nil {
				out.Phase = "repair_required"
				out.Next = "inspect preserved identity state"
				return out, nil
			}
			if st.Status == statusPending {
				out.Phase = "enrollment_pending"
				out.Next = "enroll without a new token"
			} else if st.Status == statusEnrolled {
				out.Next = "activate"
			} else {
				out.Next = "administrator review required"
			}
		} else if !os.IsNotExist(e) {
			return out, e
		} else if _, er := d.read(keyFile, 4096); !os.IsNotExist(er) {
			out.Phase = "repair_required"
			out.Next = "inspect preserved partial identity"
		}
	}
	if out.Phase == "startup_armed" {
		ready, e := a.host.Ready(ctx, instance)
		out.LocalReady = e == nil && ready
		if out.LocalReady {
			out.Phase = "local_ready"
			out.Next = "Center acceptance remains unverified"
		}
	}
	return out, nil
}
func (a *freshAdmin) recover(ctx context.Context, instance, id string) error {
	phase := ""
	if e := a.transaction(instance, id, func(_ *managedDir, _ *freshPlan, r *freshRecord) error { phase = r.Phase; return nil }); e != nil {
		return e
	}
	if phase == "startup_armed" {
		return a.activation(ctx, instance, id)
	}
	stopped, e := a.host.Stopped(ctx, instance)
	if e != nil || !stopped {
		return errBootstrap
	}
	return a.install(instance, id)
}

const freshUsage = "adoption: inspect-source --instance NAME --source-unit UNIT --source-state DIR --source-executable FILE --audience URL | adoption-stage (stage options plus source options) | adoption-recover|adoption-status|adoption-abandon-staged|adoption-repair-traversal --instance NAME --plan UUID | prestage-repair-shared-parent (no options); supervisor upgrade: supervisor-upgrade-stage --bootstrap-descriptor FILE --descriptor-sha256 HEX --bundle-dir DIR --repository OWNER/REPO | supervisor-upgrade-status [--upgrade UUID] | supervisor-upgrade|supervisor-upgrade-rollback|supervisor-upgrade-commit --upgrade UUID; usage: tam-edge-admin stage --instance NAME --bootstrap-descriptor FILE --descriptor-sha256 HEX --bundle-dir DIR --publisher-keys FILE --manifest FILE --signature FILE --artifact FILE --audience URL --telemetry URL --repository OWNER/REPO | install|enroll|activate|status|recover --instance NAME --plan UUID [enroll: --token-file FILE; otherwise private stdin]"

func freshArgs(args []string) (string, map[string]string, error) {
	if len(args) == 0 {
		return "", nil, errBootstrap
	}
	cmd := args[0]
	// Pre-stage repair binds to no instance or plan and accepts no options.
	if cmd == prestageCommand {
		if len(args) != 1 {
			return "", nil, errBootstrap
		}
		return cmd, map[string]string{}, nil
	}
	// Supervisor upgrade commands are host-wide and bind to no instance.
	if cmd == upgradeStageCommand || cmd == upgradeStatusCommand || cmd == upgradeSwitchCommand || cmd == upgradeRollbackCommand || cmd == upgradeCommitCommand {
		v, e := upgradeArgs(cmd, args[1:])
		return cmd, v, e
	}
	allowed := map[string]bool{"instance": true}
	switch cmd {
	case "inspect-source":
		for _, n := range []string{"source-unit", "source-state", "source-executable", "audience"} {
			allowed[n] = true
		}
	case "adoption-stage", "stage":
		if cmd == "adoption-stage" {
			for _, n := range []string{"source-unit", "source-state", "source-executable"} {
				allowed[n] = true
			}
		}
		for _, n := range []string{"bootstrap-descriptor", "descriptor-sha256", "bundle-dir", "publisher-keys", "manifest", "signature", "artifact", "audience", "telemetry", "repository"} {
			allowed[n] = true
		}
	case "adoption-recover", "adoption-status", "adoption-abandon-staged", traversalCommand, "install", "activate", "status", "recover":
		allowed["plan"] = true
	case "enroll":
		allowed["plan"] = true
		allowed["token-file"] = true
	default:
		return "", nil, errBootstrap
	}
	values := map[string]string{}
	for i := 1; i < len(args); i += 2 {
		if i+1 >= len(args) || !strings.HasPrefix(args[i], "--") {
			return "", nil, errBootstrap
		}
		n := strings.TrimPrefix(args[i], "--")
		if !allowed[n] || values[n] != "" || args[i+1] == "" || strings.HasPrefix(args[i+1], "--") {
			return "", nil, errBootstrap
		}
		values[n] = args[i+1]
	}
	for n := range allowed {
		if n != "token-file" && values[n] == "" {
			return "", nil, errBootstrap
		}
	}
	if !freshInstance(values["instance"]) {
		return "", nil, errBootstrap
	}
	return cmd, values, nil
}

// AdminMain deliberately emits fixed errors, never raw transport/server/input data.
func AdminMain() { os.Exit(runFreshCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
func runFreshCLI(args []string, in io.Reader, out, errOut io.Writer) int {
	cmd, v, e := freshArgs(args)
	if e != nil {
		fmt.Fprintln(errOut, freshUsage)
		return 1
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(errOut, "bootstrap administration requires root")
		return 1
	}
	root, e := os.Open("/")
	if e != nil {
		return 2
	}
	defer root.Close()
	fs := freshFS{root, 0}
	a := freshAdmin{fs: fs, host: freshSystemHost{fs: fs}, transport: func(audience string) *transport {
		return &transport{http: managedHTTP(), audience: audience, now: time.Now}
	}}
	limit := 3 * time.Minute
	if cmd == "status" || cmd == upgradeStatusCommand {
		limit = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if cmd == upgradeSwitchCommand || cmd == upgradeRollbackCommand {
		// Every stop, start and readiness wait is bounded separately; a
		// whole-command deadline would interrupt a host-wide crossing midway.
		ctx = context.Background()
	}
	if cmd == upgradeStageCommand || cmd == upgradeStatusCommand || cmd == upgradeSwitchCommand || cmd == upgradeRollbackCommand || cmd == upgradeCommitCommand {
		return a.upgradeCLI(ctx, cmd, v, out, errOut)
	}
	c := adoptionAdmin{a: &a, source: adoptionSystemHost{fs: fs, host: freshSystemHost{fs: fs}}}
	id := v["plan"]
	switch cmd {
	case "inspect-source":
		var source *adoptionSource
		source, e = c.inspect(ctx, v["source-unit"], v["source-state"], v["source-executable"], v["audience"])
		if e == nil {
			return boolExit(printJSON(out, map[string]any{"format": 1, "command": cmd, "advisory": true, "source_evidence_sha256": freshHash(freshJSON(source)), "state_preserved": true, "network_state": "unverified"}))
		}
	case "adoption-stage":
		id, e = c.stage(ctx, freshStageInput{v["instance"], v["bootstrap-descriptor"], v["descriptor-sha256"], v["bundle-dir"], v["publisher-keys"], v["manifest"], v["signature"], v["artifact"], v["audience"], v["telemetry"], v["repository"]}, v["source-unit"], v["source-state"], v["source-executable"])
	case "adoption-recover":
		e = c.recover(ctx, v["instance"], id)
	case traversalCommand:
		e = c.repairTraversal(ctx, v["instance"], id)
	case prestageCommand:
		if e = a.repairPrestage(ctx); e != nil {
			fmt.Fprintln(errOut, "pre-stage shared-parent repair refused or incomplete; downloads and legacy client preserved; rerun the same command after administrator review")
			return 2
		}
		return boolExit(printJSON(out, map[string]any{"format": 1, "command": cmd, "parent": traversalParent, "parent_mode": "0755", "downloads_preserved": true, "legacy_changed": false, "network_state": "unverified", "state_preserved": true}))
	case "adoption-status":
		var s freshStatus
		s, e = c.status(ctx, v["instance"], id)
		if e == nil {
			return boolExit(printJSON(out, s))
		}
	case "adoption-abandon-staged":
		var archive string
		archive, e = c.abandon(ctx, v["instance"], id)
		if e == nil {
			return boolExit(printJSON(out, map[string]any{"format": 1, "command": cmd, "instance": v["instance"], "plan_id": id, "phase": "abandoned", "archive": archive, "authority": "source", "source_changed": false, "network_state": "unverified", "state_preserved": true}))
		}
	case "stage":
		id, e = a.stage(freshStageInput{v["instance"], v["bootstrap-descriptor"], v["descriptor-sha256"], v["bundle-dir"], v["publisher-keys"], v["manifest"], v["signature"], v["artifact"], v["audience"], v["telemetry"], v["repository"]})
	case "install":
		e = a.install(v["instance"], id)
	case "enroll":
		token := ""
		if v["token-file"] != "" {
			b, er := fs.input(v["token-file"], 4096, true)
			if er != nil {
				e = errBootstrap
			} else {
				token = strings.TrimSpace(string(b))
			}
		} else {
			// Pending attempts do not consume stdin and cannot receive a replacement token.
			s, er := a.status(ctx, v["instance"], id)
			if er != nil {
				e = er
			} else if s.Phase == "prepared" && s.Next == "enroll" {
				fmt.Fprintln(errOut, "Read token from private stdin, terminated by EOF; echoing terminals are refused:")
				b, er := freshTokenStdin(in)
				if er != nil || len(b) > 4096 {
					e = errBootstrap
				} else {
					token = strings.TrimSpace(string(b))
				}
			}
		}
		if e == nil {
			e = a.enroll(v["instance"], id, token)
		}
	case "activate":
		e = a.activation(ctx, v["instance"], id)
	case "recover":
		e = a.recover(ctx, v["instance"], id)
	case "status":
		var s freshStatus
		s, e = a.status(ctx, v["instance"], id)
		if e == nil {
			return boolExit(printJSON(out, s))
		}
	}
	if e != nil {
		fmt.Fprintln(errOut, "bootstrap action incomplete or refused; state preserved; use status with the same instance and plan; administrator review is required for integrity conflicts")
		return 2
	}
	return boolExit(printJSON(out, map[string]any{"format": 1, "command": cmd, "instance": v["instance"], "plan_id": id, "network_state": "unverified", "state_preserved": true}))
}
func boolExit(e error) int {
	if e != nil {
		return 2
	}
	return 0
}

func freshUnitProperties(raw, unit string) bool {
	seen := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return false
		}
		if _, exists := seen[k]; exists {
			return false
		}
		seen[k] = v
	}
	template := "tam-edge@.service"
	if strings.HasPrefix(unit, "tam-edge-supervisor@") {
		template = "tam-edge-supervisor@.service"
	}
	return len(seen) == 2 && seen["FragmentPath"] == "/etc/systemd/system/"+template && seen["DropInPaths"] == ""
}

// Refuse an echoing terminal rather than displaying a pasted invitation. Private
// pipes/files and terminals already configured without echo are supported.
func freshTokenStdin(in io.Reader) ([]byte, error) {
	if f, ok := in.(*os.File); ok {
		var term syscall.Termios
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&term)))
		if errno == 0 && term.Lflag&syscall.ECHO != 0 {
			return nil, errBootstrap
		}
		if errno != 0 && errno != syscall.ENOTTY {
			return nil, errBootstrap
		}
	}
	b, e := io.ReadAll(io.LimitReader(in, 4097))
	if e != nil || len(b) > 4096 {
		return nil, errBootstrap
	}
	return b, nil
}
