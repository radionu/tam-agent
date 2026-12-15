//go:build linux

package client

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Production artifacts must set both values with Go -ldflags. No fixture
// version, key or loopback transport is compiled into production admission.
var RuntimeBuildVersion string
var RuntimeBuildCommit string
var instancePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
var repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)

func instanceArgs(args []string) (string, string, error) {
	fs := flag.NewFlagSet("managed", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	instance := fs.String("instance", "", "instance name")
	command := "run"
	if len(args) > 0 && (args[0] == "run" || args[0] == "status") {
		command = args[0]
		args = args[1:]
	}
	if e := fs.Parse(args); e != nil {
		return "", "", e
	}
	if fs.NArg() != 0 || !instancePattern.MatchString(*instance) {
		return "", "", errors.New("usage: run|status --instance NAME")
	}
	return *instance, command, nil
}
func managedExit(e error) {
	if e != nil {
		fmt.Fprintln(os.Stderr, "error:", e)
		os.Exit(1)
	}
}

// onceString is a flag value that refuses to be set twice.
type onceString struct {
	v   string
	set bool
}

func (o *onceString) String() string { return o.v }
func (o *onceString) Set(s string) error {
	if o.set {
		return errors.New("repeated flag")
	}
	o.v, o.set = s, true
	return nil
}

// onceBool is a boolean flag value that refuses to be set twice, whatever
// the values ("--f=false --f" and "--f --f" both fail).
type onceBool struct {
	v   bool
	set bool
}

func (o *onceBool) IsBoolFlag() bool { return true }
func (o *onceBool) String() string   { return strconv.FormatBool(o.v) }
func (o *onceBool) Set(s string) error {
	if o.set {
		return errors.New("repeated flag")
	}
	v, e := strconv.ParseBool(s)
	if e != nil {
		return e
	}
	o.v, o.set = v, true
	return nil
}

// monitoringActivateArgs parses the supervisor-only offline command
// "monitoring-activate --instance N --registration-id R
// --assert-first-activation --reason TEXT" (args after the command word).
func monitoringActivateArgs(args []string) (string, monitoringActivationRequest, error) {
	usage := errors.New("usage: monitoring-activate --instance NAME --registration-id ID --assert-first-activation --reason TEXT")
	fs := flag.NewFlagSet("monitoring-activate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var instance, registration, reason onceString
	var assert onceBool
	fs.Var(&instance, "instance", "instance name")
	fs.Var(&registration, "registration-id", "enrolled registration id")
	fs.Var(&reason, "reason", "operator reason")
	fs.Var(&assert, "assert-first-activation", "assert first activation of the registration")
	if e := fs.Parse(args); e != nil {
		return "", monitoringActivationRequest{}, fmt.Errorf("%w: %v", usage, e)
	}
	if fs.NArg() != 0 || !instancePattern.MatchString(instance.v) || !registration.set || !reason.set {
		return "", monitoringActivationRequest{}, usage
	}
	return instance.v, monitoringActivationRequest{RegistrationID: registration.v, Assert: assert.v, Reason: reason.v}, nil
}

// monitoringActivateMain runs the offline activation of an instance whose
// supervisor is stopped. It needs root, reads the instance configuration
// for the audience and opens the instance's private control directory with
// the supervisor's checks; the activation itself takes control.lock. It
// sends no request.
func monitoringActivateMain(args []string, stdout, stderr io.Writer) error {
	instance, req, e := monitoringActivateArgs(args)
	if e != nil {
		return e
	}
	if os.Geteuid() != 0 {
		return errors.New("monitoring-activate requires root")
	}
	configs, e := openManagedDir("/etc/tam-edge/instances", 0, true)
	if e != nil {
		return e
	}
	defer configs.f.Close()
	raw, e := configs.read(instance+".json", 8192)
	if e != nil {
		return e
	}
	var cfg managedConfig
	if e = closedJSON(raw, &cfg); e != nil {
		return e
	}
	if cfg.Instance != instance || !secureAudience(cfg.Audience) {
		return errors.New("instance configuration prerequisite")
	}
	req.Audience = cfg.Audience
	control, e := openManagedDir("/var/lib/tam-edge/control/"+instance, 0, true)
	if e != nil {
		return e
	}
	defer control.f.Close()
	r, e := activateMonitoring(control, req)
	if e != nil {
		return e
	}
	how := "first activation"
	if r.Resumed {
		how = "interrupted activation resumed"
	}
	fmt.Fprintf(stderr, "monitoring activated: instance %s registration %s (%s)\n", instance, req.RegistrationID, how)
	_, e = fmt.Fprintln(stdout, string(r.Marker))
	return e
}

// monitoringContinueRequest is one parsed monitoring-continue command.
type monitoringContinueRequest struct {
	ReportID   string
	ReportSeq  int64
	BodySHA256 string
	Reason     string
}

// monitoringContinueArgs parses the supervisor-only command
// "monitoring-continue --instance N --report-id ID --report-seq S
// --body-sha256 H --reason TEXT" (args after the command word). Every flag
// is required exactly once. The head identity and reason are checked here
// for form only; the supervisor decides against its durable state.
func monitoringContinueArgs(args []string) (string, monitoringContinueRequest, error) {
	usage := errors.New("usage: monitoring-continue --instance NAME --report-id ID --report-seq SEQ --body-sha256 HEX --reason TEXT")
	fs := flag.NewFlagSet("monitoring-continue", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var instance, id, seq, digest, reason onceString
	fs.Var(&instance, "instance", "instance name")
	fs.Var(&id, "report-id", "pending report id")
	fs.Var(&seq, "report-seq", "pending report sequence")
	fs.Var(&digest, "body-sha256", "pending report body digest")
	fs.Var(&reason, "reason", "operator reason")
	if e := fs.Parse(args); e != nil {
		return "", monitoringContinueRequest{}, fmt.Errorf("%w: %v", usage, e)
	}
	if fs.NArg() != 0 || !instancePattern.MatchString(instance.v) || !id.set || !seq.set || !digest.set || !reason.set {
		return "", monitoringContinueRequest{}, usage
	}
	n, e := strconv.ParseInt(seq.v, 10, 64)
	if e != nil || n < 1 || n > maxInt53 || strconv.FormatInt(n, 10) != seq.v || !uuidV4.MatchString(id.v) || !mwHex64.MatchString(digest.v) {
		return "", monitoringContinueRequest{}, usage
	}
	if checkReportRetryReason(reason.v) != nil {
		return "", monitoringContinueRequest{}, fmt.Errorf("%w: reason must be 1-256 bytes of UTF-8 text without control characters", usage)
	}
	return instance.v, monitoringContinueRequest{ReportID: id.v, ReportSeq: n, BodySHA256: digest.v, Reason: reason.v}, nil
}

// monitoringContinueMain sends one explicit continuation to the running
// supervisor of the instance through its broker socket (root only). It
// prints the committed retry ledger and an audit line; it sends nothing to
// the Center (the next supervisor tick may).
func monitoringContinueMain(args []string, socket func(instance string) string, stdout, stderr io.Writer) error {
	instance, req, e := monitoringContinueArgs(args)
	if e != nil {
		return e
	}
	if os.Geteuid() != 0 {
		return errors.New("monitoring-continue requires root")
	}
	return monitoringContinueCall(socket(instance), instance, req, stdout, stderr)
}

// monitoringContinueCall sends the monitoring_continue operation over the
// broker socket and prints the answer.
func monitoringContinueCall(socket, instance string, req monitoringContinueRequest, stdout, stderr io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, e := ipcCall(ctx, socket, ipcRequest{Operation: "monitoring_continue", ReportID: req.ReportID, ReportSeq: req.ReportSeq, BodySHA256: req.BodySHA256, Reason: req.Reason})
	if e != nil {
		return e
	}
	out, ok := r.Snapshot.(map[string]any)
	if !ok {
		return errors.New("monitoring continuation response missing")
	}
	fmt.Fprintf(stderr, "monitoring continued: instance %s report_id %s report_seq %d code %v reason %q\n", instance, req.ReportID, req.ReportSeq, out["code"], req.Reason)
	return printJSON(stdout, out)
}

func brokerSocket(instance string) string { return "/run/tam-edge/" + instance + "/broker.sock" }

func SupervisorMain() {
	if len(os.Args) > 1 && os.Args[1] == "monitoring-activate" {
		managedExit(monitoringActivateMain(os.Args[2:], os.Stdout, os.Stderr))
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "monitoring-continue" {
		managedExit(monitoringContinueMain(os.Args[2:], brokerSocket, os.Stdout, os.Stderr))
		return
	}
	instance, command, e := instanceArgs(os.Args[1:])
	if e != nil {
		managedExit(e)
		return
	}
	if command == "status" {
		managedExit(managedStatus(instance))
		return
	}
	ctx, cancel := signalContext()
	defer cancel()
	managedExit(runSupervisor(ctx, instance))
}
func RuntimeMain() {
	instance, command, e := instanceArgs(os.Args[1:])
	if e != nil {
		managedExit(e)
		return
	}
	if command == "status" {
		managedExit(managedStatus(instance))
		return
	}
	ctx, cancel := signalContext()
	defer cancel()
	managedExit(runRuntime(ctx, instance))
}
func managedStatus(instance string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, e := ipcCall(ctx, "/run/tam-edge/"+instance+"/broker.sock", ipcRequest{Operation: "status"})
	if e != nil {
		return e
	}
	if r.Snapshot == nil {
		return errors.New("status response missing")
	}
	return printJSON(os.Stdout, r.Snapshot)
}
func runSupervisor(ctx context.Context, instance string) error {
	if os.Geteuid() != 0 {
		return errors.New("supervisor requires root; candidate runtime must be unprivileged")
	}
	configs, e := openManagedDir("/etc/tam-edge/instances", 0, true)
	if e != nil {
		return e
	}
	defer configs.f.Close()
	raw, e := configs.read(instance+".json", 8192)
	if e != nil {
		return e
	}
	var cfg managedConfig
	if e = closedJSON(raw, &cfg); e != nil {
		return e
	}
	if cfg.Instance != instance || cfg.UID <= 0 || cfg.GID <= 0 || !secureAudience(cfg.Audience) || !secureAudience(cfg.Telemetry) || !repositoryPattern.MatchString(cfg.Repository) || len(cfg.PublisherKeys) < 1 || len(cfg.PublisherKeys) > 2 {
		return errors.New("S2c configuration/UID/trust prerequisite")
	}
	if e = authorizeBootstrap(cfg); e != nil {
		return e
	}
	b := &managedBroker{cfg: cfg, trust: map[string]ed25519.PublicKey{}, http: managedHTTP(), artifactHTTP: newArtifactHTTP(), service: systemdService{"tam-edge@" + instance + ".service"}}
	for _, s := range cfg.PublisherKeys {
		key, e := canonicalB64(s)
		if e != nil || len(key) != 32 {
			return errors.New("publisher key")
		}
		pub := ed25519.PublicKey(key)
		kid := thumbprint(pub)
		if _, ok := b.trust[kid]; ok {
			return errors.New("duplicate publisher key")
		}
		b.trust[kid] = pub
	}
	paths := []struct {
		dst     **managedDir
		path    string
		private bool
	}{{&b.control, "/var/lib/tam-edge/control/" + instance, true}, {&b.staging, "/var/lib/tam-edge/staging", true}, {&b.releases, "/opt/tam-edge/releases", false}, {&b.links, "/opt/tam-edge/instances/" + instance, false}}
	for _, p := range paths {
		d, e := openManagedDir(p.path, 0, p.private)
		if e != nil {
			return e
		}
		*p.dst = d
		defer d.f.Close()
	}
	run, e := openManagedDir("/run/tam-edge/"+instance, 0, false)
	if e != nil {
		return e
	}
	defer run.f.Close()
	var runStat syscall.Stat_t
	if e = syscall.Fstat(int(run.f.Fd()), &runStat); e != nil {
		return e
	}
	if runStat.Uid != 0 || int(runStat.Gid) != cfg.GID || runStat.Mode&07777 != 0750 {
		return errors.New("broker runtime directory requires root:instance GID mode 0750")
	}
	lock, e := b.control.lock("control.lock")
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = b.load(); e != nil {
		_ = b.service.Stop(ctx)
		return e
	}
	// Monitoring startup under control.lock and before IPC; never fatal to
	// the broker. Its stores are released before control.lock.
	mon := b.startMonitoring()
	defer mon.Close()
	if v := mon.view(); v.Reason != "" {
		fmt.Fprintf(os.Stderr, "monitoring: %s: %s\n", v.State, v.Reason)
	} else {
		fmt.Fprintf(os.Stderr, "monitoring: %s\n", v.State)
	}
	if e = b.resetHealth(); e != nil {
		return e
	}
	if e = b.serveIPC(ctx, run.f.Name()+"/broker.sock"); e != nil {
		return e
	}
	if e = b.recover(ctx); e != nil {
		return e
	}
	if e = b.startInitialRuntime(ctx); e != nil {
		if errors.Is(e, errInitialStop) || (errors.Is(e, context.Canceled) && ctx.Err() != nil) {
			return nil
		}
		return e
	}
	// Current status is sent before first policy request (eligibility prerequisite).
	if e = b.report(); e != nil {
		return e
	}
	for {
		if e = b.flushReports(ctx); e != nil {
			fmt.Fprintln(os.Stderr, "report synchronization deferred:", e)
		}
		g, e := b.poll(ctx)
		if e == nil && g != nil {
			if e = b.apply(ctx, g); e != nil {
				return e
			}
		}
		if e != nil {
			fmt.Fprintln(os.Stderr, "update synchronization deferred:", e)
		}
		if ctx.Err() != nil {
			return nil
		}
		// Monitoring tick after poll/apply (F12-S4H2D2); never fatal to the
		// broker and idle unless the binding is active.
		if _, e = mon.tick(ctx); e != nil {
			fmt.Fprintln(os.Stderr, "monitoring deferred:", e)
		}
		if ctx.Err() != nil {
			return nil
		}
		if e = b.report(); e != nil {
			return e
		}
		if e = sleepContext(ctx, 55*time.Second+time.Duration(cryptoRandom(int64(10*time.Second)))); e != nil {
			return nil
		}
	}
}
func runRuntime(ctx context.Context, instance string) error {
	if os.Geteuid() == 0 {
		return errors.New("runtime refuses root")
	}
	return runRuntimeAt(ctx, "/run/tam-edge/"+instance+"/broker.sock", "/var/lib/tam-edge/runtime/"+instance)
}

// runRuntimeAt is the managed runtime on the broker socket and its private
// state directory (fixed paths in runRuntime; disposable ones in tests).
func runRuntimeAt(ctx context.Context, socket, path string) error {
	if _, e := parseRuntimeVersion(RuntimeBuildVersion); e != nil || !commitPattern.MatchString(RuntimeBuildCommit) {
		return errors.New("production build version/source_commit required")
	}
	var hello ipcResponse
	var e error
	for n := 0; n < 30; n++ {
		hello, e = ipcCall(ctx, socket, ipcRequest{Operation: "hello"})
		if e == nil {
			break
		}
		if e = sleepContext(ctx, time.Second); e != nil {
			return e
		}
	}
	if e != nil {
		return e
	}
	if hello.State == nil || hello.Nonce == "" || hello.Version != RuntimeBuildVersion || hello.Source != RuntimeBuildCommit || !uuidAny.MatchString(hello.State.RegistrationID) || !uuidAny.MatchString(hello.State.DeviceID) || !uuidAny.MatchString(hello.State.CustomerID) {
		return errors.New("broker identity/build binding")
	}
	st := hello.State
	raw, e := canonicalB64(st.KeyThumbprint)
	if e != nil || len(raw) != 32 {
		return errors.New("identity thumbprint")
	}
	// The runtime never reads identity.key or root state. Its independent lock
	// protects only its own spool; adoption of existing spools is outside S2b.
	if e = checkPrivate(path, true); e != nil {
		return e
	}
	lock, e := lockExclusive(path + "/runtime.lock")
	if e != nil {
		return e
	}
	defer lock.Close()
	sp, e := openSpool(path, st, true)
	if e != nil {
		return e
	}
	env := defaultHeartbeatEnv(options{})
	s := &sender{st: st, spool: sp, clock: newClockState(env.wall, env.mono), log: os.Stderr, mono: env.mono, random: env.random, sleep: env.sleep, host: env.host, addrs: func() []reportedAddress {
		return runtimeAddresses(ctx, func(c context.Context, r ipcRequest) (ipcResponse, error) { return ipcCall(c, socket, r) })
	}, version: "tam-edge/" + RuntimeBuildVersion}
	s.brokerPost = func(ctx context.Context, body []byte) exchange {
		ex := exchange{sendWall: s.clock.wall(), sendMono: s.mono()}
		r, e := ipcCall(ctx, socket, ipcRequest{Operation: "batch", Batch: body})
		ex.recvMono = s.mono()
		ex.status = r.Status
		ex.body = r.Body
		ex.err = e
		return ex
	}
	// The metrics queue (F12-S4I1) is opened, never created, here; its gate
	// is granted only by a trusted run instruction of protocol 2 (F12-S4I3),
	// so an instance without metrics work gets no metrics state. An existing
	// queue's backlog is sent fairly with the heartbeats. The collector
	// executor (F12-S4I2) samples on the sender's monotonic clock and
	// corrected clock into that queue; it runs only while such an
	// instruction is current.
	gate := newMetricsGate(s.mono)
	queue := openMetricsQueue(path, st, gate, defaultMetricsSpoolLimits, s.logf)
	exec := newHostMetricsExecutor(hmExecutorEnv{mono: s.mono, clock: s.clock.read, phase: runtimeHostMetricsPhase, logf: s.logf}, gate, queue)
	healthCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The health loop refreshes hello; the monitoring loop reads it.
	var helloMu sync.Mutex
	current := func() ipcResponse {
		helloMu.Lock()
		defer helloMu.Unlock()
		return hello
	}
	healthErr := make(chan error, 1)
	// Monitoring declarations (F12-S4H2D3, F12-S4I3) on their own cadence,
	// so a slow or refusing broker never delays readiness; the loop closes
	// the executor when it ends.
	monitoringDone := make(chan struct{})
	go func() {
		defer close(monitoringDone)
		runRuntimeMonitoringRun(healthCtx, func(c context.Context, r ipcRequest) (ipcResponse, error) { return ipcCall(c, socket, r) }, current, *st, gate, exec, os.Stderr)
	}()
	defer func() { cancel(); <-monitoringDone }()
	go func() {
		for {
			h0 := current()
			r := ipcRequest{Operation: "ready", Nonce: h0.Nonce, Generation: h0.Generation, Version: RuntimeBuildVersion, Source: RuntimeBuildCommit}
			_, e := ipcCall(healthCtx, socket, r)
			if e != nil {
				h, he := ipcCall(healthCtx, socket, ipcRequest{Operation: "hello"})
				if he == nil && h.State != nil && h.State.RegistrationID == st.RegistrationID && h.State.KeyThumbprint == st.KeyThumbprint && h.Version == RuntimeBuildVersion && h.Source == RuntimeBuildCommit {
					helloMu.Lock()
					hello = h
					helloMu.Unlock()
				} else if he == nil {
					select {
					case healthErr <- errors.New("runtime broker binding changed"):
					default:
					}
					return
				}
			}
			if sleepContext(healthCtx, time.Second) != nil {
				return
			}
		}
	}()
	return runtimeSendLoop(ctx, s, newTelemetryScheduler(s, queue, runtimeBatchPace), healthErr)
}

// runtimeBatchPace spaces the runtime's batch requests so that the broker's
// one-batch-per-second limit is never hit: it is measured from the end of one
// request (after the broker received it) to the start of the next.
const runtimeBatchPace = 1100 * time.Millisecond

// runtimeSendLoop is the managed runtime's telemetry loop: a heartbeat every
// 55-65 s and, when sending is due, one fair round of heartbeat and metrics
// batches (telemetryScheduler) that yields when the next heartbeat is due.
// The heartbeat cadence and the answer handling are those of the
// heartbeat-only runtime.
func runtimeSendLoop(ctx context.Context, s *sender, sched *telemetryScheduler, healthErr <-chan error) error {
	next := time.Duration(0)
	sendAt := time.Duration(0)
	attempt := 0
	for {
		select {
		case e := <-healthErr:
			return e
		default:
		}
		now := s.mono()
		if now >= next {
			if _, e := s.createHeartbeat(false); e != nil {
				return e
			}
			next = now + 55*time.Second + time.Duration(s.random(int64(10*time.Second)))
		}
		if now >= sendAt {
			a, e := sched.round(ctx, next)
			if e != nil && ctx.Err() == nil {
				return e
			}
			switch a.class {
			case classFinal:
				attempt = 0
				sendAt = next
			case classRevoked, classRefused:
				return errors.New("telemetry intervention required")
			case classInactive:
				sendAt = s.mono() + inactiveRetry
			default:
				sendAt = s.mono() + telemetryBackoff(attempt, 0, s.random)
				attempt++
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		if e := s.sleep(ctx, max(0, min(next, sendAt)-s.mono())); e != nil {
			return nil
		}
	}
}
