//go:build linux

package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const healthDeadline = 120 * time.Second
const healthSurvival = 5 * time.Second

var hostArch = runtime.GOARCH

type runtimeService interface {
	Stop(context.Context) error
	Start(context.Context) error
	PID(context.Context) (int, error)
	Stopped(context.Context) (bool, error)
}
type systemdService struct{ unit string }

func (s systemdService) command(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	raw, e := cmd.Output()
	if e != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", errors.New("systemd operation failed")
	}
	if len(raw) > 1024 {
		return "", errors.New("systemd response bound")
	}
	return strings.TrimSpace(string(raw)), nil
}
func (s systemdService) Stop(ctx context.Context) error {
	if _, e := s.command(ctx, "stop", s.unit); e != nil {
		return e
	}
	stopped, e := s.Stopped(ctx)
	if e != nil || !stopped {
		return errors.New("runtime did not stop")
	}
	return nil
}
func (s systemdService) Start(ctx context.Context) error {
	_, e := s.command(ctx, "start", s.unit)
	return e
}
func (s systemdService) PID(ctx context.Context) (int, error) {
	out, e := s.command(ctx, "show", "--property=MainPID", "--value", s.unit)
	if e != nil {
		return 0, e
	}
	pid, e := strconv.Atoi(out)
	if e != nil || pid < 0 {
		return 0, errors.New("systemd PID")
	}
	return pid, nil
}

// MainPID alone cannot exclude a queued stop job that could kill a new start.
func (s systemdService) Stopped(ctx context.Context) (bool, error) {
	out, e := s.command(ctx, "show", "--all", "--property=MainPID,ActiveState,Job", s.unit)
	if e != nil {
		return false, e
	}
	return systemdStopped(out)
}
func systemdStopped(out string) (bool, error) {
	fields := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return false, errors.New("systemd stop response")
		}
		if _, exists := fields[k]; exists {
			return false, errors.New("duplicate systemd stop property")
		}
		fields[k] = v
	}
	pid, e := strconv.Atoi(fields["MainPID"])
	job, hasJob := fields["Job"]
	state := fields["ActiveState"]
	if e != nil || pid < 0 || !hasJob || state == "" {
		return false, errors.New("systemd stop properties missing")
	}
	return pid == 0 && (state == "inactive" || state == "failed") && (job == "" || job == "0" || job == "0 /"), nil
}

// One bounded reconciliation window, including the service-manager query waits.
func (b *managedBroker) awaitStopped(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	for {
		stopped, e := b.service.Stopped(ctx)
		if e == nil && stopped {
			return nil
		}
		if e = sleepContext(ctx, 100*time.Millisecond); e != nil {
			return e
		}
	}
}
func bootClock() (string, int64, error) {
	id, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return "", 0, e
	}
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 7, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		return "", 0, errno
	}
	return strings.TrimSpace(string(id)), ts.Nano(), nil
}
func (b *managedBroker) transition(phase string) error {
	b.mu.Lock()
	b.j.Phase = phase
	e := b.control.save("journal.json", &b.j)
	b.mu.Unlock()
	if e != nil {
		return e
	}
	if managedFault != nil {
		if e = managedFault("journal:" + phase); e != nil {
			return e
		}
	}
	return b.report()
}
func (b *managedBroker) resetHealth() error {
	nonce, e := newUUIDv4()
	if e != nil {
		return e
	}
	b.healthMu.Lock()
	b.nonce = nonce
	b.readyPID = 0
	b.readyAt = time.Time{}
	b.readyLast = time.Time{}
	b.readyGeneration = ""
	b.readyNonce = ""
	b.healthMu.Unlock()
	return nil
}
func (b *managedBroker) waitHealthy(ctx context.Context) error {
	return b.waitStartupHealth(ctx, false)
}
func (b *managedBroker) waitStartupHealth(ctx context.Context, initial bool) error {
	b.mu.Lock()
	boot, tick := b.j.Boot, b.j.StartTick
	b.mu.Unlock()
	nowBoot, now, err := bootClock()
	if err != nil || nowBoot != boot || now < tick || now-tick >= int64(healthDeadline) {
		return errors.New("local health deadline/reboot")
	}
	ctx, cancelDeadline := context.WithTimeout(ctx, healthDeadline-time.Duration(now-tick))
	defer cancelDeadline()
	for {
		if e := ctx.Err(); e != nil {
			return e
		}
		if initial {
			if e := b.initialStop(ctx); e != nil {
				return e
			}
		}
		nowBoot, now, e := bootClock()
		if e != nil || nowBoot != boot || now < tick || now-tick >= int64(healthDeadline) {
			return errors.New("local health deadline/reboot")
		}
		// Bound service queries as well as polling by the remaining boot deadline.
		remaining := healthDeadline - time.Duration(now-tick)
		probe, cancel := context.WithTimeout(ctx, remaining)
		ready := b.localReady(probe)
		err := probe.Err()
		cancel()
		if ready && err == nil {
			return nil
		}
		if e = sleepContext(ctx, time.Second); e != nil {
			return e
		}
	}
}
func (b *managedBroker) launch(ctx context.Context) error {
	return b.launchRuntime(ctx, false)
}
func (b *managedBroker) launchRuntime(ctx context.Context, initial bool) error {
	if initial {
		if e := b.initialStop(ctx); e != nil {
			return e
		}
	}
	if e := b.resetHealth(); e != nil {
		return e
	}
	boot, tick, e := bootClock()
	if e != nil {
		return e
	}
	b.mu.Lock()
	b.j.Boot = boot
	b.j.StartTick = tick
	b.mu.Unlock()
	if e = b.control.save("journal.json", &b.j); e != nil {
		return e
	}
	if managedFault != nil {
		if e = managedFault("before-start"); e != nil {
			return e
		}
	}
	if e = b.service.Start(ctx); e != nil {
		return e
	}
	return b.waitStartupHealth(ctx, initial)
}
func suppressionKey(reg string, g *policyGrant) string {
	return fmt.Sprintf("%s:%d:%s", reg, g.Policy.Seq, g.Ref.Digest)
}
func (b *managedBroker) apply(ctx context.Context, g *policyGrant) error {
	b.mu.Lock()
	if b.j.Current.Digest == g.Ref.Digest || b.j.Suppressed == suppressionKey(b.state.RegistrationID, g) {
		b.mu.Unlock()
		return nil
	}
	// A new assignment resets preparation retry bounds; same tuple does not.
	if b.j.PolicySeq != g.Policy.Seq || b.j.Target.Digest != g.Ref.Digest {
		b.j.PreparationFailures = 0
	}
	b.j.Target = g.Ref
	b.j.PolicySeq = g.Policy.Seq
	id, e := newUUIDv4()
	if e != nil {
		b.mu.Unlock()
		return e
	}
	b.j.Attempt = id
	b.j.Error = ""
	b.mu.Unlock()
	if e = b.transition("downloading"); e != nil {
		return e
	}
	f, e := b.download(ctx, g)
	if e == nil {
		defer f.Close()
		e = b.install(g, f)
	}
	if e != nil {
		b.mu.Lock()
		if errors.Is(e, errArtifactBusy) {
			b.j.Error = "artifact preparation busy; deferred"
			b.mu.Unlock()
			return b.transition("failed")
		}
		b.j.PreparationFailures++
		if b.j.PreparationFailures >= 3 {
			b.j.Suppressed = suppressionKey(b.state.RegistrationID, g)
		}
		b.j.Error = "artifact preparation failed"
		b.mu.Unlock()
		return b.transition("failed")
	}
	if e = b.transition("staged"); e != nil {
		return e
	}
	// This is an independent privileged TLS exchange, after all staging waits.
	fresh, e := b.poll(ctx)
	if e != nil || fresh == nil || fresh.Policy.Seq != g.Policy.Seq || fresh.Ref.Digest != g.Ref.Digest || fresh.Policy.Target.ReleaseID != g.Policy.Target.ReleaseID {
		b.mu.Lock()
		b.j.Error = "authorization no longer offered"
		b.mu.Unlock()
		return b.transition("failed")
	}
	if time.Until(fresh.Deadline) < 35*time.Second {
		return errors.New("authorization too short for stop")
	}
	b.mu.Lock()
	b.j.RollbackStarted = false
	b.j.Previous = b.j.Current
	b.j.Suppressed = suppressionKey(b.state.RegistrationID, g)
	b.j.Generation = id
	b.mu.Unlock()
	if e = b.transition("switching"); e != nil {
		return e
	}
	if e = b.service.Stop(ctx); e != nil {
		b.mu.Lock()
		b.j.Error = "old runtime stop failed"
		b.mu.Unlock()
		return b.rollback(ctx, "old runtime stop failed")
	}
	if time.Until(fresh.Deadline) <= 0 {
		return b.rollback(ctx, "authorization expired before switch")
	}
	if e = b.switchLink(g.Ref); e != nil {
		return b.rollback(ctx, "program switch failed")
	}
	if e = b.transition("verifying"); e != nil {
		return e
	}
	if e = b.launch(ctx); e != nil {
		return b.rollback(ctx, "candidate local readiness failed")
	}
	b.mu.Lock()
	b.j.Current = g.Ref
	b.j.Highest = g.Manifest.Version
	b.j.HighestDigest = g.Ref.Digest
	b.mu.Unlock()
	return b.transition("committed")
}
func (b *managedBroker) rollback(ctx context.Context, reason string) error {
	b.mu.Lock()
	b.j.Error = reason
	b.mu.Unlock()
	if e := b.transition("rollback"); e != nil {
		return e
	}
	// Stop may return after timeout while the job is still running. Retain
	// rollback intent and never start any program until completion is known.
	_ = b.service.Stop(ctx)
	if e := b.awaitStopped(ctx); e != nil {
		return b.repair("rollback stop completion unresolved")
	}
	if e := b.verifyRelease(b.j.Previous); e != nil {
		return b.repair("verified prior release unavailable")
	}
	if e := b.switchLink(b.j.Previous); e != nil {
		return b.repair("prior link switch failed")
	}
	b.mu.Lock()
	b.j.Current = b.j.Previous
	b.j.Generation = "rollback-" + b.j.Attempt
	b.j.RollbackStarted = true
	b.mu.Unlock()
	// Persist one bounded rollback start before asking systemd to launch it.
	if e := b.control.save("journal.json", &b.j); e != nil {
		return e
	}
	if e := b.launch(ctx); e != nil {
		_ = b.service.Stop(ctx)
		return b.repair("prior local readiness failed")
	}
	return b.transition("rolled_back")
}
func (b *managedBroker) repair(reason string) error {
	b.mu.Lock()
	b.j.Error = reason
	b.mu.Unlock()
	if e := b.transition("repair_required"); e != nil {
		return e
	}
	return errors.New(reason)
}
func (b *managedBroker) recover(ctx context.Context) error {
	switch b.j.Phase {
	case "switching", "verifying":
		return b.rollback(ctx, "uncommitted supervisor restart")
	case "rollback":
		if b.j.RollbackStarted {
			_ = b.service.Stop(ctx)
			return b.repair("interrupted prior start requires repair")
		}
		return b.rollback(ctx, "interrupted rollback")
	case "repair_required":
		_ = b.service.Stop(ctx)
		return errors.New("root repair required")
	case "idle", "committed", "rolled_back", "failed", "staged", "downloading":
		if e := b.verifyRelease(b.j.Current); e != nil {
			_ = b.service.Stop(ctx)
			return e
		}
		if e := b.switchLink(b.j.Current); e != nil {
			return e
		}
		return nil
	default:
		return errors.New("unknown journal phase")
	}
}

// Readiness is a live observation, never a durable installer success flag.
func (b *managedBroker) localReady(ctx context.Context) bool {
	if b.service == nil {
		return false
	}
	pid, e := b.service.PID(ctx)
	if e != nil || !b.runtimePeer(ctx, b.cfg.UID, pid) {
		return false
	}

	b.mu.Lock()
	generation := b.j.Generation
	b.mu.Unlock()
	return b.healthMatches(pid, generation)
}

// healthMatches observes readiness now. The time is sampled while healthMu
// is held: the ready IPC handler stamps readyLast under the same mutex, so a
// refresh can never land between the sample and the comparison (which would
// make the age negative and reject a continuously healthy runtime).
func (b *managedBroker) healthMatches(pid int, generation string) bool {
	b.healthMu.Lock()
	defer b.healthMu.Unlock()
	now := time.Now()
	if b.healthClock != nil {
		now = b.healthClock()
	}
	return b.healthMatchesLocked(pid, generation, now)
}

// healthMatchesLocked requires healthMu. A readyLast after now (a future
// stamp) or older than 3 s is refused.
func (b *managedBroker) healthMatchesLocked(pid int, generation string, now time.Time) bool {
	return pid > 0 && b.readyPID == pid && b.readyGeneration == generation && b.nonce != "" && b.readyNonce == b.nonce && !b.readyAt.IsZero() && now.Sub(b.readyAt) >= healthSurvival && now.Sub(b.readyLast) >= 0 && now.Sub(b.readyLast) <= 3*time.Second
}
