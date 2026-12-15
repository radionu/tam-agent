//go:build linux

package client

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var errInitialStop = errors.New("initial startup interrupted by supervisor stop job")

// Only initial startup treats an explicit supervisor stop as orderly shutdown.
// Update/rollback cancellation retains its existing durable recovery rules.
func (b *managedBroker) initialStop(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if s, ok := b.service.(interface {
		SupervisorStopping(context.Context) (bool, error)
	}); ok {
		stopping, e := s.SupervisorStopping(ctx)
		if e != nil {
			return e
		}
		if stopping {
			return errInitialStop
		}
	}
	return nil
}
func (b *managedBroker) startInitialRuntime(ctx context.Context) error {
	b.healthMu.Lock()
	b.startupComplete = false
	b.healthMu.Unlock()
	e := b.launchRuntime(ctx, true)
	if e == nil {
		e = b.initialStop(ctx)
	}
	if e != nil {
		// A caller cancellation is distinct from the internal health deadline.
		if errors.Is(e, errInitialStop) || (errors.Is(e, context.Canceled) && errors.Is(ctx.Err(), context.Canceled)) {
			return e
		}
		// Start itself can be interrupted when systemd queues the dependent stop.
		// Require positive stop evidence even when Start returned a generic error.
		if stop := b.initialStop(ctx); errors.Is(stop, errInitialStop) {
			return stop
		}
		_ = b.service.Stop(ctx)
		return b.repair("initial runtime readiness failed")
	}
	b.healthMu.Lock()
	b.startupComplete = true
	b.healthMu.Unlock()
	return nil
}

func (s systemdService) SupervisorStopping(ctx context.Context) (bool, error) {
	instance, ok := strings.CutPrefix(s.unit, "tam-edge@")
	if !ok || !strings.HasSuffix(instance, ".service") {
		return false, errors.New("runtime unit binding")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return supervisorStopJob(ctx, "tam-edge-supervisor@"+instance, s.command)
}

// systemctl show accepts numeric job IDs. Bind both the immutable ID and Unit;
// a missing/collected job or malformed observation never authorizes shutdown.
func supervisorStopJob(ctx context.Context, unit string, query func(context.Context, ...string) (string, error)) (bool, error) {
	raw, e := query(ctx, "show", "--all", "--property=Job", "--value", unit)
	if e != nil {
		return false, e
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 || raw == "0" || raw == "0 /" {
		return false, nil
	}
	id, e := strconv.ParseUint(fields[0], 10, 32)
	if e != nil || id == 0 || strconv.FormatUint(id, 10) != fields[0] || len(fields) > 2 || (len(fields) == 2 && fields[1] != "/org/freedesktop/systemd1/job/"+fields[0]) {
		return false, errors.New("supervisor job identity")
	}
	raw, e = query(ctx, "show", "--all", "--property=Id,Unit,JobType", fields[0])
	if e != nil {
		return false, e
	}
	props := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return false, errors.New("supervisor job properties")
		}
		if _, seen := props[k]; seen {
			return false, errors.New("duplicate supervisor job property")
		}
		props[k] = v
	}
	// Unit is rendered by systemctl as its name, without the D-Bus object path.
	if len(props) != 3 || props["Id"] != fmt.Sprint(id) || props["Unit"] != unit || props["JobType"] == "" {
		return false, errors.New("supervisor job binding")
	}
	return props["JobType"] == "stop" || props["JobType"] == "restart", nil
}
