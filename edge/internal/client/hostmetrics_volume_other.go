//go:build !linux

package client

import "syscall"

// Volume probes are Linux only.
func hmProbeVolume(hmVolumeProbeRequest) hmVolumeObservation {
	return hmVolumeObservation{Err: syscall.ENOSYS}
}

func hmErrnoReason(error) string { return "probe_unsupported" }
