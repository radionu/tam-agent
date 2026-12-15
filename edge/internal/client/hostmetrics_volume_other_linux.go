//go:build linux && !amd64 && !arm64

package client

// Unsupported architectures do not probe volumes (every probe reports
// errno_enosys).
const (
	hmSysStatx = 0
	hmOPath    = 0
)
