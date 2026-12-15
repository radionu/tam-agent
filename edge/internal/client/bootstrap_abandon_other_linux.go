//go:build linux && !amd64 && !arm64

package client

// Unsupported architectures refuse exclusive archive publication.
const sysRenameat2 = 0
