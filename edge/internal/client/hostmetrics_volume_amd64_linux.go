//go:build linux && amd64

package client

const (
	hmSysStatx = 332      // statx(2) on x86_64
	hmOPath    = 0x200000 // O_PATH
)
