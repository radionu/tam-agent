//go:build linux

package client

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// supervisorInterfaces uses read-only AF_INET ioctls and proc/sys metadata.
// Only the fixed broker calls it; the runtime retains AF_UNIX-only networking.
// AF_NETLINK is not enabled in either production unit.
func supervisorInterfaces() []ifaceAddrs {
	var out []ifaceAddrs
	fd, e := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if e == nil {
		defer syscall.Close(fd)
		buf := make([]byte, 64<<10)
		conf := struct {
			Len  int32
			Pad  int32
			Data uintptr
		}{Len: int32(len(buf)), Data: uintptr(unsafe.Pointer(&buf[0]))}
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFCONF, uintptr(unsafe.Pointer(&conf)))
		if errno == 0 && conf.Len >= 0 && int(conf.Len) <= len(buf) {
			// S2b supports Linux amd64/arm64, whose native struct ifreq is 40 bytes.
			for offset := 0; offset+40 <= int(conf.Len); offset += 40 {
				row := buf[offset : offset+40]
				name := strings.TrimRight(string(row[:16]), "\x00")
				if name == "" || strings.ContainsAny(name, "/\x00") {
					continue
				}
				var req [40]byte
				copy(req[:16], row[:16])
				_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFFLAGS, uintptr(unsafe.Pointer(&req[0])))
				if errno != 0 {
					continue
				}
				flags := interfaceFlags(uint64(binary.NativeEndian.Uint16(req[16:18])))
				_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFNETMASK, uintptr(unsafe.Pointer(&req[0])))
				if errno != 0 {
					continue
				}
				ip := net.IPv4(row[20], row[21], row[22], row[23])
				mask := net.IPMask(append([]byte(nil), req[20:24]...))
				out = append(out, ifaceAddrs{name: name, flags: flags, addrs: []net.Addr{&net.IPNet{IP: ip, Mask: mask}}})
			}
		}
	}
	raw, e := os.ReadFile("/proc/net/if_inet6")
	if e == nil {
		out = append(out, parseManagedIPv6(string(raw), func(name string) net.Flags {
			raw, e := os.ReadFile("/sys/class/net/" + name + "/flags")
			if e != nil {
				return 0
			}
			n, e := strconv.ParseUint(strings.TrimSpace(string(raw)), 0, 64)
			if e != nil {
				return 0
			}
			return interfaceFlags(n)
		})...)
	}
	return out
}
func interfaceFlags(n uint64) net.Flags {
	var f net.Flags
	if n&syscall.IFF_UP != 0 {
		f |= net.FlagUp
	}
	if n&syscall.IFF_LOOPBACK != 0 {
		f |= net.FlagLoopback
	}
	return f
}
func parseManagedIPv6(raw string, flags func(string) net.Flags) []ifaceAddrs {
	var out []ifaceAddrs
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.Fields(line)
		if len(parts) != 6 || strings.ContainsAny(parts[5], "/\x00") || parts[5] == "." || parts[5] == ".." {
			continue
		}
		ip, e := hex.DecodeString(parts[0])
		if e != nil || len(ip) != 16 {
			continue
		}
		prefix, e := strconv.ParseUint(parts[2], 16, 8)
		if e != nil || prefix > 128 {
			continue
		}
		out = append(out, ifaceAddrs{name: parts[5], flags: flags(parts[5]), addrs: []net.Addr{&net.IPNet{IP: net.IP(ip), Mask: net.CIDRMask(int(prefix), 128)}}})
	}
	return out
}

// Validate the bounded broker result against the shared normalization rules.
func validateInterfaceMetadata(addresses []reportedAddress) error {
	if addresses == nil || len(addresses) > maxAddresses {
		return errors.New("interface metadata bound")
	}
	var rows []ifaceAddrs
	for _, a := range addresses {
		ip := net.ParseIP(a.Address)
		bits := 128
		if ip != nil && ip.To4() != nil {
			bits = 32
			ip = ip.To4()
		}
		if ip == nil || a.Prefix < 0 || a.Prefix > bits {
			return errors.New("interface metadata schema")
		}
		rows = append(rows, ifaceAddrs{name: a.Interface, flags: net.FlagUp, addrs: []net.Addr{&net.IPNet{IP: ip, Mask: net.CIDRMask(a.Prefix, bits)}}})
	}
	if !reflect.DeepEqual(addresses, collectAddresses(rows)) {
		return errors.New("interface metadata normalization")
	}
	return nil
}

func runtimeAddresses(ctx context.Context, call func(context.Context, ipcRequest) (ipcResponse, error)) []reportedAddress {
	// Fresh on every heartbeat; no stale startup cache or dependency on HTTPS.
	refresh, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	r, err := call(refresh, ipcRequest{Operation: "interfaces"})
	if err != nil || validateInterfaceMetadata(r.Addresses) != nil {
		return []reportedAddress{}
	}
	return r.Addresses
}
