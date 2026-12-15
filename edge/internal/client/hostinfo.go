package client

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Host details and interface addresses reported in the heartbeat body
// (F10 contract §3.4, bounds C7). They are client-reported and untrusted on
// the server; they never become management or observed addresses. Text and
// address forms follow the central validators exactly, so a value the
// server would refuse is omitted here instead of making the record invalid.

const maxAddresses = 32

type hostInfo struct {
	Hostname  string `json:"hostname,omitempty"`
	OS        string `json:"os,omitempty"`
	OSVersion string `json:"os_version,omitempty"`
	Arch      string `json:"arch,omitempty"`
}

type reportedAddress struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
	Prefix    int    `json:"prefix"`
}

// textField returns s truncated to max code points when it is valid
// printable text (no Cc, Cf, Zl or Zp characters); otherwise "".
func textField(s string, max int) string {
	if s == "" || !utf8.ValidString(s) {
		return ""
	}
	for _, r := range s {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ""
		}
	}
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max])
	}
	return s
}

func collectHost(hostname string, osRelease []byte) hostInfo {
	return hostInfo{
		Hostname:  textField(hostname, 253),
		OS:        textField(runtime.GOOS, 32),
		OSVersion: textField(prettyName(osRelease), 128),
		Arch:      textField(runtime.GOARCH, 32),
	}
}

func localHost() hostInfo {
	hostname, _ := os.Hostname()
	release, err := os.ReadFile("/etc/os-release")
	if err != nil {
		release, _ = os.ReadFile("/usr/lib/os-release")
	}
	return collectHost(hostname, release)
}

// prettyName reads PRETTY_NAME from os-release(5) content.
func prettyName(data []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || key != "PRETTY_NAME" {
			continue
		}
		if unquoted, err := strconv.Unquote(value); err == nil && strings.HasPrefix(value, `"`) {
			return unquoted
		}
		return strings.Trim(value, `'"`)
	}
	return ""
}

// ifaceAddrs is one interface as seen by the collector.
type ifaceAddrs struct {
	name  string
	flags net.Flags
	addrs []net.Addr
}

func localInterfaces() []ifaceAddrs {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []ifaceAddrs
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		out = append(out, ifaceAddrs{name: ifc.Name, flags: ifc.Flags, addrs: addrs})
	}
	return out
}

type sortableAddress struct {
	reportedAddress
	family int
	raw    []byte
}

// collectAddresses keeps addresses of interfaces that are up and not
// loopback, excluding loopback, unspecified, IPv4 169.254/16 and IPv6
// fe80::/10. IPv6 addresses in ::/96 and ::ffff:0:0/96 are skipped because
// their text form differs between Go and the glibc layout the server
// checks. The result is sorted and capped at 32 entries.
func collectAddresses(ifaces []ifaceAddrs) []reportedAddress {
	var all []sortableAddress
	for _, ifc := range ifaces {
		name := textField(ifc.name, 64)
		if name != ifc.name || ifc.flags&net.FlagUp == 0 || ifc.flags&net.FlagLoopback != 0 {
			continue
		}
		for _, a := range ifc.addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP
			ones, bits := ipnet.Mask.Size()
			if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
				continue
			}
			switch {
			case bits == 32 && ip.To4() != nil:
				v4 := ip.To4()
				all = append(all, sortableAddress{reportedAddress{name, v4.String(), ones}, 4, v4})
			case bits == 128 && len(ip) == net.IPv6len && ip.To4() == nil && !embedsIPv4(ip):
				all = append(all, sortableAddress{reportedAddress{name, formatIPv6(ip), ones}, 6, ip})
			}
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.Interface != b.Interface {
			return a.Interface < b.Interface
		}
		if a.family != b.family {
			return a.family < b.family
		}
		if c := bytes.Compare(a.raw, b.raw); c != 0 {
			return c < 0
		}
		return a.Prefix < b.Prefix
	})
	out := []reportedAddress{}
	for i, a := range all {
		if len(out) == maxAddresses {
			break
		}
		if i > 0 && a.reportedAddress == all[i-1].reportedAddress {
			continue
		}
		out = append(out, a.reportedAddress)
	}
	return out
}

// embedsIPv4 reports ::/96 (IPv4-compatible) and ::ffff:0:0/96 (mapped).
func embedsIPv4(ip net.IP) bool {
	for _, b := range ip[:10] {
		if b != 0 {
			return false
		}
	}
	return (ip[10] == 0 && ip[11] == 0) || (ip[10] == 0xff && ip[11] == 0xff)
}

// formatIPv6 is the glibc inet_ntop(AF_INET6) layout (RFC 5952): lower-case
// hex, the first longest run of two or more zero groups compressed.
func formatIPv6(ip net.IP) string {
	var words [8]int
	for i := range words {
		words[i] = int(ip[2*i])<<8 | int(ip[2*i+1])
	}
	bestBase, bestLen, curBase, curLen := -1, 0, -1, 0
	for i := 0; i < 8; i++ {
		if words[i] == 0 {
			if curBase == -1 {
				curBase, curLen = i, 1
			} else {
				curLen++
			}
			continue
		}
		if curBase != -1 {
			if bestBase == -1 || curLen > bestLen {
				bestBase, bestLen = curBase, curLen
			}
			curBase = -1
		}
	}
	if curBase != -1 && (bestBase == -1 || curLen > bestLen) {
		bestBase, bestLen = curBase, curLen
	}
	if bestLen < 2 {
		bestBase = -1
	}
	var sb strings.Builder
	for i := 0; i < 8; i++ {
		if bestBase != -1 && i >= bestBase && i < bestBase+bestLen {
			if i == bestBase {
				sb.WriteByte(':')
			}
			continue
		}
		if i != 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(strconv.FormatInt(int64(words[i]), 16))
	}
	if bestBase != -1 && bestBase+bestLen == 8 {
		sb.WriteByte(':')
	}
	return sb.String()
}
