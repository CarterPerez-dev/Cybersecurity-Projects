// ©AngelaMos | 2026
// clientip.go

package clientip

import (
	"net/netip"
	"strings"
)

const ipv6NetworkBits = 64

func Parse(raw string) (netip.Addr, bool) {
	raw = strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		addrPort, portErr := netip.ParseAddrPort(raw)
		if portErr != nil {
			return netip.Addr{}, false
		}
		addr = addrPort.Addr()
	}
	return addr.Unmap().WithZone(""), true
}

func Network(ip string) string {
	addr, ok := Parse(ip)
	if !ok || addr.Is4() {
		return ip
	}
	return netip.PrefixFrom(addr, ipv6NetworkBits).Masked().String()
}
