/*
©AngelaMos | 2026
clientip.go

Parses the address of a client, and finds the network it counts as

Parse takes what a header or a connection has, with or without a port. An IPv4
address in IPv6 form becomes a plain one and a zone is dropped, so every address
has one spelling. Network gives an IPv6 address as its /64, because one host can
usually pick any address in there, and an IPv4 address as it is.

Key exports:
  Parse - The address, and whether the text was one
  Network - What counts as one client, or the text itself if it is no address

Connects to:
  realip.go - uses Parse() on the headers, and Network() for the rate limits
  service.go (event) - DedupKey() has the network in it
  spool.go - counts how many places a network has taken
  handler.go (mysql) - parses the address of whoever connects to the decoy
*/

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
