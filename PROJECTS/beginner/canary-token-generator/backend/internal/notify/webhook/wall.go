/*
©AngelaMos | 2026
wall.go

Keeps alerts out of the private network

Whoever creates a token picks the URL. Only public addresses get through. For
IPv4 that is everything except what IANA lists as not globally reachable, and
the multicast block. For IPv6 it is the block that IANA gives public addresses
from, with a few exceptions. An IPv4 address inside an IPv6 one counts as what
it is, because a gateway (NAT64) would deliver to it.

The wall stands in the dialer, between the lookup and the connection. A name can
point elsewhere by the time of an alert, and a redirect leads wherever the
receiver likes, but every connection comes through here.

Key exports:
  ErrBlockedHost - The address is not public

Connects to:
  sender.go - checks a URL with isPublic(), and gives onlyPublic() to its client
*/

package webhook

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"
)

var ErrBlockedHost = errors.New(
	"webhook: host resolves to a blocked address range",
)

var (
	publicIPv6 = netip.MustParsePrefix("2000::/3")
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
)

var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func isPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if nat64.Contains(ip) {
		embedded := ip.As16()
		ip = netip.AddrFrom4([4]byte(embedded[12:]))
	}
	if ip.Is6() && !publicIPv6.Contains(ip) {
		return false
	}
	return !slices.ContainsFunc(notPublic, func(block netip.Prefix) bool {
		return block.Contains(ip)
	})
}

func onlyPublic(_, address string, _ syscall.RawConn) error {
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("webhook: address of the receiver: %w", err)
	}
	if !isPublic(target.Addr()) {
		return fmt.Errorf("%w: %s", ErrBlockedHost, target.Addr())
	}
	return nil
}
