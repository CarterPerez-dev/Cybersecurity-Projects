/*
©AngelaMos | 2026
clientip.go

Finds out from which address a request comes

Behind a proxy the connection comes from the proxy, so ClientIP takes the
address from X-Forwarded-For, or from X-Real-IP if that is missing. trustedHops
says how many proxies there are. With 0 it ignores both headers. ClientKey is
for counting. It turns an IPv6 address into its /64 network, because a customer
has at least that many addresses and can change them with every request.

Key exports:
  ClientIP - Address of the client
  ClientKey - The same, but one key for a whole IPv6 network

Connects to:
  ratelimit.go, handler.go (ws) - count requests and connections per ClientKey
  handler.go (auth) - stores the address with a session
  prod.nginx, dev.nginx - send both headers
*/

package middleware

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

const clientNetworkBits = 64

func ClientIP(r *http.Request, trustedHops int) string {
	if trustedHops > 0 {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			ips := strings.Split(xff, ",")
			for i := range ips {
				ips[i] = strings.TrimSpace(ips[i])
			}
			idx := len(ips) - trustedHops
			if idx < 0 {
				idx = 0
			}
			if idx < len(ips) && ips[idx] != "" {
				return ips[idx]
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func ClientKey(r *http.Request, trustedHops int) string {
	ip := ClientIP(r, trustedHops)
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, clientNetworkBits).Masked().String()
}
