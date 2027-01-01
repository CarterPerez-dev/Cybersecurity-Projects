// ©AngelaMos | 2026
// clientip.go

package middleware

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// An IPv6 customer has a network of this size or larger, and can send every
// request from another address in it.
const clientNetworkBits = 64

// ClientIP returns the request's source IP. If trustedHops > 0, it walks back
// that many hops from the right side of X-Forwarded-For (the closest hops are
// the most trusted, since each proxy appends to the right). With trustedHops
// == 0, X-Forwarded-For is ignored entirely and only RemoteAddr is honored —
// the safe default when the binary is reachable directly without a known
// proxy chain. Set trusted_proxy_hops in config to match your deployment. It
// is 1 behind the nginx of this project, also with Cloudflare in front of it:
// nginx sends the one address that Cloudflare names.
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
