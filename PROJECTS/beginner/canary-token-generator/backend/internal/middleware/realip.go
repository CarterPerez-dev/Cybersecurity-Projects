/*
©AngelaMos | 2026
realip.go

Finds the address of a client, and makes text from a request storable

Headers only count if the peer is a trusted proxy. CF-Connecting-IP comes first,
then the last address in X-Forwarded-For that is no proxy, then X-Real-IP. Until
SetTrustedProxyCIDRs is called, every peer is trusted, and a client can claim
any address. StorableText cuts at 1024 bytes and replaces what Postgres refuses.

Key exports:
  RealIP, ClientNetwork - Address of the client, and the network it counts as
  SetTrustedProxyCIDRs, ClearTrustedProxyCIDRs - Whose headers count
  StorableText, OptionalHeader - Text for the database, the second nil if blank

Connects to:
  main.go (canary) - sets the proxies from TRUSTED_PROXY_CIDRS
  clientip.go - parses the addresses and finds the network
  generator.go, handler.go (kubeconfig) - get what they store about a hit here
*/

package middleware

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/clientip"
)

const (
	headerCFConnectingIP = "CF-Connecting-IP"
	headerXForwardedFor  = "X-Forwarded-For"
	headerXRealIP        = "X-Real-IP"

	storableTextMaxBytes = 1024
	replacementCharacter = "\uFFFD"
)

type proxyTrustState struct {
	cidrs []netip.Prefix
}

var trustedProxies atomic.Pointer[proxyTrustState]

func SetTrustedProxyCIDRs(cidrs []string) error {
	parsed := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		trimmed := strings.TrimSpace(c)
		if trimmed == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return fmt.Errorf("trusted proxy cidr %q: %w", c, err)
		}
		parsed = append(parsed, prefix)
	}
	trustedProxies.Store(&proxyTrustState{cidrs: parsed})
	return nil
}

func ClearTrustedProxyCIDRs() {
	trustedProxies.Store(nil)
}

func isTrustedProxy(addr netip.Addr) bool {
	state := trustedProxies.Load()
	if state == nil {
		return true
	}
	return slices.ContainsFunc(state.cidrs, func(p netip.Prefix) bool {
		return p.Contains(addr)
	})
}

func RealIP(r *http.Request) string {
	peer, ok := clientip.Parse(r.RemoteAddr)
	if !ok {
		return r.RemoteAddr
	}
	if !isTrustedProxy(peer) {
		return peer.String()
	}
	if addr, found := clientip.Parse(
		r.Header.Get(headerCFConnectingIP),
	); found {
		return addr.String()
	}
	if addr, found := forwardedClient(
		r.Header.Values(headerXForwardedFor),
	); found {
		return addr.String()
	}
	if addr, found := clientip.Parse(r.Header.Get(headerXRealIP)); found {
		return addr.String()
	}
	return peer.String()
}

func ClientNetwork(r *http.Request) string {
	return clientip.Network(RealIP(r))
}

func forwardedClient(headers []string) (client netip.Addr, found bool) {
	hops := strings.Split(strings.Join(headers, ","), ",")
	for _, hop := range slices.Backward(hops) {
		if strings.TrimSpace(hop) == "" {
			continue
		}
		addr, ok := clientip.Parse(hop)
		if !ok {
			break
		}
		client, found = addr, true
		if !isTrustedProxy(addr) {
			break
		}
	}
	return client, found
}

func StorableText(v string) string {
	if len(v) > storableTextMaxBytes {
		v = v[:storableTextMaxBytes]
	}
	v = strings.ToValidUTF8(v, replacementCharacter)
	return strings.ReplaceAll(v, "\x00", replacementCharacter)
}

func OptionalHeader(v string) *string {
	v = strings.TrimSpace(StorableText(v))
	if v == "" {
		return nil
	}
	return &v
}
