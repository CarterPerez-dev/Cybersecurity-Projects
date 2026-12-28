// ©AngelaMos | 2026
// names.go

package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	// DNSReresolve asks for the dependency's name on every request, DNSPinned
	// once per connection it keeps open, and DNSCached whenever the last answer
	// has outlived its TTL.
	DNSReresolve = "reresolve"
	DNSPinned    = "pinned"
	DNSCached    = "cached"

	resolverConfig = "/etc/resolv.conf"

	errNoServer  = "%s names no DNS server"
	errNoAddress = "%s has no address in DNS (%s)"
)

// nameCache keeps an address for as long as its answer allows. Go's resolver
// does not, so without it nothing in the range has a DNS lifetime to honour.
type nameCache struct {
	server string
	now    func() time.Time

	mu   sync.Mutex
	held map[string]heldAddress
}

type heldAddress struct {
	address string
	until   time.Time
}

func newNameCache(server string) *nameCache {
	return &nameCache{
		server: server, now: time.Now, held: map[string]heldAddress{},
	}
}

func transportFor(mode string) (http.RoundTripper, error) {
	switch mode {
	case DNSReresolve:
		return &http.Transport{DisableKeepAlives: true}, nil

	case DNSCached:
		config, err := dns.ClientConfigFromFile(resolverConfig)
		if err != nil {
			return nil, err
		}
		if len(config.Servers) == 0 {
			return nil, fmt.Errorf(errNoServer, resolverConfig)
		}

		return newNameCache(
			net.JoinHostPort(config.Servers[0], config.Port),
		).transport(), nil

	default:
		return http.DefaultTransport, nil
	}
}

// transport opens a connection per request, or an open one would do without the
// name for as long as it lives.
func (c *nameCache) transport() *http.Transport {
	return &http.Transport{DisableKeepAlives: true, DialContext: c.dial}
}

func (c *nameCache) dial(
	ctx context.Context,
	network, address string,
) (net.Conn, error) {
	name, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}

	host, err := c.find(ctx, name)
	if err != nil {
		return nil, err
	}

	return new(net.Dialer).DialContext(
		ctx, network, net.JoinHostPort(host, port),
	)
}

func (c *nameCache) find(ctx context.Context, name string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if kept, ok := c.held[name]; ok && c.now().Before(kept.until) {
		return kept.address, nil
	}

	question := new(dns.Msg)
	question.SetQuestion(dns.Fqdn(name), dns.TypeA)

	answer, _, err := new(dns.Client).ExchangeContext(ctx, question, c.server)
	if err != nil {
		return "", err
	}

	for _, record := range answer.Answer {
		found, ok := record.(*dns.A)
		if !ok {
			continue
		}

		c.held[name] = heldAddress{
			address: found.A.String(),
			until:   c.now().Add(time.Duration(found.Hdr.Ttl) * time.Second),
		}

		return found.A.String(), nil
	}

	return "", fmt.Errorf(
		errNoAddress, name, dns.RcodeToString[answer.Rcode],
	)
}
