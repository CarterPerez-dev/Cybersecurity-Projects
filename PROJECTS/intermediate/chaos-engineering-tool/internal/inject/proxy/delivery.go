// ©AngelaMos | 2026
// delivery.go

package proxy

import (
	"fmt"
	"net"
)

func (p *Proxy) WatchSources(addresses []string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(addresses) == 0 {
		return fmt.Errorf(
			"the proxy has no target network addresses to observe",
		)
	}
	for _, address := range addresses {
		ip := net.ParseIP(address)
		if ip == nil {
			return fmt.Errorf("invalid target address %q", address)
		}
		p.sources[ip.String()] = 0
		p.faultSources[ip.String()] = 0
	}
	return nil
}

func (p *Proxy) countSource(address net.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	tally(p.sources, address)
	if p.state.Load().fault.Kind != PassThrough {
		tally(p.faultSources, address)
	}
}

func (p *Proxy) countUse(address net.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	tally(p.sources, address)
}

func tally(sources map[string]int64, address net.Addr) {
	peer, ok := address.(*net.TCPAddr)
	if !ok {
		return
	}
	if _, watched := sources[peer.IP.String()]; watched {
		sources[peer.IP.String()]++
	}
}

type counted struct {
	net.Conn

	by *Proxy
}

func (c counted) Read(buffer []byte) (int, error) {
	read, err := c.Conn.Read(buffer)
	if read > 0 {
		c.by.countUse(c.RemoteAddr())
	}

	return read, err
}

func (p *Proxy) TargetUses() (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var total int64
	for _, count := range p.sources {
		total += count
	}
	return total, nil
}

func (p *Proxy) FaultConnections() (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var total int64
	for _, count := range p.faultSources {
		total += count
	}
	return total, nil
}
