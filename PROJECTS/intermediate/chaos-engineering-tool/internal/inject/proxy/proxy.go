/*
©AngelaMos | 2026
proxy.go

A TCP proxy in front of a dependency, which breaks the connection on demand

Arm and Disarm drop every open connection, so a target that keeps one meets the
fault too. A reset first waits up to 250 ms for the request. Linux reports it
only once, to the next call of the target, and that has to be the read and not
the write. To confirm a cut answer or a slow close, a probe has to bring back
more than --bytes (16 by default), and the dependency has to close after that.
Redis 7.4 and 8 answer ProbeRESP with 38 bytes, and ProbeHTTP with none.

Key exports:
  Proxy, Open - The proxy, with Arm(), Disarm() and Close()
  ProbeHTTP, ProbeRESP - What khaos says to a dependency to confirm a fault

Connects to:
  fault.go, observe.go (proxy), delivery.go - faults, confirmation and counters
  bindguard.go - refuses an address that other machines could reach
  network.go - chooses the probe from --proxy-probe
  proxyfault.go, experiment.go (cli) - arm the proxy, and open and close it
*/

package proxy

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/bindguard"
)

const (
	dialTimeout = 5 * time.Second

	hangCeiling = 10 * time.Minute

	noLinger   = 0
	network    = "tcp"
	copyBuffer = 32 * 1024

	drainWindow = 250 * time.Millisecond

	settleWindow = 250 * time.Millisecond

	SubjectProxy = "a fault proxy in front of a dependency under test"

	ProbeHTTP = "GET / HTTP/1.1\r\nHost: khaos.confirm\r\nConnection: close\r\n\r\n"
	ProbeRESP = "*2\r\n$4\r\nPING\r\n$26\r\nkhaos is testing this path\r\n*1\r\n$4\r\nQUIT\r\n"

	observedHang      = "the dependency answers khaos directly but never through its proxy"
	observedReset     = "the dependency answers khaos directly but resets through its proxy"
	observedEOF       = "the dependency answers khaos directly but closes without answering through its proxy"
	observedLatency   = "the first byte arrives %s later through khaos's proxy than directly"
	observedPartial   = "%d bytes arrive through khaos's proxy where the dependency answers %d directly"
	observedSlowClose = "the close arrives %s after the last byte, which it does not do directly"
	errWrongArmed     = "%w: the proxy holds %q but %q was expected"
)

var ErrClosed = errors.New("the fault proxy is closed")

var ErrUnsafeBind = bindguard.ErrUnsafeBind

type armed struct {
	fault      Fault
	generation uint64
}

type Proxy struct {
	upstream string
	listener net.Listener
	state    atomic.Pointer[armed]

	probe string

	mu           sync.Mutex
	held         map[net.Conn]struct{}
	sources      map[string]int64
	faultSources map[string]int64

	inert atomic.Bool

	wg     sync.WaitGroup
	closed chan struct{}
	once   sync.Once

	accepted atomic.Int64
	severed  atomic.Int64
	relayed  atomic.Int64
	probes   atomic.Int64
}

func Open(listenAddr, upstream, probe string) (*Proxy, error) {
	if err := bindguard.Check(listenAddr, SubjectProxy); err != nil {
		return nil, err
	}

	listener, err := net.Listen(network, listenAddr)
	if err != nil {
		return nil, err
	}

	if probe == "" {
		probe = ProbeHTTP
	}

	p := &Proxy{
		upstream:     upstream,
		listener:     listener,
		probe:        probe,
		held:         map[net.Conn]struct{}{},
		closed:       make(chan struct{}),
		sources:      map[string]int64{},
		faultSources: map[string]int64{},
	}

	p.state.Store(&armed{fault: Fault{Kind: PassThrough}})

	p.wg.Add(1)
	go p.serve()

	return p, nil
}

func (p *Proxy) Addr() string { return p.listener.Addr().String() }

func (p *Proxy) Upstream() string { return p.upstream }

func (p *Proxy) Fault() Fault { return p.state.Load().fault }

func (p *Proxy) Arm(fault Fault) error {
	if err := fault.Validate(); err != nil {
		return err
	}

	select {
	case <-p.closed:
		return ErrClosed
	default:
	}

	p.swap(fault)

	return nil
}

func (p *Proxy) Disarm() {
	p.swap(Fault{Kind: PassThrough})
}

func (p *Proxy) swap(fault Fault) {
	p.mu.Lock()

	previous := p.state.Load()
	p.state.Store(&armed{fault: fault, generation: previous.generation + 1})
	for address := range p.faultSources {
		p.faultSources[address] = 0
	}

	conns := make([]net.Conn, 0, len(p.held))
	for conn := range p.held {
		conns = append(conns, conn)
	}
	p.held = map[net.Conn]struct{}{}

	p.mu.Unlock()

	for _, conn := range conns {
		_ = conn.Close()
	}
}

type Counts struct {
	Accepted int64
	Severed  int64
	Relayed  int64
	Probes   int64
}

func (p *Proxy) Counts() Counts {
	return Counts{
		Accepted: p.accepted.Load(),
		Severed:  p.severed.Load(),
		Relayed:  p.relayed.Load(),
		Probes:   p.probes.Load(),
	}
}

func (p *Proxy) Close() error {
	var err error

	p.once.Do(func() {
		close(p.closed)
		err = p.listener.Close()
		p.swap(Fault{Kind: PassThrough})
	})

	p.wg.Wait()

	return err
}

func (p *Proxy) serve() {
	defer p.wg.Done()

	for {
		conn, err := p.listener.Accept()
		if err != nil {
			select {
			case <-p.closed:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(drainWindow)
			continue
		}

		p.accepted.Add(1)
		p.countSource(conn.RemoteAddr())
		p.wg.Add(1)

		go func() {
			defer p.wg.Done()
			p.handle(conn)
		}()
	}
}

func (p *Proxy) handle(client net.Conn) {
	defer func() { _ = client.Close() }()

	for {
		select {
		case <-p.closed:
			return
		default:
		}

		state := p.state.Load()

		if p.inert.Load() {
			if p.forward(client, Fault{Kind: PassThrough}, state.generation) {
				return
			}
			continue
		}

		if state.fault.Severs() {
			if p.sever(client, state.fault, state.generation) {
				return
			}
			continue
		}

		if p.forward(client, state.fault, state.generation) {
			return
		}
	}
}

func (p *Proxy) sever(client net.Conn, fault Fault, generation uint64) bool {
	switch fault.Kind {
	case Reset:
		settle(client)

		if tcp, ok := client.(*net.TCPConn); ok {
			_ = tcp.SetLinger(noLinger)
		}
		_ = client.Close()
		p.severed.Add(1)
		return true
	case EOF:
		return p.eof(client, generation)
	default:
		return p.hold(client, generation)
	}
}

func settle(client net.Conn) {
	if err := client.SetReadDeadline(
		time.Now().Add(settleWindow),
	); err != nil {
		return
	}

	buffer := make([]byte, copyBuffer)
	_, _ = client.Read(buffer)
}

func (p *Proxy) eof(client net.Conn, generation uint64) bool {
	if !p.track(generation, client) {
		return false
	}
	defer p.untrack(client)
	p.severed.Add(1)
	if tcp, ok := client.(*net.TCPConn); ok {
		if err := tcp.CloseWrite(); err != nil {
			return true
		}
	}
	if err := client.SetReadDeadline(time.Now().Add(hangCeiling)); err == nil {
		_, _ = io.Copy(io.Discard, client)
	}
	return true
}

func (p *Proxy) hold(client net.Conn, generation uint64) bool {
	if !p.track(generation, client) {
		return false
	}
	defer p.untrack(client)

	p.severed.Add(1)

	timer := time.NewTimer(hangCeiling)
	defer timer.Stop()

	gone := make(chan struct{})

	go func() {
		defer close(gone)
		_, _ = io.Copy(io.Discard, client)
	}()

	select {
	case <-gone:
	case <-timer.C:
	case <-p.closed:
	}

	return true
}

func (p *Proxy) forward(client net.Conn, fault Fault, generation uint64) bool {
	upstream, err := net.DialTimeout(network, p.upstream, dialTimeout)
	if err != nil {
		if tcp, ok := client.(*net.TCPConn); ok {
			_ = tcp.SetLinger(noLinger)
		}
		return true
	}
	defer func() { _ = upstream.Close() }()

	if !p.track(generation, client, upstream) {
		return false
	}
	defer p.untrack(client, upstream)

	chunkDelay := time.Duration(0)
	if fault.Kind == Latency {
		chunkDelay = fault.Delay
	}

	var relay sync.WaitGroup
	relay.Add(2)

	go func() {
		defer relay.Done()
		p.pump(upstream, counted{client, p}, chunkDelay, 0, true)
	}()

	go func() {
		defer relay.Done()

		p.pump(client, upstream, chunkDelay, limitFor(fault), false)

		if fault.Kind == SlowClose {
			select {
			case <-time.After(fault.Delay):
			case <-p.closed:
			}
		}

		if tcp, ok := client.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()

	relay.Wait()

	return true
}

func (p *Proxy) pump(
	dst, src net.Conn,
	delay time.Duration,
	limit int,
	halfClose bool,
) {
	if halfClose {
		defer func() {
			if tcp, ok := dst.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
		}()
	}

	var reader io.Reader = src
	if limit > 0 {
		reader = io.LimitReader(src, int64(limit))
	}

	if delay <= 0 {
		written, _ := io.Copy(dst, reader)
		if written > 0 {
			p.relayed.Add(1)
		}
		return
	}

	buffer := make([]byte, copyBuffer)

	for {
		read, err := reader.Read(buffer)
		if read > 0 {
			select {
			case <-time.After(delay):
			case <-p.closed:
				return
			}
			if _, writeErr := dst.Write(buffer[:read]); writeErr != nil {
				return
			}
			p.relayed.Add(1)
		}
		if err != nil {
			return
		}
	}
}

func limitFor(fault Fault) int {
	if fault.Kind == Partial {
		return fault.Bytes
	}
	return 0
}

func (p *Proxy) track(generation uint64, conns ...net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	select {
	case <-p.closed:
		return false
	default:
	}

	if p.state.Load().generation != generation {
		return false
	}

	for _, conn := range conns {
		p.held[conn] = struct{}{}
	}

	return true
}

func (p *Proxy) untrack(conns ...net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()

	for _, conn := range conns {
		delete(p.held, conn)
	}
}
