/*
©AngelaMos | 2026
resolver.go

The DNS server that answers wrongly for one name in its zone

Names outside the zone go to 127.0.0.11, where Docker answers in a container. The
server has to be on port 53, because Docker's --dns takes no port. Faults are
armed while it runs, because a new container could get another address, and the
target only knows the old one. The authoritative bit marks an error that a fault
asked for. khaos's own failures must not have it, or observe.go confirms them.

Key exports:
  Resolver, New, Config - The server, and what it needs to start
  Stats - What is armed and what was counted, as /state returns it
  ErrOutsideZone, ErrNoControl and others - Why a zone or a fault is refused

Connects to:
  control.go, records.go - its HTTP side, and the records in its answers
  trap.go - has the faults
  resolvercmd.go, resolver.go (khaos-range) - run it in a container
*/

package dnsrv

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	DefaultPort = 53

	DefaultUpstream = "127.0.0.11:53"

	ControlAddress = "198.51.100.53"

	forwardTimeout = 3 * time.Second

	udpNet = "udp"
	tcpNet = "tcp"

	bindAttempts = 8
)

const (
	errBindFailed   = "bind the chaos resolver on %s: %w"
	errUpstreamSet  = "%w: the resolver's upstream is %s, which is itself"
	errAlreadyUp    = "%w: this resolver is already serving"
	errNotUp        = "%w: this resolver is not serving"
	errEmptyZone    = "%w: a resolver with an empty zone has nothing it could fault"
	errZoneAddress  = "%w: %s: %w"
	errControlName  = "%w: %q is not in the zone, so a confirmation could never use it as a control"
	errFaultedHost  = "%w: %s is the confirmation control and cannot also be the faulted name"
	errOutsideZone  = "%w: %s is not a name this resolver is authoritative for (zone: %s)"
	errSameAddress  = "%w: %s already answers with %s, so rotating it there changes nothing and khaos would measure a rotation that never happened"
	errNoZoneTarget = "%w: this resolver was given no confirmation control name"
)

var ErrUpstreamLoop = errors.New(
	"a resolver whose upstream is itself would answer every query with itself",
)

var ErrAlreadyServing = errors.New("that resolver is already serving")

var ErrNotServing = errors.New("that resolver is not serving")

var ErrEmptyZone = errors.New("a chaos resolver needs a zone to be wrong about")

var ErrZoneAddress = errors.New(
	"a zone entry must map a name to an IPv4 address",
)

var ErrNoControl = errors.New(
	"a chaos resolver needs a control name its faults never touch",
)

var ErrControlIsHost = errors.New(
	"the confirmation control cannot be the name under fault",
)

var ErrSameAddress = errors.New(
	"a rotation to the address a name already answers with is not a rotation",
)

var ErrOutsideZone = errors.New(
	"this resolver is not authoritative for that name",
)

type Config struct {
	Listen string

	Upstream string

	Nonce string

	Zone map[string]string

	Control string
}

type Resolver struct {
	cfg  Config
	zone map[string]string

	mu      sync.Mutex
	trap    Trap
	rotated rotation
	servers []*dns.Server
	arrival map[string]int64
	queries map[string]int64
	faulted int64
	honest  int64
	forward int64
	errs    int64
	denied  int64

	control     *http.Server
	controlAddr string
	controls    int64
}

func New(cfg Config) (*Resolver, error) {
	if cfg.Listen == "" {
		cfg.Listen = fmt.Sprintf(":%d", DefaultPort)
	}
	if cfg.Upstream == "" {
		cfg.Upstream = DefaultUpstream
	}

	if sameAddr(cfg.Listen, cfg.Upstream) {
		return nil, fmt.Errorf(errUpstreamSet, ErrUpstreamLoop, cfg.Upstream)
	}

	if len(cfg.Zone) == 0 {
		return nil, fmt.Errorf(errEmptyZone, ErrEmptyZone)
	}

	zone := make(map[string]string, len(cfg.Zone))
	for _, name := range slices.Sorted(maps.Keys(cfg.Zone)) {
		address := cfg.Zone[name]
		if err := validAddress(address); err != nil {
			return nil, fmt.Errorf(errZoneAddress, ErrZoneAddress, name, err)
		}
		zone[dns.CanonicalName(name)] = address
	}

	if cfg.Control == "" {
		return nil, fmt.Errorf(errNoZoneTarget, ErrNoControl)
	}

	if _, ok := zone[dns.CanonicalName(cfg.Control)]; !ok {
		return nil, fmt.Errorf(errControlName, ErrNoControl, cfg.Control)
	}

	return &Resolver{
		cfg:     cfg,
		zone:    zone,
		arrival: map[string]int64{},
		queries: map[string]int64{},
	}, nil
}

func (r *Resolver) Zone() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.zone)
}

func (r *Resolver) Serve() error {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", r.handle)

	r.mu.Lock()
	if len(r.servers) > 0 {
		r.mu.Unlock()
		return fmt.Errorf(errAlreadyUp, ErrAlreadyServing)
	}
	r.mu.Unlock()

	conn, listener, err := bindBoth(r.cfg.Listen)
	if err != nil {
		return err
	}

	servers := []*dns.Server{
		{PacketConn: conn, Net: udpNet, Handler: mux},
		{Listener: listener, Net: tcpNet, Handler: mux},
	}

	r.mu.Lock()
	r.servers = servers
	r.mu.Unlock()

	ready := make(chan error, len(servers))
	for _, server := range servers {
		srv := server
		srv.NotifyStartedFunc = func() { ready <- nil }
		go func() {
			if err := srv.ActivateAndServe(); err != nil {
				ready <- fmt.Errorf(errBindFailed, srv.Net, err)
			}
		}()
	}

	var failures []error
	for range servers {
		if err := <-ready; err != nil {
			failures = append(failures, err)
		}
	}

	if len(failures) > 0 {
		_ = r.Shutdown()
		return errors.Join(failures...)
	}

	return nil
}

func bindBoth(listen string) (net.PacketConn, net.Listener, error) {
	tcpAddr, err := net.ResolveTCPAddr(tcpNet, listen)
	if err != nil {
		return nil, nil, fmt.Errorf(errBindFailed, tcpNet, err)
	}

	var last error

	for attempt := 0; attempt < bindAttempts; attempt++ {
		listener, err := net.ListenTCP(tcpNet, tcpAddr)
		if err != nil {
			return nil, nil, fmt.Errorf(errBindFailed, tcpNet, err)
		}

		conn, err := net.ListenPacket(udpNet, listener.Addr().String())
		if err == nil {
			return conn, listener, nil
		}

		_ = listener.Close()
		last = fmt.Errorf(errBindFailed, udpNet, err)

		if tcpAddr.Port != 0 {
			break
		}
	}

	return nil, nil, last
}

func (r *Resolver) Addr() string {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, srv := range r.servers {
		if srv.Net == udpNet && srv.PacketConn != nil {
			return srv.PacketConn.LocalAddr().String()
		}
	}

	return r.cfg.Listen
}

func (r *Resolver) Shutdown() error {
	r.mu.Lock()
	servers := r.servers
	r.servers = nil
	r.mu.Unlock()

	failures := []error{r.shutdownControl()}

	if len(servers) == 0 {
		failures = append(failures, fmt.Errorf(errNotUp, ErrNotServing))
	}

	for _, srv := range servers {
		if err := srv.Shutdown(); err != nil {
			failures = append(failures, err)
		}
	}

	return errors.Join(failures...)
}

func (r *Resolver) Arm(trap Trap) error {
	if err := trap.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if trap.Kind != PassThrough {
		if err := r.inZone(trap.Host); err != nil {
			return err
		}

		if dns.CanonicalName(trap.Host) == dns.CanonicalName(r.cfg.Control) {
			return fmt.Errorf(errFaultedHost, ErrControlIsHost, trap.Host)
		}
	}

	if trap.Kind == AddressRotated && !trap.Inert {
		if r.rotated.name != "" &&
			dns.CanonicalName(r.rotated.name) != dns.CanonicalName(trap.Host) {
			return fmt.Errorf(
				"restore the active rotation of %s before rotating %s",
				r.rotated.name, trap.Host,
			)
		}
		previous, err := r.rotate(trap.Host, trap.Address)
		if err != nil {
			return err
		}

		if r.rotated.name == "" {
			r.rotated = rotation{name: trap.Host, from: previous}
		}
	}

	r.trap = trap

	return nil
}

func (r *Resolver) inZone(host string) error {
	if _, ok := r.zone[dns.CanonicalName(host)]; ok {
		return nil
	}

	names := make([]string, 0, len(r.zone))
	for name := range r.zone {
		names = append(names, name)
	}

	return fmt.Errorf(
		errOutsideZone,
		ErrOutsideZone,
		host,
		joinWith(sorted(names), ", "),
	)
}

func (r *Resolver) Rotate(name, address string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rotate(name, address)
}

func (r *Resolver) rotate(name, address string) (string, error) {
	if err := validAddress(address); err != nil {
		return "", err
	}

	canonical := dns.CanonicalName(name)

	previous, ok := r.zone[canonical]
	if !ok {
		names := make([]string, 0, len(r.zone))
		for zoneName := range r.zone {
			names = append(names, zoneName)
		}

		return "", fmt.Errorf(
			errOutsideZone,
			ErrOutsideZone,
			name,
			joinWith(sorted(names), ", "),
		)
	}

	if previous == address {
		return "", fmt.Errorf(errSameAddress, ErrSameAddress, name, address)
	}

	r.zone[canonical] = address

	return previous, nil
}

func (r *Resolver) Disarm() {
	r.mu.Lock()
	defer r.mu.Unlock()
	moved := r.rotated
	r.rotated = rotation{}
	r.trap = Trap{}

	if moved.name == "" {
		return
	}

	r.zone[dns.CanonicalName(moved.name)] = moved.from
}

type rotation struct {
	name string
	from string
}

func (r *Resolver) Arrivals(from string) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.arrival[from]
}

type Stats struct {
	Armed    Kind             `json:"armed"`
	Host     string           `json:"host"`
	Inert    bool             `json:"inert"`
	Faulted  int64            `json:"faulted"`
	Honest   int64            `json:"honest"`
	Forward  int64            `json:"forwarded"`
	Errors   int64            `json:"forward_errors"`
	Control  int64            `json:"control_requests"`
	Denied   int64            `json:"control_denied"`
	Arrivals map[string]int64 `json:"arrivals"`

	Zone map[string]string `json:"zone"`

	Rotated string `json:"rotated,omitempty"`

	HonestTTL uint32 `json:"honest_ttl,omitempty"`

	Queries map[string]int64 `json:"queries"`
}

func (r *Resolver) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()

	return Stats{
		Armed:     r.trap.Kind,
		Host:      r.trap.Host,
		Inert:     r.trap.Inert,
		HonestTTL: r.trap.HonestTTL,
		Faulted:   r.faulted,
		Honest:    r.honest,
		Forward:   r.forward,
		Errors:    r.errs,
		Control:   r.controls,
		Denied:    r.denied,
		Arrivals:  maps.Clone(r.arrival),
		Queries:   maps.Clone(r.queries),
		Zone:      maps.Clone(r.zone),
	}
}

func (r *Resolver) handle(w dns.ResponseWriter, req *dns.Msg) {
	if req == nil || len(req.Question) == 0 {
		return
	}

	question := req.Question[0]

	r.record(sourceAddr(w.RemoteAddr()))

	honest, trap, authoritative := r.answerState(question.Name)
	if !authoritative {
		r.reply(w, req, r.forwardQuery(req, w))
		return
	}

	if question.Qtype == dns.TypeA {
		r.recordQuery(sourceAddr(w.RemoteAddr()), honest.Host)
	}

	if !r.applies(trap, honest.Host) {
		r.countHonest()
		r.reply(w, req, r.synthesize(req, question, honest, addressAnswer))
		return
	}

	r.countFaulted()
	r.reply(w, req, r.serveFault(trap, req, question, honest, w))
}

func (r *Resolver) answerState(name string) (Trap, Trap, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	zoneName, found := r.lookup(name)
	honest := Trap{Host: zoneName, Address: r.zone[zoneName]}
	if dns.CanonicalName(r.trap.Host) == zoneName {
		honest.HonestTTL = r.trap.HonestTTL
	}

	return honest, r.trap, found
}

func (r *Resolver) lookup(name string) (string, bool) {
	asked := dns.CanonicalName(name)

	if _, ok := r.zone[asked]; ok {
		return asked, true
	}

	for entry := range r.zone {
		if strings.HasPrefix(asked, strings.TrimSuffix(entry, ".")+".") {
			return entry, true
		}
	}

	return "", false
}

func (r *Resolver) applies(trap Trap, zoneName string) bool {
	if trap.Kind == PassThrough || trap.Inert || trap.Host == "" {
		return false
	}

	return dns.CanonicalName(trap.Host) == zoneName
}

func (r *Resolver) serveFault(
	trap Trap,
	req *dns.Msg,
	question dns.Question,
	honest Trap,
	w dns.ResponseWriter,
) *dns.Msg {
	switch trap.Kind {
	case NXDomain:
		return authoritativeRcode(req, dns.RcodeNameError)

	case ServFail:
		return authoritativeRcode(req, dns.RcodeServerFailure)

	case WrongAddress:
		return r.synthesize(req, question, Trap{
			Host:    honest.Host,
			Address: trap.address(),
		}, addressAnswer)

	case CNAMEChain:
		return r.synthesize(req, question, Trap{
			Host:    honest.Host,
			Address: trap.address(),
		}, chainAnswer)

	case AddressRotated:
		return r.synthesize(req, question, honest, addressAnswer)

	case CNAMELoop:
		return r.synthesize(req, question, honest, loopAnswer)

	case SlowResponse:
		time.Sleep(trap.delay())
		return r.synthesize(req, question, honest, addressAnswer)

	case Truncation:
		reply := r.synthesize(req, question, honest, addressAnswer)
		if protoOf(w) == udpNet {
			reply.Truncated = true
			reply.Answer = nil
		}
		return reply

	case TruncationNoTCP:
		reply := r.synthesize(req, question, honest, addressAnswer)
		reply.Truncated = true
		reply.Answer = nil
		return reply

	case TTLZero, TTLLong:
		return rettl(
			r.synthesize(req, question, honest, addressAnswer),
			trap.ttl(),
		)

	case Refused, Timeout, PassThrough:
		return new(dns.Msg).SetRcode(req, dns.RcodeServerFailure)

	default:
		return new(dns.Msg).SetRcode(req, dns.RcodeServerFailure)
	}
}

func authoritativeRcode(req *dns.Msg, rcode int) *dns.Msg {
	reply := new(dns.Msg).SetRcode(req, rcode)
	reply.Authoritative = true

	return reply
}

func (r *Resolver) synthesize(
	req *dns.Msg,
	question dns.Question,
	trap Trap,
	build func(dns.Question, Trap) ([]dns.RR, error),
) *dns.Msg {
	reply := new(dns.Msg)
	reply.SetReply(req)
	reply.Authoritative = true

	records, err := build(question, trap)
	if err != nil {
		r.countError()
		return new(dns.Msg).SetRcode(req, dns.RcodeServerFailure)
	}

	reply.Answer = records

	return reply
}

func (r *Resolver) reply(w dns.ResponseWriter, req, msg *dns.Msg) {
	if msg == nil {
		msg = new(dns.Msg).SetRcode(req, dns.RcodeServerFailure)
	}

	if err := w.WriteMsg(msg); err != nil {
		r.countError()
	}
}

func (r *Resolver) forwardQuery(req *dns.Msg, w dns.ResponseWriter) *dns.Msg {
	client := &dns.Client{Net: protoOf(w), Timeout: forwardTimeout}

	resp, _, err := client.Exchange(req.Copy(), r.cfg.Upstream)
	if err != nil || resp == nil {
		r.countError()
		return new(dns.Msg).SetRcode(req, dns.RcodeServerFailure)
	}

	r.countForward()
	resp.Id = req.Id

	return resp
}

func (r *Resolver) record(source string) {
	r.mu.Lock()
	r.arrival[source]++
	r.mu.Unlock()
}

func (r *Resolver) recordQuery(source, zoneName string) {
	r.mu.Lock()
	r.queries[QueryKey(source, zoneName)]++
	r.mu.Unlock()
}

func QueryKey(source, zoneName string) string {
	return source + " " + dns.CanonicalName(zoneName)
}

func (r *Resolver) Queries(source, zoneName string) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.queries[QueryKey(source, zoneName)]
}

func (r *Resolver) countFaulted() {
	r.mu.Lock()
	r.faulted++
	r.mu.Unlock()
}

func (r *Resolver) countHonest() {
	r.mu.Lock()
	r.honest++
	r.mu.Unlock()
}

func (r *Resolver) countForward() {
	r.mu.Lock()
	r.forward++
	r.mu.Unlock()
}

func (r *Resolver) countError() {
	r.mu.Lock()
	r.errs++
	r.mu.Unlock()
}

func protoOf(w dns.ResponseWriter) string {
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		return tcpNet
	}
	return udpNet
}

func sourceAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}

	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}

	return host
}

func sameAddr(listen, upstream string) bool {
	lh, lp, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}

	uh, up, err := net.SplitHostPort(upstream)
	if err != nil {
		return false
	}

	if lp != up {
		return false
	}

	return lh != "" && lh == uh
}

func joinWith(parts []string, sep string) string {
	return strings.Join(parts, sep)
}
