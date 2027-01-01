/*
©AngelaMos | 2026
authority.go

khaos's own certificate authority, which has one thing wrong at a time

Arm mints a chain once and serves it until the next change, because the CRL
names its serial number. It also closes idle connections and makes old session
tickets useless, so every client has to look at the new certificate.

Key exports:
  Authority, New, Config - The authority, and what some experiments change
  Arm, Disarm - Make one thing wrong, or everything right again
  Handshakes, CRLFetches, OCSPQueries - What clients did since the last change

Connects to:
  defect.go, mutual.go - make the chain and the client certificate
  server.go, routes.go - serve them, and count
  pkifault.go, tlstier.go - arm it, and create it for an experiment
*/

package pki

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

const (
	nameRoot        = "khaos chaos root"
	nameInter       = "khaos chaos intermediate"
	nameRogueRoot   = "khaos rogue root"
	nameRogueInter  = "khaos rogue intermediate"
	nameConstrained = "khaos constrained intermediate"
	nameEKULimited  = "khaos client-auth-only intermediate"
	nameNotACA      = "khaos issuer that is not a CA"
	nameDeepInter   = "khaos over-deep intermediate"
	nameUndelegated = "khaos undelegated responder"

	constrainedDomain = "constrained.khaos.invalid"

	foreignHost = "not-the-host-you-asked-for.khaos.invalid"

	caYears = 10

	errNoTrap   = "%w: nothing is armed, so there is no chain to serve"
	errArmTrap  = "%w: %v"
	errBuildFor = "%w: building a chain for %s: %v"
)

var (
	ErrNothingArmed = errors.New(
		"khaos's certificate authority has no fault armed",
	)

	ErrTrapNotObserved = errors.New(
		"khaos could not confirm its own certificate fault landed",
	)
)

type Config struct {
	Host string

	KeepSessions bool

	Unstapled bool

	Now func() time.Time
}

type contact struct {
	handshakes  atomic.Int64
	crlFetches  atomic.Int64
	ocspQueries atomic.Int64
}

type Authority struct {
	mu sync.RWMutex

	clock func() time.Time
	host  string

	root  *pair
	inter *pair

	rogueRoot  *pair
	rogueInter *pair

	trap  Trap
	armed *Chain

	clientID *pair
	mutual   bool

	swapped bool

	keepSessions bool
	ticketKey    [32]byte

	unstapled bool

	met       *contact
	metBefore *contact

	inert atomic.Bool

	listener  listenerState
	closeOnce sync.Once
	closed    chan struct{}
}

func New(cfg Config) (*Authority, error) {
	a := &Authority{
		clock:        cfg.Now,
		host:         cfg.Host,
		keepSessions: cfg.KeepSessions,
		unstapled:    cfg.Unstapled,
		ticketKey:    newTicketKey(),
		met:          &contact{},
		metBefore:    &contact{},
		closed:       make(chan struct{}),
	}

	if a.clock == nil {
		a.clock = time.Now
	}

	if a.host == "" {
		a.host = DefaultHost
	}

	if err := a.buildHierarchies(); err != nil {
		return nil, err
	}

	return a, nil
}

func (a *Authority) buildHierarchies() error {
	var err error

	if a.root, err = a.mintCA(nameRoot, nil); err != nil {
		return err
	}

	if a.inter, err = a.mintCA(nameInter, a.root); err != nil {
		return err
	}

	if a.rogueRoot, err = a.mintCA(nameRogueRoot, nil); err != nil {
		return err
	}

	a.rogueInter, err = a.mintCA(nameRogueInter, a.rogueRoot)

	return err
}

func (a *Authority) mintCA(
	name string,
	parent *pair,
	edits ...func(*x509.Certificate),
) (*pair, error) {
	now := a.clock()

	template, err := caTemplate(
		name, now.Add(-clockSlack), now.AddDate(caYears, 0, 0),
	)
	if err != nil {
		return nil, err
	}

	for _, edit := range edits {
		edit(template)
	}

	key, err := newKey(StrongBits)
	if err != nil {
		return nil, err
	}

	return issue(template, parent, key)
}

func (a *Authority) Host() string {
	return a.host
}

func (a *Authority) TrustedRoot() *x509.Certificate {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.swapped {
		return a.rogueRoot.cert
	}

	return a.root.cert
}

func (a *Authority) TrustedPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(a.TrustedRoot())

	return pool
}

func (a *Authority) Arm(trap Trap) error {
	if err := trap.Validate(); err != nil {
		return fmt.Errorf(errArmTrap, ErrInvalidTrap, err)
	}

	if a.inert.Load() {
		a.mu.Lock()
		defer a.mu.Unlock()

		a.trap = trap

		return nil
	}

	chain, err := a.build(trap)
	if err != nil {
		return err
	}

	identity, err := a.mintClientIdentity(trap, a.clock())
	if err != nil {
		return err
	}

	a.serve(trap, chain, identity)

	return nil
}

func (a *Authority) serve(trap Trap, chain *Chain, identity *pair) {
	a.mu.Lock()
	a.trap = trap
	a.armed = chain
	a.swapped = trap.Kind == CASwap
	a.clientID = identity
	a.mutual = trap.Kind == ClientCertExpired ||
		trap.Kind == ClientCertAbsent
	a.met, a.metBefore = &contact{}, a.met
	if !a.keepSessions {
		a.ticketKey = newTicketKey()
	}
	a.mu.Unlock()

	a.keepConnections(trap.Kind == "")
}

func newTicketKey() [32]byte {
	return sha256.Sum256([]byte(rand.Text()))
}

func (a *Authority) Disarm() error {
	honest, err := a.build(Trap{Kind: PassThrough, Host: a.host})
	if err != nil {
		return err
	}

	identity, err := a.mintClientIdentity(
		Trap{Kind: PassThrough},
		a.clock(),
	)
	if err != nil {
		return err
	}

	a.serve(Trap{}, honest, identity)

	return nil
}

func (a *Authority) Inert(on bool) {
	a.inert.Store(on)
}

func (a *Authority) Trap() Trap {
	a.mu.RLock()
	defer a.mu.RUnlock()

	return a.trap
}

func (a *Authority) Served() (*Chain, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.armed == nil {
		return nil, fmt.Errorf(errNoTrap, ErrNothingArmed)
	}

	return a.armed, nil
}

func (a *Authority) Handshakes() int64 {
	return a.contact().handshakes.Load()
}

func (a *Authority) CRLFetches() int64 {
	return a.contact().crlFetches.Load()
}

func (a *Authority) OCSPQueries() int64 {
	return a.contact().ocspQueries.Load()
}

func (a *Authority) CRLFetchesBefore() int64 {
	return a.contactBefore().crlFetches.Load()
}

func (a *Authority) OCSPQueriesBefore() int64 {
	return a.contactBefore().ocspQueries.Load()
}

func (a *Authority) contact() *contact {
	a.mu.RLock()
	defer a.mu.RUnlock()

	return a.met
}

func (a *Authority) contactBefore() *contact {
	a.mu.RLock()
	defer a.mu.RUnlock()

	return a.metBefore
}

func (a *Authority) Close() error {
	a.closeOnce.Do(func() { close(a.closed) })

	return a.shutdown()
}
