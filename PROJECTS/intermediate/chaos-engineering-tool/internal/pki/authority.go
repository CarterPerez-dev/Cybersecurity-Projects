// ©AngelaMos | 2026
// authority.go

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
	// ErrNothingArmed is a request for the served chain while behaving correctly.
	ErrNothingArmed = errors.New(
		"khaos's certificate authority has no fault armed",
	)

	// ErrTrapNotObserved aborts the run: a measurement under a fault that may
	// not have landed is no evidence.
	ErrTrapNotObserved = errors.New(
		"khaos could not confirm its own certificate fault landed",
	)
)

type Config struct {
	Host string

	// KeepSessions lets a TLS session outlive an arming. A resumed session is
	// never shown the certificate again, so this is for the one experiment that
	// asks what happens then.
	KeepSessions bool

	// Unstapled serves the honest certificate without an OCSP staple. khaos
	// counts who asks its responder and cannot see who reads a staple, so with
	// one a client that checks looks the same as one that does not.
	Unstapled bool

	Now func() time.Time
}

// contact is what the TARGET did with the chain being served, so it starts
// again at zero with every arming. khaos's own probes are left out of it.
type contact struct {
	handshakes  atomic.Int64
	crlFetches  atomic.Int64
	ocspQueries atomic.Int64
}

// Authority is a CA deliberately willing to be wrong, one named way at a time.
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

	// BUILT state: UntrustedCA and CASwap build the identical chain.
	swapped bool

	// A session ticket is good for as long as the key it was sealed with.
	keepSessions bool
	ticketKey    [32]byte

	unstapled bool

	met       *contact
	metBefore *contact

	// The only way to hand the confirmation oracle an input it MUST reject.
	inert atomic.Bool

	listener  listenerState
	closeOnce sync.Once
	closed    chan struct{}
}

// New builds the two hierarchies a target can trust. An issuer that one trap is
// about is minted when that trap is armed, like the leaf below it, and the
// leaf's key is why Trap.Validate refuses a size crypto/rsa would reject.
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

// TrustedRoot is the anchor the TARGET holds, and CASwap is what moves it.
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

// Arm applies a trap and mints the chain HERE rather than per handshake, so a
// leaf is not re-minted with a new serial while revocation names the old one.
func (a *Authority) Arm(trap Trap) error {
	if err := trap.Validate(); err != nil {
		return fmt.Errorf(errArmTrap, ErrInvalidTrap, err)
	}

	// An inert authority RECORDS the trap and builds nothing, so the oracle
	// still reaches its observable.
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

// serve swaps in a chain and makes everybody handshake again. A connection that
// is kept open and a session that is resumed never ask for the certificate, so
// a target on either would be judged by one it was not shown.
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

// Disarm re-mints an honest chain, so recovery is measured through a working
// authority.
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

// Handshakes, CRLFetches and OCSPQueries are the target's own, counted from the
// last time the served chain changed.
func (a *Authority) Handshakes() int64 {
	return a.contact().handshakes.Load()
}

func (a *Authority) CRLFetches() int64 {
	return a.contact().crlFetches.Load()
}

func (a *Authority) OCSPQueries() int64 {
	return a.contact().ocspQueries.Load()
}

// CRLFetchesBefore and OCSPQueriesBefore are the same counts for the chain that
// was served before this one.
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
