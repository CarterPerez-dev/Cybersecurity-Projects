/*
©AngelaMos | 2026
server.go

The two listeners of the authority: HTTP for revocation, TLS for the dependency

Revocation has a listener of its own, because a client has to be able to ask
about a certificate that is broken. SetBase has to come before Listen. The first
of the two that is called decides which URL the certificates name, and a target
often cannot use the address that khaos listens on.

Key exports:
  Listen, ListenTLS - Open the listeners, unless others could reach them
  SetBase, Base - The URL in the certificates, for questions about them
  Addr, TLSAddr - Where they listen

Connects to:
  bindguard.go - refuses an address that others can reach
  authority.go, routes.go - have the chain, and the handlers
  tlstier.go - sets the base
  experiment.go (cli) - opens both listeners
*/

package pki

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/bindguard"
)

const (
	network     = "tcp"
	schemeHTTP  = "http://"
	mimePKIX    = "application/pkix-crl"
	mimeOCSP    = "application/ocsp-response"
	mimeDER     = "application/pkix-cert"
	headerType  = "Content-Type"
	healthBody  = "ok"
	maxOCSPBody = 64 << 10

	SubjectRevocation = "a certificate authority's revocation endpoint"
	SubjectDependency = "a dependency khaos presents deliberately broken certificates on"

	errNoListener = "%w: the authority is not listening, so %s cannot be reached"
	errBindFailed = "%w: binding %q: %v"
	errAlreadyUp  = "%w: the authority is already listening on %s"
)

var ErrListener = errors.New("khaos's certificate authority listener")

type listenerState struct {
	mu sync.Mutex

	revocation net.Listener
	revSrv     *http.Server

	dependency net.Listener
	depSrv     *http.Server

	base string
	wg   sync.WaitGroup
}

func (a *Authority) Base() string {
	a.listener.mu.Lock()
	defer a.listener.mu.Unlock()

	return a.listener.base
}

func (a *Authority) SetBase(base string) {
	a.listener.mu.Lock()
	defer a.listener.mu.Unlock()

	if a.listener.base == "" {
		a.listener.base = base
	}
}

func (a *Authority) Listen(addr string) error {
	if err := bindguard.Check(addr, SubjectRevocation); err != nil {
		return err
	}

	a.listener.mu.Lock()
	defer a.listener.mu.Unlock()

	if a.listener.revocation != nil {
		return fmt.Errorf(
			errAlreadyUp,
			ErrListener,
			a.listener.revocation.Addr(),
		)
	}

	listener, err := net.Listen(network, addr)
	if err != nil {
		return fmt.Errorf(errBindFailed, ErrListener, addr, err)
	}

	server := &http.Server{
		Handler:           a.routes(),
		ReadHeaderTimeout: readHeaderTimeout,
	}

	a.listener.revocation = listener
	a.listener.revSrv = server

	if a.listener.base == "" {
		a.listener.base = schemeHTTP + listener.Addr().String()
	}

	a.listener.wg.Add(1)

	go func() {
		defer a.listener.wg.Done()
		_ = server.Serve(listener)
	}()

	return nil
}

func (a *Authority) ListenTLS(addr string) error {
	if err := bindguard.Check(addr, SubjectDependency); err != nil {
		return err
	}

	a.listener.mu.Lock()
	defer a.listener.mu.Unlock()

	if a.listener.dependency != nil {
		return fmt.Errorf(
			errAlreadyUp,
			ErrListener,
			a.listener.dependency.Addr(),
		)
	}

	listener, err := net.Listen(network, addr)
	if err != nil {
		return fmt.Errorf(errBindFailed, ErrListener, addr, err)
	}

	server := &http.Server{
		Handler:           a.dependencyRoutes(),
		ReadHeaderTimeout: readHeaderTimeout,
		TLSConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			GetConfigForClient: a.configForClient,
		},

		ErrorLog: log.New(io.Discard, "", 0),
	}

	a.listener.dependency = listener
	a.listener.depSrv = server

	a.listener.wg.Add(1)

	go func() {
		defer a.listener.wg.Done()
		_ = server.ServeTLS(listener, "", "")
	}()

	return nil
}

func (a *Authority) configForClient(
	*tls.ClientHelloInfo,
) (*tls.Config, error) {
	a.mu.RLock()
	chain, mutual, ticketKey, met := a.armed, a.mutual, a.ticketKey, a.met
	a.mu.RUnlock()

	if chain == nil {
		honest, err := a.build(Trap{Kind: PassThrough, Host: a.host})
		if err != nil {
			return nil, err
		}

		chain = honest
	}

	met.handshakes.Add(1)

	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{chain.TLS()},
	}
	cfg.SetSessionTicketKeys([][32]byte{ticketKey})

	if mutual {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = a.issuingPool()
	}

	return cfg, nil
}

func (a *Authority) keepConnections(keep bool) {
	a.listener.mu.Lock()
	defer a.listener.mu.Unlock()

	if a.listener.depSrv != nil {
		a.listener.depSrv.SetKeepAlivesEnabled(keep)
	}
}

func (a *Authority) issuingPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(a.inter.cert)
	pool.AddCert(a.root.cert)

	return pool
}

func (a *Authority) Addr() (string, error) {
	a.listener.mu.Lock()
	defer a.listener.mu.Unlock()

	if a.listener.revocation == nil {
		return "", fmt.Errorf(errNoListener, ErrListener, "revocation")
	}

	return a.listener.revocation.Addr().String(), nil
}

func (a *Authority) TLSAddr() (string, error) {
	a.listener.mu.Lock()
	defer a.listener.mu.Unlock()

	if a.listener.dependency == nil {
		return "", fmt.Errorf(errNoListener, ErrListener, "the dependency")
	}

	return a.listener.dependency.Addr().String(), nil
}

func (a *Authority) shutdown() error {
	a.listener.mu.Lock()

	servers := []*http.Server{a.listener.revSrv, a.listener.depSrv}
	a.listener.revSrv = nil
	a.listener.depSrv = nil
	a.listener.revocation = nil
	a.listener.dependency = nil

	a.listener.mu.Unlock()

	var failures []error

	for _, server := range servers {
		if server == nil {
			continue
		}

		if err := server.Close(); err != nil {
			failures = append(failures, err)
		}
	}

	a.listener.wg.Wait()

	return errors.Join(failures...)
}

const readHeaderTimeout = 10 * time.Second
