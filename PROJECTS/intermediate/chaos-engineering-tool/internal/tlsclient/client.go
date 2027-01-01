/*
©AngelaMos | 2026
client.go

A TLS client that checks what Go leaves out, and can skip a check on purpose

Go checks the chain, the name and the dates. The key size, the lifetime, the key
usage and the revocation are checked here. The client also waits for one byte of
an answer. Under TLS 1.3 it only learns then that the server did not accept the
client certificate, and a connection that just closes counts as a refusal too.
All connections have to share the cache in Sessions, or none is ever resumed.
MaximumLifetimeDays is a limit of the CA/Browser Forum, 100 from 2027-03-15 on.

Key exports:
  Client, New, Config - The client, and what it trusts and presents
  Decide, Decision - Whether it accepts a server, and if it asked OCSP and CRL
  MinimumModulusBits, MaximumLifetimeDays - The limits for a key and a lifetime

Connects to:
  mode.go, revocation.go - what a mode leaves out, and the revocation checks
  tlsgateway.go - connects to its service with it
  catalog.go (pki) - has the same lifetime limit, as LifetimeCapDays
*/

package tlsclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

const (
	network = "tcp"

	MinimumModulusBits = 2048

	MaximumLifetimeDays = 200

	DefaultTimeout = 5 * time.Second

	probeRequest = "GET / HTTP/1.1\r\nHost: khaos.probe\r\nConnection: close\r\n\r\n"
)

const (
	reasonAccepted   = ""
	reasonHandshake  = "the handshake failed: "
	reasonNoChain    = "the server presented no certificate"
	reasonWeakKey    = "the leaf's key is below the configured floor"
	reasonLongLife   = "the leaf's lifetime exceeds the configured maximum"
	reasonRevoked    = "the certificate is revoked"
	reasonNoAnswer   = "no usable revocation answer was obtained"
	reasonStaleCRL   = "the CRL's freshness window has closed"
	reasonStaleOCSP  = "the OCSP response's freshness window has closed"
	reasonBadCRLSig  = "the CRL is not signed by the certificate's issuer"
	reasonOCSPStatus = "the responder did not say the certificate is good"
	reasonBadStaple  = "the stapled response is not a usable OCSP response"

	reasonNoSigningUse = "the leaf's KeyUsage does not permit digital signatures"
)

type Config struct {
	Mode Mode

	Host string

	Roots *x509.CertPool

	Timeout time.Duration

	Now func() time.Time

	Identity *tls.Certificate

	Sessions tls.ClientSessionCache
}

type Client struct {
	mode    Mode
	host    string
	roots   *x509.CertPool
	timeout time.Duration
	clock   func() time.Time

	identity *tls.Certificate
	sessions tls.ClientSessionCache

	http *http.Client
}

func New(cfg Config) *Client {
	c := &Client{
		mode:     cfg.Mode,
		host:     cfg.Host,
		roots:    cfg.Roots,
		timeout:  cfg.Timeout,
		clock:    cfg.Now,
		identity: cfg.Identity,
		sessions: cfg.Sessions,
	}

	if c.mode == "" {
		c.mode = Correct
	}

	if c.timeout <= 0 {
		c.timeout = DefaultTimeout
	}

	if c.clock == nil {
		c.clock = time.Now
	}

	c.http = &http.Client{Timeout: c.timeout}

	return c
}

func (c *Client) Mode() Mode {
	return c.mode
}

type Decision struct {
	Accepted bool

	Reason string

	AskedCRL  bool
	AskedOCSP bool

	Resumed bool
}

func (c *Client) Decide(
	ctx context.Context,
	addr string,
) Decision {
	state, err := c.handshake(ctx, addr)
	if err != nil {
		return Decision{Reason: reasonHandshake + err.Error()}
	}

	if c.mode == PolicyInPeerCallback {
		return Decision{Accepted: true, Resumed: state.DidResume}
	}

	return c.judge(ctx, state)
}

func (c *Client) judge(
	ctx context.Context,
	state tls.ConnectionState,
) Decision {
	if len(state.PeerCertificates) == 0 {
		return Decision{Reason: reasonNoChain}
	}

	leaf := state.PeerCertificates[0]
	issuer := c.issuerOf(state)

	if reason, ok := c.policy(leaf); !ok {
		return Decision{Reason: reason}
	}

	return c.revocation(ctx, leaf, issuer, state)
}

func (c *Client) judgeInCallback(
	_ [][]byte,
	chains [][]*x509.Certificate,
) error {
	decision := c.judge(context.Background(), tls.ConnectionState{
		PeerCertificates: chains[0],
		VerifiedChains:   chains,
	})
	if !decision.Accepted {
		return errors.New(decision.Reason)
	}

	return nil
}

func (c *Client) handshake(
	ctx context.Context,
	addr string,
) (tls.ConnectionState, error) {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: c.timeout},
		Config:    c.tlsConfig(),
	}

	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}

	defer func() { _ = conn.Close() }()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return tls.ConnectionState{}, errors.New("not a TLS connection")
	}

	state := tlsConn.ConnectionState()

	if c.mode.reads() {
		if err := readOnce(tlsConn, c.timeout); err != nil {
			return tls.ConnectionState{}, err
		}
	}

	return state, nil
}

func readOnce(conn *tls.Conn, timeout time.Duration) error {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}

	if _, err := io.WriteString(conn, probeRequest); err != nil {
		return err
	}

	buffer := make([]byte, 1)

	if _, err := conn.Read(buffer); err != nil {
		return err
	}

	return nil
}

func (c *Client) tlsConfig() *tls.Config {
	cfg := &tls.Config{
		ServerName: c.host,
		RootCAs:    c.roots,
		MinVersion: tls.VersionTLS12,
	}

	if c.identity != nil {
		cfg.Certificates = []tls.Certificate{*c.identity}
	}

	if c.mode.resumes() && c.sessions != nil {
		cfg.ClientSessionCache = c.sessions
	}

	if !c.mode.checksChain() {
		cfg.InsecureSkipVerify = true

		return cfg
	}

	if !c.mode.checksHostname() {
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = c.verifyWithoutName

		return cfg
	}

	if c.mode == TrustPresentedCA {
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = c.verifyAgainstPresented

		return cfg
	}

	if c.mode == PolicyInPeerCallback {
		cfg.VerifyPeerCertificate = c.judgeInCallback
	}

	return cfg
}

func (c *Client) verifyWithoutName(
	raw [][]byte,
	_ [][]*x509.Certificate,
) error {
	leaf, pool, err := parseChain(raw)
	if err != nil {
		return err
	}

	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         c.roots,
		Intermediates: pool,
		CurrentTime:   c.clock(),
	})

	return err
}

func (c *Client) verifyAgainstPresented(
	raw [][]byte,
	_ [][]*x509.Certificate,
) error {
	leaf, pool, err := parseChain(raw)
	if err != nil {
		return err
	}

	roots := x509.NewCertPool()

	for _, der := range raw {
		cert, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			return parseErr
		}

		roots.AddCert(cert)
	}

	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: pool,
		DNSName:       c.host,
		CurrentTime:   c.clock(),
	})

	return err
}

func parseChain(raw [][]byte) (
	*x509.Certificate,
	*x509.CertPool,
	error,
) {
	if len(raw) == 0 {
		return nil, nil, errors.New(reasonNoChain)
	}

	leaf, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return nil, nil, err
	}

	pool := x509.NewCertPool()

	for _, der := range raw[1:] {
		cert, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			return nil, nil, parseErr
		}

		pool.AddCert(cert)
	}

	return leaf, pool, nil
}

func (c *Client) issuerOf(state tls.ConnectionState) *x509.Certificate {
	for _, chain := range state.VerifiedChains {
		if len(chain) > 1 {
			return chain[1]
		}
	}

	if len(state.PeerCertificates) > 1 {
		return state.PeerCertificates[1]
	}

	return state.PeerCertificates[0]
}

func (c *Client) policy(leaf *x509.Certificate) (string, bool) {
	if c.mode.checksKeyFloor() {
		if bits, ok := modulusBits(leaf); ok &&
			bits < MinimumModulusBits {
			return reasonWeakKey, false
		}
	}

	if c.mode.checksLifetime() {
		lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
		if lifetime > time.Duration(MaximumLifetimeDays)*24*time.Hour {
			return reasonLongLife, false
		}
	}

	if c.mode.checksKeyUsage() &&
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return reasonNoSigningUse, false
	}

	return reasonAccepted, true
}
