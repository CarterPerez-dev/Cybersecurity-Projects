/*
©AngelaMos | 2026
client.go

The client for khaos's DNS resolver, for control requests and for DNS queries

It reaches the resolver at the address of its container, so no port has to be
published. Prepare refuses a resolver that an older khaos started, because that
one would ignore HonestTTL without saying so. probeTimeout has to stay longer
than MaxDelay in trap.go. Otherwise khaos takes a slow answer for none, and no
test notices. Disarm leaves the reply unread. The fault is gone by then, and a
reply that breaks off must not fail the revert.

Key exports:
  Client, NewClient - Arms and disarms a fault, and reads the counters
  ErrOldResolver, ErrReplyTooLarge, ErrControlRefused - Why a request failed

Connects to:
  control.go - answers the control requests
  observe.go - sends its queries with ask(), and judges the answers
  dnsfault.go - arms, disarms and confirms a fault with it
  experiment.go (cli), resolvercmd.go - connect to a resolver, or wait for one
*/

package dnsrv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/miekg/dns"
)

const (
	probeTimeout = 10 * time.Second

	controlTimeout = 5 * time.Second

	controlReplyLimit = 4 << 20

	errControlStatus = "%w: %s answered %s"
	errControlCall   = "reach the resolver's control surface at %s: %w"
	errExchange      = "ask %s for %s over %s: %w"
	errDecode        = "decode the resolver's reply from %s: %w"
	errReplySize     = "%w: %s answered more than %d bytes"
)

var ErrControlRefused = errors.New(
	"the resolver's control surface refused this request",
)

var ErrReplyTooLarge = errors.New(
	"the resolver's reply is larger than khaos will read",
)

var ErrOldResolver = errors.New(
	"this chaos resolver was started by an older khaos and cannot shorten the lifetime of its answers, which this fault is measured against. Start it again with `khaos resolver down` and `khaos resolver up`, which need the --network and --zone it was started with, or with `khaos range up` if it belongs to the range",
)

type Client struct {
	DNS string

	Control string

	Nonce string

	ControlName string

	Zone map[string]string

	http *http.Client
}

func NewClient(dnsAddr, controlURL, nonce, controlName string) *Client {
	return &Client{
		DNS:         dnsAddr,
		Control:     controlURL,
		Nonce:       nonce,
		ControlName: controlName,
		http:        &http.Client{Timeout: controlTimeout},
	}
}

func (c *Client) Arm(ctx context.Context, trap Trap) (Stats, error) {
	body, err := json.Marshal(trap)
	if err != nil {
		return Stats{}, err
	}

	return c.call(ctx, http.MethodPost, PathArm, body)
}

func (c *Client) Rotate(
	ctx context.Context,
	name, address string,
) (Stats, error) {
	body, err := json.Marshal(Rotation{Name: name, Address: address})
	if err != nil {
		return Stats{}, err
	}

	return c.call(ctx, http.MethodPost, PathRotate, body)
}

func (c *Client) Disarm(ctx context.Context) error {
	response, err := c.send(ctx, http.MethodPost, PathDisarm, nil)
	if err != nil {
		return err
	}
	_ = response.Body.Close()

	return nil
}

func (c *Client) Prepare(ctx context.Context, trap Trap) error {
	if err := c.Disarm(ctx); err != nil || trap.HonestTTL == 0 {
		return err
	}

	state, err := c.Arm(ctx, trap.Before())
	if err != nil {
		return err
	}
	if state.HonestTTL != trap.HonestTTL {
		return ErrOldResolver
	}

	return nil
}

func (c *Client) State(ctx context.Context) (Stats, error) {
	return c.call(ctx, http.MethodGet, PathState, nil)
}

func (c *Client) Healthy(ctx context.Context) bool {
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		c.Control+PathHealthz,
		nil,
	)
	if err != nil {
		return false
	}

	response, err := c.client().Do(request)
	if err != nil {
		return false
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, response.Body)

	return response.StatusCode == http.StatusOK
}

func (c *Client) call(
	ctx context.Context,
	method string,
	path string,
	body []byte,
) (Stats, error) {
	response, err := c.send(ctx, method, path, body)
	if err != nil {
		return Stats{}, err
	}
	defer func() { _ = response.Body.Close() }()

	var stats Stats
	if err := decode(response.Body, path, &stats); err != nil {
		return Stats{}, err
	}

	return stats, nil
}

func (c *Client) send(
	ctx context.Context,
	method string,
	path string,
	body []byte,
) (*http.Response, error) {
	request, err := http.NewRequestWithContext(
		ctx,
		method,
		c.Control+path,
		bytes.NewReader(body),
	)
	if err != nil {
		return nil, err
	}
	request.Header.Set(NonceHeader, c.Nonce)

	return c.do(request)
}

func (c *Client) do(request *http.Request) (*http.Response, error) {
	response, err := c.client().Do(request)
	if err != nil {
		return nil, fmt.Errorf(errControlCall, request.URL, err)
	}
	if response.StatusCode == http.StatusOK {
		return response, nil
	}
	defer func() { _ = response.Body.Close() }()

	refusal, err := io.ReadAll(io.LimitReader(response.Body, controlBodyLimit))
	if err != nil {
		return nil, err
	}

	return nil, fmt.Errorf(
		errControlStatus,
		ErrControlRefused,
		request.URL.Path,
		firstLine(refusal, response.Status),
	)
}

func decode(body io.Reader, path string, into any) error {
	payload, err := io.ReadAll(io.LimitReader(body, controlReplyLimit+1))
	if err != nil {
		return err
	}
	if len(payload) > controlReplyLimit {
		return fmt.Errorf(
			errReplySize, ErrReplyTooLarge, path, controlReplyLimit,
		)
	}
	if err := json.Unmarshal(payload, into); err != nil {
		return fmt.Errorf(errDecode, path, err)
	}

	return nil
}

func (c *Client) client() *http.Client {
	if c.http == nil {
		c.http = &http.Client{Timeout: controlTimeout}
	}
	return c.http
}

type answer struct {
	rcode     int
	truncated bool
	records   []dns.RR
	elapsed   time.Duration
	err       error

	authoritative bool
}

func (a answer) addresses() []string {
	out := make([]string, 0, len(a.records))
	for _, rr := range a.records {
		if record, ok := rr.(*dns.A); ok {
			out = append(out, record.A.String())
		}
	}
	return out
}

func (a answer) cnames() []string {
	out := make([]string, 0, len(a.records))
	for _, rr := range a.records {
		if record, ok := rr.(*dns.CNAME); ok {
			out = append(out, dns.CanonicalName(record.Target))
		}
	}
	return out
}

func (a answer) ttls() []uint32 {
	out := make([]uint32, 0, len(a.records))
	for _, rr := range a.records {
		if rr == nil || rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		out = append(out, rr.Header().Ttl)
	}
	return out
}

func (a answer) resolved() bool {
	return a.err == nil &&
		a.rcode == dns.RcodeSuccess &&
		len(a.addresses()) > 0
}

func (c *Client) ask(name, proto string) answer {
	client := &dns.Client{Net: proto, Timeout: probeTimeout}

	message := new(dns.Msg)
	message.SetQuestion(dns.Fqdn(name), dns.TypeA)

	start := time.Now()
	response, _, err := client.Exchange(message, c.dnsAddr())
	elapsed := time.Since(start)

	if err != nil {
		return answer{
			elapsed: elapsed,
			err:     fmt.Errorf(errExchange, c.DNS, name, proto, err),
		}
	}

	return answer{
		rcode:         response.Rcode,
		truncated:     response.Truncated,
		records:       response.Answer,
		elapsed:       elapsed,
		authoritative: response.Authoritative,
	}
}

func (c *Client) dnsAddr() string {
	if _, _, err := net.SplitHostPort(c.DNS); err != nil {
		return net.JoinHostPort(c.DNS, fmt.Sprint(DefaultPort))
	}
	return c.DNS
}

func firstLine(payload []byte, fallback string) string {
	text := string(bytes.TrimSpace(payload))
	if text == "" {
		return fallback
	}

	if index := bytes.IndexByte([]byte(text), '\n'); index > 0 {
		return text[:index]
	}

	return text
}

func (c *Client) Queries(
	ctx context.Context,
	source, zoneName string,
) (int64, error) {
	stats, err := c.State(ctx)
	if err != nil {
		return 0, err
	}

	return stats.Queries[QueryKey(source, zoneName)], nil
}

func (c *Client) Health(ctx context.Context) (Health, error) {
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		c.Control+PathHealthz,
		nil,
	)
	if err != nil {
		return Health{}, err
	}

	response, err := c.do(request)
	if err != nil {
		return Health{}, err
	}
	defer func() { _ = response.Body.Close() }()

	var health Health
	if err := decode(response.Body, PathHealthz, &health); err != nil {
		return Health{}, err
	}

	return health, nil
}
