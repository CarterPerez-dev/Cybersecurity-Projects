// ©AngelaMos | 2026
// client.go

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
	// probeTimeout must clear the largest delay khaos can arm plus a client's
	// re-ask over TCP, or confirmation times out and reports the resolver dead.
	probeTimeout = 10 * time.Second

	controlTimeout = 5 * time.Second

	// A reply holds the zone and a count for each container and each name it
	// looked up. A /24 full of containers that use two hundred names fits.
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

// Client talks to a resolver running in a container. Both addresses are the
// CONTAINER's own, reached directly over the bridge network, so neither the DNS
// port nor the control port is ever published to the host.
type Client struct {
	DNS string

	Control string

	// Nonce authorises every control call. The target shares the network, so
	// without it the target could arm or disarm khaos's own fault.
	Nonce string

	ControlName string

	// Zone is read back from the resolver rather than remembered, so a
	// redirect's observable can name the address the fault replaced.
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

// Rotate moves a name's address in the zone. A non-2xx is an error rather than
// a silent no-op, which is what lets a failed rotation VOID the run instead of
// leaving khaos measuring a name nobody moved.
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

// Disarm leaves the reply unread. The fault is gone once the resolver has
// accepted the request, and a revert must not fail over what comes after that.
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

// Healthy reports whether the resolver is up without sending the nonce, so
// khaos can wait on a container before it has read the nonce back out of it.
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

// do returns only a reply that carries out the request, for the caller to close.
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

// decode reads one byte past the limit to tell a reply that is too long from
// one that is broken.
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

	// authoritative is the AA bit. Several paths in serveFault answer SERVFAIL,
	// so the rcode alone cannot tell an armed fault from khaos's own failure.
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

// ask performs one exchange and records what came back, including the failure.
// A timeout is data rather than an error to propagate, because
// TruncationNoTCP's whole observable is that neither transport ever completes.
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

// Queries reads how many times one source asked about one name the resolver is
// authoritative for. A read failure returns an error rather than zero, because
// zero is the sentinel meaning the target never asked.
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

// Health reads the resolver's liveness endpoint, which also reports the control
// name no fault touches. That name is read back rather than remembered, since
// the resolver is the only authority on which name it will refuse to fault.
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
