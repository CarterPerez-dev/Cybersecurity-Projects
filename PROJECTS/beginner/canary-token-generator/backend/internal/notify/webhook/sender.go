/*
©AngelaMos | 2026
sender.go

Sends alerts as JSON to a webhook, signed if WEBHOOK_HMAC_SECRET is set

Whoever creates a token picks the URL, so it must not lead into the private
network unless WEBHOOK_ALLOW_PRIVATE_HOSTS allows it. Validate checks it before
a token is stored and before every attempt. The dialer checks the address again,
because a name can point elsewhere by then and a redirect never goes through
Validate. No test covers that second check. Only a 307 or a 308 is followed,
since the others turn the POST into a GET without the alert.

Key exports:
  Sender, NewSender, Config - Implements notify.Sender for the webhook channel
  ErrInvalidWebhookURL, ErrBlockedHost - Why a URL is refused

Connects to:
  main.go (canary) - registers it, and gives Validate() to the token service
  service.go (token) - calls Validate() before it stores a token
  retry.go, secrets.go - read a reply, and take the URL out of an error
*/

package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cenkalti/backoff/v5"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/notify"
)

const (
	Channel = "webhook"

	envelopeVersion = "1"
	envelopeEvent   = "canary.triggered"

	defaultMaxTries        = 3
	defaultMaxElapsed      = 30 * time.Second
	defaultInitialInterval = 500 * time.Millisecond
	defaultOverallTimeout  = 10 * time.Second
	defaultDialTimeout     = 5 * time.Second
	lookupTimeout          = 5 * time.Second
	maxRedirects           = 5

	contentTypeJSON      = "application/json"
	signatureHeaderName  = "X-Canary-Signature"
	signaturePrefix      = "sha256="
	retryAfterHeaderName = "Retry-After"
	refererHeaderName    = "Referer"
)

var (
	ErrChannelNotConfigured = errors.New(
		"webhook: webhook URL not configured",
	)
	ErrInvalidWebhookURL = errors.New("webhook: invalid url")
	ErrBlockedHost       = errors.New(
		"webhook: host resolves to a blocked address range",
	)
	ErrWebhookAPI = errors.New("webhook: api error")
)

type Config struct {
	ManageURL         string
	HMACSecret        string
	HTTPClient        *http.Client
	MaxTries          uint
	MaxElapsed        time.Duration
	InitialInterval   time.Duration
	AllowPrivateHosts bool
}

type Option func(*Config)

func WithMaxTries(n uint) Option { return func(c *Config) { c.MaxTries = n } }

func WithMaxElapsed(d time.Duration) Option {
	return func(c *Config) { c.MaxElapsed = d }
}

func WithInitialInterval(d time.Duration) Option {
	return func(c *Config) { c.InitialInterval = d }
}

func WithHTTPClient(client *http.Client) Option {
	return func(c *Config) { c.HTTPClient = client }
}

func WithAllowPrivateHosts(allow bool) Option {
	return func(c *Config) { c.AllowPrivateHosts = allow }
}

type Sender struct {
	manageURL         string
	hmacSecret        string
	httpClient        *http.Client
	maxTries          uint
	maxElapsed        time.Duration
	initialInterval   time.Duration
	allowPrivateHosts bool
}

func NewSender(cfg Config, opts ...Option) *Sender {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = defaultHTTPClient(cfg.AllowPrivateHosts)
	}
	if cfg.MaxTries == 0 {
		cfg.MaxTries = defaultMaxTries
	}
	if cfg.MaxElapsed == 0 {
		cfg.MaxElapsed = defaultMaxElapsed
	}
	if cfg.InitialInterval == 0 {
		cfg.InitialInterval = defaultInitialInterval
	}
	return &Sender{
		manageURL:         strings.TrimRight(cfg.ManageURL, "/"),
		hmacSecret:        cfg.HMACSecret,
		httpClient:        cfg.HTTPClient,
		maxTries:          cfg.MaxTries,
		maxElapsed:        cfg.MaxElapsed,
		initialInterval:   cfg.InitialInterval,
		allowPrivateHosts: cfg.AllowPrivateHosts,
	}
}

func defaultHTTPClient(allowPrivateHosts bool) *http.Client {
	base := &net.Dialer{Timeout: defaultDialTimeout}
	dialFn := base.DialContext
	if !allowPrivateHosts {
		dialFn = func(
			ctx context.Context,
			network, addr string,
		) (net.Conn, error) {
			if err := preDialIPCheck(addr); err != nil {
				return nil, err
			}
			conn, err := base.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if err := postDialIPCheck(conn); err != nil {
				if cErr := conn.Close(); cErr != nil {
					slog.Warn("webhook: close blocked conn",
						"error", cErr)
				}
				return nil, err
			}
			return conn, nil
		}
	}
	return &http.Client{
		Timeout:       defaultOverallTimeout,
		CheckRedirect: followWhilePosting,
		Transport: &http.Transport{
			DialContext:           dialFn,
			TLSHandshakeTimeout:   defaultDialTimeout,
			ResponseHeaderTimeout: defaultOverallTimeout,
			ExpectContinueTimeout: time.Second,
			IdleConnTimeout:       30 * time.Second,
		},
	}
}

func followWhilePosting(req *http.Request, via []*http.Request) error {
	if req.Method != http.MethodPost || len(via) > maxRedirects {
		return http.ErrUseLastResponse
	}
	req.Header.Del(refererHeaderName)
	return nil
}

func preDialIPCheck(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("webhook: split host port: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}
	if isBlockedIP(ip) {
		return fmt.Errorf("%w: dial blocked %s", ErrBlockedHost, ip)
	}
	return nil
}

func postDialIPCheck(conn net.Conn) error {
	tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil
	}
	if isBlockedIP(tcpAddr.IP) {
		return fmt.Errorf("%w: dial blocked %s", ErrBlockedHost, tcpAddr.IP)
	}
	return nil
}

func (s *Sender) Channel() string { return Channel }

func (s *Sender) Validate(ctx context.Context, raw string) error {
	return validateURL(ctx, raw, s.allowPrivateHosts)
}

func (s *Sender) Send(
	ctx context.Context,
	info event.NotifyInfo,
	evt *event.Event,
) error {
	if strings.TrimSpace(info.WebhookURL) == "" {
		return ErrChannelNotConfigured
	}

	body, err := json.Marshal(buildEnvelope(info, evt, s.manageURL))
	if err != nil {
		return fmt.Errorf("webhook: marshal envelope: %w", err)
	}

	expBackoff := backoff.NewExponentialBackOff()
	expBackoff.InitialInterval = s.initialInterval
	expBackoff.MaxInterval = 5 * time.Second

	_, err = backoff.Retry(
		ctx,
		func() (struct{}, error) {
			return struct{}{}, s.attempt(ctx, info.WebhookURL, body)
		},
		backoff.WithBackOff(expBackoff),
		backoff.WithMaxTries(s.maxTries),
		backoff.WithMaxElapsedTime(s.maxElapsed),
	)
	return err
}

func (s *Sender) attempt(
	ctx context.Context,
	endpoint string,
	body []byte,
) error {
	if err := s.Validate(ctx, endpoint); err != nil {
		var lookupErr *net.DNSError
		if errors.As(err, &lookupErr) {
			return err
		}
		return backoff.Permanent(err)
	}
	return s.doRequest(ctx, endpoint, body)
}

func (s *Sender) doRequest(
	ctx context.Context,
	endpoint string,
	body []byte,
) error {
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		endpoint,
		bytes.NewReader(body),
	)
	if err != nil {
		return backoff.Permanent(
			fmt.Errorf("webhook: build request: %w", notify.WithoutURL(err)),
		)
	}
	req.Header.Set("Content-Type", contentTypeJSON)
	if s.hmacSecret != "" {
		req.Header.Set(
			signatureHeaderName,
			computeSignature(s.hmacSecret, body),
		)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("webhook: do request: %w", notify.WithoutURL(err))
	}
	defer func() {
		if cErr := resp.Body.Close(); cErr != nil {
			slog.WarnContext(ctx, "webhook: close body",
				"error", cErr)
		}
	}()

	reply := notify.ReadReply(resp)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return notify.ClassifyHTTPFailure(
		ErrWebhookAPI,
		resp,
		reply,
		retryAfter(resp.Header.Get(retryAfterHeaderName)),
	)
}

func retryAfter(value string) time.Duration {
	if seconds, err := strconv.Atoi(value); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		return time.Until(at)
	}
	return 0
}

func validateURL(
	ctx context.Context,
	raw string,
	allowPrivateHosts bool,
) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf(
			"%w: parse: %w",
			ErrInvalidWebhookURL,
			notify.WithoutURL(err),
		)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf(
			"%w: scheme must be http or https, got %q",
			ErrInvalidWebhookURL, u.Scheme,
		)
	}
	if u.Host == "" {
		return fmt.Errorf("%w: missing host", ErrInvalidWebhookURL)
	}
	if u.User != nil {
		return fmt.Errorf("%w: userinfo not allowed", ErrInvalidWebhookURL)
	}
	if allowPrivateHosts {
		return nil
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("%w: missing hostname", ErrInvalidWebhookURL)
	}
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return fmt.Errorf("%w: %s", ErrBlockedHost, ip)
		}
		return nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	ips, lookupErr := net.DefaultResolver.LookupIP(lookupCtx, "ip", host)
	if lookupErr != nil {
		return fmt.Errorf(
			"%w: lookup %s: %w",
			ErrInvalidWebhookURL, host, lookupErr,
		)
	}
	if len(ips) == 0 {
		return fmt.Errorf("%w: no IPs for %s", ErrInvalidWebhookURL, host)
	}
	for _, ip := range ips {
		if isBlockedIP(ip) {
			return fmt.Errorf("%w: %s -> %s", ErrBlockedHost, host, ip)
		}
	}
	return nil
}

func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		switch {
		case ip4[0] == 10:
			return true
		case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
			return true
		case ip4[0] == 192 && ip4[1] == 168:
			return true
		case ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127:
			return true
		case ip4[0] == 169 && ip4[1] == 254:
			return true
		}
		return false
	}
	if len(ip) == net.IPv6len && ip[0]&0xfe == 0xfc {
		return true
	}
	return false
}

type envelope struct {
	Version string         `json:"version"`
	Event   string         `json:"event"`
	Token   tokenSection   `json:"token"`
	Trigger triggerSection `json:"trigger"`
}

type tokenSection struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Memo      string `json:"memo"`
	ManageURL string `json:"manage_url"`
}

type triggerSection struct {
	TriggeredAt time.Time       `json:"triggered_at"`
	SourceIP    string          `json:"source_ip"`
	UserAgent   string          `json:"user_agent"`
	Geo         geoSection      `json:"geo"`
	Extra       json.RawMessage `json:"extra"`
}

type geoSection struct {
	Country string `json:"country"`
	City    string `json:"city"`
	ASNOrg  string `json:"asn_org"`
}

func buildEnvelope(
	info event.NotifyInfo,
	evt *event.Event,
	manageURL string,
) envelope {
	extra := evt.Extra
	if len(extra) == 0 {
		extra = json.RawMessage(`{}`)
	}
	return envelope{
		Version: envelopeVersion,
		Event:   envelopeEvent,
		Token: tokenSection{
			ID:        info.TokenID,
			Type:      info.Type,
			Memo:      info.Memo,
			ManageURL: buildManageURL(manageURL, info.ViewID),
		},
		Trigger: triggerSection{
			TriggeredAt: evt.TriggeredAt.UTC(),
			SourceIP:    evt.SourceIP,
			UserAgent:   derefStr(evt.UserAgent),
			Geo: geoSection{
				Country: derefStr(evt.GeoCountry),
				City:    derefStr(evt.GeoCity),
				ASNOrg:  derefStr(evt.GeoASNOrg),
			},
			Extra: extra,
		},
	}
}

func buildManageURL(base, id string) string {
	if base == "" || id == "" {
		return ""
	}
	return base + "/m/" + id
}

func derefStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func computeSignature(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return signaturePrefix + hex.EncodeToString(mac.Sum(nil))
}
