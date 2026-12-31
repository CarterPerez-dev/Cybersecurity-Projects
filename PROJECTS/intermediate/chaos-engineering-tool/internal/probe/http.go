/*
©AngelaMos | 2026
http.go

Sends one HTTP request with a credential and says what became of it

Every probe opens a new connection and does not follow a redirect. Every 4xx but
a 429 is a refusal. The status decides, even if the rest of the answer never
comes, and only the valid credential needs all of it to count as served. Unique
changes a token for each probe, so that no cached answer fits. A token from Mint
is sent as it is, because a signed one would break. If the run is cancelled, the
probe counts as khaos's failure and not the target's, which no test checks.

Key exports:
  HTTPProbe, NewHTTP, HTTPOptions - The probe, and what it has to send where
  DefaultTimeout - How long khaos waits for an answer

Connects to:
  probe.go, disclosure.go - what an answer can mean, and errors without the URL
  catalog.go, idptier.go and others (experiment) - make the probes of a run
  verdict.go - names DefaultTimeout in its advice
*/

package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"sync/atomic"
	"time"
)

const (
	DefaultTimeout = 5 * time.Second

	headerAuthorization = "Authorization"
	bearerPrefix        = "Bearer "
	headerUserAgent     = "User-Agent"
	userAgentValue      = "khaos"

	describeHTTP     = "%s %s with a %s credential"
	describeHTTPMint = "%s %s with a %s credential minted per request"
	detailError      = "%v"
	detailStatus     = "HTTP %d"
	detailCutShort   = "HTTP %d, and the rest of the answer never came: %v"
	detailMint       = "khaos could not mint the credential for this probe: %v"
	nonceSep         = "."
)

type HTTPOptions struct {
	Name string

	Describe string

	Method     string
	URL        string
	Token      string
	Credential Credential
	Timeout    time.Duration

	Unique bool

	Mint func(context.Context) (string, error)
}

type HTTPProbe struct {
	options HTTPOptions
	client  *http.Client
}

func NewHTTP(options HTTPOptions) *HTTPProbe {
	if options.Method == "" {
		options.Method = http.MethodGet
	}
	if options.Timeout <= 0 {
		options.Timeout = DefaultTimeout
	}

	return &HTTPProbe{
		options: options,
		client: &http.Client{
			Timeout: options.Timeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					ClientSessionCache: nil,
					MinVersion:         tls.VersionTLS12,
				},
				DisableKeepAlives: true,
				ForceAttemptHTTP2: true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (p *HTTPProbe) Name() string {
	return p.options.Name
}

func (p *HTTPProbe) Credential() Credential {
	return p.options.Credential
}

func (p *HTTPProbe) Describe() string {
	if p.options.Describe != "" {
		return p.options.Describe
	}

	format := describeHTTP
	if p.options.Mint != nil {
		format = describeHTTPMint
	}

	return fmt.Sprintf(
		format,
		p.options.Method,
		Redacted(p.options.URL),
		p.options.Credential,
	)
}

func (p *HTTPProbe) Run(ctx context.Context) Outcome {
	started := time.Now().UTC()

	outcome := Outcome{
		At:          started,
		Credential:  p.options.Credential,
		Disposition: Unknown,
	}

	request, err := http.NewRequestWithContext(
		ctx,
		p.options.Method,
		p.options.URL,
		nil,
	)
	if err != nil {
		outcome.Disposition = ProbeFailed
		outcome.Detail = fmt.Sprintf(detailError, WithoutURL(err))
		return outcome
	}

	request.Header.Set(headerUserAgent, userAgentValue)

	token, err := p.credential(ctx)
	if err != nil {
		outcome.Disposition = ProbeFailed
		outcome.Detail = fmt.Sprintf(detailMint, WithoutURL(err))
		return outcome
	}

	if token != "" {
		request.Header.Set(headerAuthorization, bearerPrefix+token)
	}

	var connected atomic.Bool
	response, err := p.client.Do(request.WithContext(
		httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
		}),
	))
	outcome.SetLatency(time.Since(started))

	if err != nil {
		outcome.Disposition = transportDisposition(err)
		outcome.Detail = fmt.Sprintf(detailError, WithoutURL(err))
		outcome.NeverConnected = !connected.Load()
		return outcome
	}
	defer func() { _ = response.Body.Close() }()

	outcome.Status = response.StatusCode
	outcome.Disposition = statusDisposition(response.StatusCode)
	outcome.Detail = fmt.Sprintf(detailStatus, response.StatusCode)

	_, err = io.Copy(io.Discard, response.Body)
	outcome.SetLatency(time.Since(started))

	if err != nil {
		outcome.Detail = fmt.Sprintf(detailCutShort, response.StatusCode, err)
		if p.options.Credential == Valid && outcome.Disposition == Accepted {
			outcome.Disposition = transportDisposition(err)
		}
	}

	return outcome
}

func (p *HTTPProbe) credential(ctx context.Context) (string, error) {
	if p.options.Mint != nil {
		return p.options.Mint(ctx)
	}

	if p.options.Token == "" || !p.options.Unique {
		return p.options.Token, nil
	}

	return p.options.Token + nonceSep + rand.Text(), nil
}

func transportDisposition(err error) Disposition {
	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, os.ErrDeadlineExceeded) {
		return TimedOut
	}
	if errors.Is(err, context.Canceled) {
		return ProbeFailed
	}

	return Unreachable
}

func statusDisposition(status int) Disposition {
	switch {
	case status == http.StatusTooManyRequests:
		return Throttled
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return Rejected
	case status >= http.StatusInternalServerError:
		return Unavailable
	case status >= http.StatusMultipleChoices && status < http.StatusBadRequest:
		return Redirected
	case status >= http.StatusOK && status < http.StatusMultipleChoices:
		return Accepted
	default:
		return Rejected
	}
}
