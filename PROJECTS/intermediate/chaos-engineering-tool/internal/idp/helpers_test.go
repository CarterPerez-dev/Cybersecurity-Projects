/*
©AngelaMos | 2026
helpers_test.go

Helpers for the tests of the identity provider

listening() starts a provider on a free port of loopback and closes it after the
test. active() asks the provider over HTTP whether a credential is still valid.

Connects to:
  provider.go, observe.go - have what the helpers call
  bind_test.go, observe_test.go, routes_test.go - use them
*/

package idp

import (
	"context"
	"net/http"
	"testing"
	"time"
)

const helperTimeout = 10 * time.Second

func listening(t *testing.T) *Provider {
	t.Helper()

	p, err := New(Config{})
	if err != nil {
		t.Fatalf("build a provider: %v", err)
	}

	if err := p.Listen("127.0.0.1:0"); err != nil {
		t.Fatalf("bind a provider: %v", err)
	}

	t.Cleanup(func() { _ = p.Close() })

	return p
}

func httpClient() *http.Client {
	return &http.Client{Timeout: helperTimeout}
}

func (p *Provider) active(t *testing.T, credential string) bool {
	t.Helper()

	addr, err := p.Addr()
	if err != nil {
		t.Fatalf("addr: %v", err)
	}

	body, err := fetchIntrospection(
		context.Background(),
		httpClient(),
		p.introspectURL("http://"+addr, credential),
	)
	if err != nil {
		t.Fatalf("introspect: %v", err)
	}

	return body.Active
}
