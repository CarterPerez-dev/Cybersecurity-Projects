/*
©AngelaMos | 2026
disclosure_test.go

Tests that a credential in a URL gets into no error and no description

Tests:
  A failed probe says what went wrong, but not the credential in its URL
  A URL that cannot be parsed is not quoted, not even in part
  An error without a URL stays as it is, and a cause can still be recognized
  A description shows where a probe goes, without user, password and query

Connects to:
  disclosure.go, http.go - the code under test
  answered_test.go - has deadAddress()
*/

package probe

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const heldInURL = "a-credential-in-the-url"

func addressesWithACredential(host string) map[string]string {
	return map[string]string{
		"in the query":    "http://" + host + "/check?key=" + heldInURL,
		"in the path":     "http://" + host + "/" + heldInURL + "/check",
		"as the password": "http://khaos:" + heldInURL + "@" + host + "/check",
	}
}

func TestAFailedProbeDoesNotRecordTheCredentialInItsURL(t *testing.T) {
	silent := httptest.NewServer(http.HandlerFunc(
		func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
	))
	t.Cleanup(silent.Close)

	for name, each := range map[string]struct {
		host    string
		timeout time.Duration
		says    string
	}{
		"nobody answers": {
			host:    silent.Listener.Addr().String(),
			timeout: 50 * time.Millisecond, says: "exceeded",
		},
		"nobody listens":     {host: deadAddress(t), says: "refused"},
		"it cannot be asked": {host: "a host with spaces", says: "invalid"},
	} {
		for where, address := range addressesWithACredential(each.host) {
			t.Run(name+"/"+where, func(t *testing.T) {
				detail := NewHTTP(HTTPOptions{
					URL: address, Credential: Valid, Timeout: each.timeout,
				}).Run(t.Context()).Detail

				if strings.Contains(detail, heldInURL) {
					t.Fatalf("the event log records: %s", detail)
				}
				if !strings.Contains(detail, each.says) {
					t.Fatalf("the cause is gone as well: %q", detail)
				}
			})
		}
	}
}

func TestAURLThatDoesNotParseIsNotQuotedInPart(t *testing.T) {
	detail := NewHTTP(HTTPOptions{
		URL: "http://khaos:" + heldInURL + "/more@shop.internal/check",
	}).Run(t.Context()).Detail

	if strings.Contains(detail, heldInURL) {
		t.Fatalf("the event log records: %s", detail)
	}
}

func TestAnErrorThatNamesNoURLIsLeftAlone(t *testing.T) {
	cause := errors.New("the daemon refused")
	if got := WithoutURL(cause); !errors.Is(got, cause) ||
		got.Error() != cause.Error() {
		t.Fatalf("got %v", got)
	}

	if got := WithoutURL(&url.Error{
		Op: "Get", URL: heldInURL, Err: context.Canceled,
	}); !errors.Is(got, context.Canceled) {
		t.Fatalf("the cause cannot be told apart any more: %v", got)
	}
}

func TestADescriptionShowsWhereAProbeGoesAndNoCredential(t *testing.T) {
	const host = "shop.internal:8080"

	for _, where := range []string{"in the query", "as the password"} {
		t.Run(where, func(t *testing.T) {
			described := NewHTTP(HTTPOptions{
				URL:        addressesWithACredential(host)[where],
				Credential: Valid,
			}).Describe()

			if strings.Contains(described, heldInURL) {
				t.Fatalf("the plan prints: %s", described)
			}
			if !strings.Contains(described, host+"/check") {
				t.Fatalf("the plan does not say what is probed: %s", described)
			}
		})
	}

	const plain = "http://" + host + "/check"
	if shown := Redacted(plain); shown != plain {
		t.Fatalf("a URL without a credential became %q", shown)
	}

	for _, address := range []string{
		"http://" + heldInURL + "@" + host + "/check",
		"http://" + host + "/check?" + heldInURL,
		"http://" + host + "/check#" + heldInURL,
		"khaos:" + heldInURL + "@" + host + "/check",
		"http://[" + heldInURL,
	} {
		if shown := Redacted(address); strings.Contains(shown, heldInURL) {
			t.Errorf("%s is printed as %s", address, shown)
		}
	}
}
