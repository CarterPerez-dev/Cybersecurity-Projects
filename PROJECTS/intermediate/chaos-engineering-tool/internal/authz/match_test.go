/*
©AngelaMos | 2026
match_test.go

Tests for how the authorization service finds the denied credential in a call

deniedKey and allowedKey differ only in their last character. Both contain
characters that a query string and basic authentication encode, so a missing
decoding step would be noticed.

Tests:
  It is found in headers, cookies, the query string and basic authentication
  A longer credential that contains it is not denied
  Neither is a call that only has it as the name of a header or a parameter

Connects to:
  authz.go - has carries(), the code under test
  authz_test.go - has serving()
*/

package authz

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	deniedKey  = "k/7+a==&b"
	allowedKey = "k/7+a==&c"
)

func carrying() map[string]func(*http.Request, string) {
	header := func(name, scheme string) func(*http.Request, string) {
		return func(r *http.Request, key string) {
			r.Header.Set(name, scheme+key)
		}
	}

	return map[string]func(*http.Request, string){
		"as a bearer token":      header(headerAuthorization, bearerPrefix),
		"in a lower-case scheme": header(headerAuthorization, "bearer "),
		"in a scheme of its own": header(headerAuthorization, "ApiKey "),
		"with no scheme":         header(headerAuthorization, ""),
		"in a header of its own": header("X-API-Key", ""),
		"in a forwarded header": header(
			"X-Forwarded-Authorization",
			bearerPrefix,
		),
		"in the query string": func(r *http.Request, key string) {
			r.URL.RawQuery = url.Values{"key": {key}}.Encode()
		},
		"in a cookie": func(r *http.Request, key string) {
			r.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
			r.AddCookie(&http.Cookie{Name: "session", Value: key})
		},
		"as the second value of a header": func(r *http.Request, key string) {
			r.Header.Add("X-Credential", "shop")
			r.Header.Add("X-Credential", key)
		},
		"as the user of basic authentication": func(r *http.Request, key string) {
			r.SetBasicAuth(key, "")
		},
		"as the password of basic authentication": func(r *http.Request, key string) {
			r.SetBasicAuth("shop", key)
		},
	}
}

func answered(
	t *testing.T,
	dependency *Dependency,
	carry func(*http.Request),
) int {
	t.Helper()

	request, err := http.NewRequestWithContext(
		t.Context(), http.MethodPost, "http://"+dependency.Addr()+"/check",
		strings.NewReader("user=shop"),
	)
	if err != nil {
		t.Fatal(err)
	}
	carry(request)

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()

	return response.StatusCode
}

func TestADeniedCredentialIsRefusedWhereverTheCallCarriesIt(t *testing.T) {
	for name, carry := range carrying() {
		t.Run(name, func(t *testing.T) {
			dependency := serving(t)
			if err := dependency.Arm(
				Trap{Kind: Deny, Credential: deniedKey},
			); err != nil {
				t.Fatal(err)
			}

			for key, want := range map[string]int{
				deniedKey:  http.StatusForbidden,
				allowedKey: http.StatusOK,
			} {
				if got := answered(t, dependency, func(r *http.Request) {
					carry(r, key)
				}); got != want {
					t.Errorf("%s was answered %d, want %d", key, got, want)
				}
			}
			if refused := dependency.Refused(); refused != 1 {
				t.Errorf("counted %d refusals, want 1", refused)
			}
		})
	}
}

func TestACredentialThatOnlyContainsTheDeniedOneIsAllowed(t *testing.T) {
	const denied = "key-1"

	dependency := serving(t)
	if err := dependency.Arm(
		Trap{Kind: Deny, Credential: denied},
	); err != nil {
		t.Fatal(err)
	}

	for name, carry := range map[string]func(*http.Request){
		"a longer one": func(r *http.Request) {
			r.Header.Set("X-API-Key", denied+"0")
		},
		"a longer one after a scheme": func(r *http.Request) {
			r.Header.Set(headerAuthorization, bearerPrefix+"my-"+denied)
		},
		"the name of a header": func(r *http.Request) {
			r.Header.Set(denied, "shop")
		},
		"the name of a parameter": func(r *http.Request) {
			r.URL.RawQuery = denied + "=shop"
		},
		"no credential at all": func(*http.Request) {},
	} {
		if got := answered(t, dependency, carry); got != http.StatusOK {
			t.Errorf("%s was answered %d", name, got)
		}
	}
}
