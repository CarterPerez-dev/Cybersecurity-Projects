/*
©AngelaMos | 2026
routes_test.go

Test that the provider answers below the path of its issuer

Tests:
  The discovery document is at the root and below the issuer, and every address
    in it works
  The issuer in it is exactly the one that was set, with a slash at its end too

Connects to:
  routes.go - the code under test
  helpers_test.go - has listening() and httpClient()
*/

package idp

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

func TestAnIssuerWithAPathIsServedWhereItSaysItIs(t *testing.T) {
	p := listening(t)
	address, err := p.Addr()
	if err != nil {
		t.Fatal(err)
	}
	root := "http://" + address

	for path, below := range map[string]string{
		"":             "",
		"/":            "",
		"/realms/dev":  "/realms/dev",
		"/realms/dev/": "/realms/dev",
	} {
		t.Run("the path is "+path, func(t *testing.T) {
			p.SetIssuer(root + path)

			for _, at := range []string{root + below, root} {
				var document map[string]any
				if err := json.Unmarshal(
					answered(t, at+RouteDiscovery), &document,
				); err != nil {
					t.Fatal(err)
				}
				if document[fieldIssuer] != root+path {
					t.Errorf(
						"the issuer is %q, want %q",
						document[fieldIssuer], root+path,
					)
				}

				for _, endpoint := range []string{
					fieldJWKSURI, fieldTokenEndpoint,
					fieldIntrospection, fieldRevocation,
				} {
					where, _ := document[endpoint].(string)
					answered(t, where+"?"+ParamToken+"="+p.Revocable())
				}

				where, _ := document[fieldJWKSURI].(string)
				keys, err := ParseJWKSet(answered(t, where))
				if err != nil || !keys.Has(p.SigningKid()) {
					t.Errorf("no signing key at %s (%v)", where, err)
				}
			}
		})
	}
}

func answered(t *testing.T, where string) []byte {
	t.Helper()

	response, err := httpClient().Get(where)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("%s answers %d", where, response.StatusCode)
	}

	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}

	return body
}
