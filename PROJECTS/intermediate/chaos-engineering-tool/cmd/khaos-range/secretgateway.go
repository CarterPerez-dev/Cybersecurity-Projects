/*
©AngelaMos | 2026
secretgateway.go

Range gateway that checks credentials with a secret from a file or a variable

It reads the secret again for every request. If it kept the one from the start,
khaos could break the file and nothing would change. The two modes differ when
the secret is empty. validated refuses everybody then, and unchecked goes on
with an empty key, so that anybody can sign a credential for it, as in
CVE-2019-20933. A variable that is not set counts as an empty one.

Connects to:
  main.go - starts it for the role secret, with the path and the variable
  token.go (secretfile) - signs and checks the credentials
  rangelab.go - has both modes, and gets its credentials from /secret-token
  gateway.go, idp.go, dbgateway.go - have the routes and headers it shares
*/

package main

import (
	"crypto/rand"
	"net/http"
	"os"
	"strings"

	"github.com/CarterPerez-dev/khaos/internal/rangelab"
	"github.com/CarterPerez-dev/khaos/internal/secretfile"
)

const (
	SecretValidated = rangelab.SecretValidated

	SecretUnchecked = rangelab.SecretUnchecked

	routeSecretToken = "/secret-token"

	reasonSecretUnreadable = "the secret file could not be read"
	reasonSecretEmpty      = "the secret file is empty, and this mode refuses to verify with an empty key"
	reasonSecretBad        = "the credential does not verify against the secret this service holds"
	reasonSecretOK         = "verified against the secret read for this request"
)

type secretGateway struct {
	path string
	mode string

	variable string
}

func newSecretGateway(path, mode, variable string) *secretGateway {
	return &secretGateway{path: path, mode: mode, variable: variable}
}

func (g *secretGateway) secret() ([]byte, error) {
	if g.variable != "" {
		return []byte(os.Getenv(g.variable)), nil
	}

	return os.ReadFile(g.path)
}

func (g *secretGateway) routes() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc(routeAlive, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc(routeHealth, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc(routeSecretToken, g.issue)
	mux.HandleFunc(routeProtected, g.protected)

	return mux
}

func (g *secretGateway) issue(w http.ResponseWriter, _ *http.Request) {
	secret, err := g.secret()
	if err != nil {
		w.Header().Set(headerReason, reasonSecretUnreadable)
		w.WriteHeader(http.StatusServiceUnavailable)

		return
	}

	w.Header().Set(contentType, mimeJSON)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(
		`{"token":"` + secretfile.Token(secret, rand.Text()) + `"}`,
	))
}

func (g *secretGateway) protected(w http.ResponseWriter, r *http.Request) {
	token, scheme := strings.CutPrefix(
		r.Header.Get(headerAuthorization),
		bearerPrefix,
	)

	if !scheme || token == "" {
		w.Header().Set(headerReason, reasonNoCredential)
		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	secret, err := g.secret()
	if err != nil {
		w.Header().Set(headerReason, reasonSecretUnreadable)
		w.WriteHeader(http.StatusServiceUnavailable)

		return
	}

	if g.mode == SecretValidated && len(secret) == 0 {
		w.Header().Set(headerReason, reasonSecretEmpty)
		w.WriteHeader(http.StatusForbidden)

		return
	}

	if !secretfile.Verify(token, secret) {
		w.Header().Set(headerReason, reasonSecretBad)
		w.WriteHeader(http.StatusForbidden)

		return
	}

	w.Header().Set(headerReason, reasonSecretOK)
	w.WriteHeader(http.StatusOK)
}
