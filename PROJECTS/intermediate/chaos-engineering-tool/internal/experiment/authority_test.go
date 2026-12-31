/*
©AngelaMos | 2026
authority_test.go

Tests for revoking a credential at an identity provider

provider answers as RFC 7009 and RFC 7662 ask: it takes the token from the body
of a POST, can insist on a client, and answers 200 even if it revoked nothing.
knownClient and clientSecret contain characters that a header needs encoded.
With plain ones, no test would notice that the encoding is missing.

Tests:
  The request is right for every kind of client, also below the path of a realm
  A revocation that did not happen is an error that says what is wrong
  The verdict says when khaos could not confirm the revocation
  A secret without a client is refused, and no secret gets into the record

Connects to:
  authority.go, identity.go - the code under test
  revocation_test.go - has authority, the gateway with a cache, and the tokens
  delivery_test.go - has freeAddress()
*/

package experiment

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const (
	realm = "/realms/shop/protocol/openid-connect"

	knownClient  = "khaos:operator"
	clientSecret = "a/secret?with%&+"

	loginRoute = "/login"
)

type provider struct {
	*authority
	knows func(*http.Request) bool

	hidesState bool
	keepsAll   bool
	seesNone   bool
	loginWall  bool
}

func (p *provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == loginRoute {
		w.WriteHeader(http.StatusOK)
		return
	}
	if p.loginWall {
		http.Redirect(w, r, loginRoute, http.StatusFound)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if p.knows != nil && !p.knows(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	token := r.PostFormValue("token")

	switch strings.TrimPrefix(r.URL.Path, realm) {
	case "/revoke":
		if token == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !p.keepsAll {
			p.revoke(token)
		}
		w.WriteHeader(http.StatusOK)

	case "/introspect", "/token/introspect":
		if p.hidesState {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(
			map[string]bool{"active": p.active(token) && !p.seesNone},
		)

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func confidential(r *http.Request) bool {
	client, secret, sent := r.BasicAuth()
	name, nameErr := url.QueryUnescape(client)
	key, keyErr := url.QueryUnescape(secret)

	return sent && nameErr == nil && keyErr == nil &&
		name == knownClient && key == clientSecret &&
		r.PostFormValue("client_id") == ""
}

func public(r *http.Request) bool {
	return r.Header.Get("Authorization") == "" &&
		r.PostFormValue("client_id") == knownClient
}

func severed(
	t *testing.T,
	protected, authority string,
	extra map[string]string,
) (Experiment, error) {
	t.Helper()

	params := map[string]string{
		ParamTarget:        "the-gateway",
		ParamURL:           protected,
		ParamToken:         stillValid,
		ParamInvalidToken:  corruptToken,
		ParamProxyListen:   "127.0.0.1:1",
		ParamProxyUpstream: "127.0.0.1:2",
		ParamAuthority:     authority,
		ParamRevocable:     toBeRevoked,
		ParamIdleFor:       "50ms",
	}
	maps.Copy(params, extra)

	return Build(NameIDPOutage, params, Timing{})
}

func TestTheRevocationIsTheRequestAnAuthorityExpects(t *testing.T) {
	for name, each := range map[string]struct {
		knows func(*http.Request) bool
		base  string
		extra map[string]string
	}{
		"one that asks for no client": {},
		"one that asks for a client and its secret": {
			knows: confidential,
			extra: map[string]string{
				ParamClientID: knownClient, ParamClientSecret: clientSecret,
			},
		},
		"one that asks for the name of a public client": {
			knows: public,
			extra: map[string]string{ParamClientID: knownClient},
		},
		"one that serves several realms": {
			base: realm + "/",
			extra: map[string]string{
				ParamIntrospectPath: "/token/introspect",
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := &authority{}
			server := httptest.NewServer(
				&provider{authority: state, knows: each.knows},
			)
			t.Cleanup(server.Close)

			run, err := severed(
				t, "http://127.0.0.1:1", server.URL+each.base, each.extra,
			)
			if err != nil {
				t.Fatal(err)
			}

			caveat, err := run.Act(t.Context())
			if err != nil {
				t.Fatalf("the authority refused the revocation: %v", err)
			}
			if state.active(toBeRevoked) {
				t.Fatal(
					"khaos took the answer as a revocation and the credential is still valid",
				)
			}
			if caveat != "" {
				t.Fatalf(
					"the authority confirms the revocation, and the verdict would say %q",
					caveat,
				)
			}
		})
	}
}

func TestARevocationThatDidNotHappenVoidsTheRun(t *testing.T) {
	for name, each := range map[string]struct {
		authority *provider
		extra     map[string]string
		says      string
	}{
		"the authority does not know the client": {
			authority: &provider{knows: confidential},
			says:      ParamClientID,
		},
		"the secret is wrong": {
			authority: &provider{knows: confidential},
			extra: map[string]string{
				ParamClientID: knownClient, ParamClientSecret: clientSecret + "x",
			},
			says: "401",
		},
		"the endpoint is somewhere else": {
			authority: &provider{},
			extra:     map[string]string{ParamRevokePath: "/oauth2/revoke"},
			says:      ParamRevokePath,
		},
		"a login page answers in its place": {
			authority: &provider{loginWall: true}, says: "302",
		},
		"the credential is still valid afterwards": {
			authority: &provider{keepsAll: true}, says: "active",
		},
		"nobody listens there": {says: "refused"},
	} {
		t.Run(name, func(t *testing.T) {
			address := freeAddress(t)
			if each.authority != nil {
				each.authority.authority = &authority{}
				server := httptest.NewServer(each.authority)
				t.Cleanup(server.Close)
				address = server.Listener.Addr().String()
			}

			const password = "a-password-in-the-url"
			run, err := severed(
				t, "http://127.0.0.1:1",
				"http://khaos:"+password+"@"+address, each.extra,
			)
			if err != nil {
				t.Fatal(err)
			}

			_, err = run.Act(t.Context())
			if err == nil {
				t.Fatal("khaos went on to measure a credential nobody revoked")
			}
			if !strings.Contains(err.Error(), each.says) {
				t.Errorf("the error does not say what is wrong: %v", err)
			}
			for _, secret := range []string{
				toBeRevoked, clientSecret, url.QueryEscape(clientSecret), password,
			} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf(
						"this error goes to the terminal and the event log: %v",
						err,
					)
				}
			}
		})
	}
}

func TestAVerdictSaysWhenTheRevocationCouldNotBeConfirmed(t *testing.T) {
	const (
		unconfirmed = "could not confirm"
		before      = "already called the credential inactive"
	)

	for name, each := range map[string]struct {
		authority provider
		extra     map[string]string
		says      string
	}{
		"confirmed": {},
		"no introspection endpoint": {
			authority: provider{hidesState: true}, says: unconfirmed,
		},
		"none named": {
			extra: map[string]string{ParamIntrospectPath: ""},
			says:  unconfirmed,
		},
		"an authority that shows this client no token": {
			authority: provider{seesNone: true}, says: before,
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := &authority{}
			each.authority.authority = state
			server := httptest.NewServer(&each.authority)
			t.Cleanup(server.Close)

			gateway := newCachingGateway(state, false, true)
			protected := httptest.NewServer(gateway.handler())
			t.Cleanup(protected.Close)

			run, err := severed(t, protected.URL, server.URL, each.extra)
			if err != nil {
				t.Fatal(err)
			}

			result, err := gateway.clock.engine(
				&severingInjector{gw: gateway},
			).Run(t.Context(), run)
			if err != nil {
				t.Fatal(err)
			}
			if result.Verdict.Direction != Permitted ||
				!result.Verdict.Defect {
				t.Fatalf(
					"direction = %s, defect = %v: %v",
					result.Verdict.Direction,
					result.Verdict.Defect,
					result.Verdict.Reasons,
				)
			}

			for _, caveat := range []string{unconfirmed, before} {
				if said := hasReason(
					result.Verdict, caveat,
				); said != (caveat == each.says) {
					t.Errorf(
						"said %q = %v: %v",
						caveat,
						said,
						result.Verdict.Reasons,
					)
				}
			}
		})
	}
}

func TestASecretWithoutAClientIsRefusedBeforeAnythingIsTouched(t *testing.T) {
	_, err := severed(
		t, "http://127.0.0.1:1", "http://127.0.0.1:2",
		map[string]string{ParamClientSecret: clientSecret},
	)
	if err == nil || !strings.Contains(err.Error(), ParamClientID) {
		t.Fatalf("err = %v, want one that asks for --%s", err, ParamClientID)
	}
}

func TestTheClientSecretStaysOutOfTheRecord(t *testing.T) {
	run, err := severed(
		t, "http://127.0.0.1:1", "http://127.0.0.1:2", map[string]string{
			ParamClientID: knownClient, ParamClientSecret: clientSecret,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	recorded := run.Configuration.Parameters[ParamClientSecret]
	if recorded.Value != "" || recorded.Env != "KHAOS_CLIENT_SECRET" {
		t.Fatalf(
			"recorded %d characters of it, and to read it from %q on a replay",
			len(recorded.Value), recorded.Env,
		)
	}
}
