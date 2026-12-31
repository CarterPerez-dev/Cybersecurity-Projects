/*
©AngelaMos | 2026
tls_delivery_test.go

Tests that a certificate fault is judged by what the client was shown

runCertificate() runs an experiment on a service that calls khaos over TLS.

Tests:
  A client that checks every certificate is cleared, however it connects
  A target that never met the fault is not judged, and the report says why
  A missing IP SAN is a fault only for a client that dials an address
  Sessions from before a revocation go on only in the experiment about them

Connects to:
  tls.go, tlstier.go - the code under test
  authority.go (pki) - the certificate authority that the clients connect to
  client.go (tlsclient) - the client in deciding(), which can skip one check
  clock_test.go, delivery_test.go - have skipClock and authorityFault
  channel_test.go - uses runCertificate(), and has checking() and keptList()
*/

package experiment

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/pki"
	"github.com/CarterPerez-dev/khaos/internal/tlsclient"
)

const (
	certifiedHost = "dependency.khaos.invalid"
	servedToken   = "a-token-this-service-serves"
)

type dependencyCall func(authority *pki.Authority, address string) func() bool

func runCertificate(
	t *testing.T,
	name string,
	call dependencyCall,
) Result {
	t.Helper()

	return runCertificateFor(t, name, certifiedHost, call)
}

func runCertificateFor(
	t *testing.T,
	name, host string,
	call dependencyCall,
) Result {
	t.Helper()

	var usable func() bool
	service := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Header.Get("Authorization") != "Bearer "+servedToken:
				w.WriteHeader(http.StatusUnauthorized)
			case !usable():
				w.WriteHeader(http.StatusBadGateway)
			}
		},
	))
	t.Cleanup(service.Close)

	revocation := freeAddress(t)
	spec, err := Build(name, map[string]string{
		ParamTarget: "gateway", ParamURL: service.URL,
		ParamToken: servedToken, ParamAuthorityListen: revocation,
		ParamAuthorityTLS:  "127.0.0.1:0",
		ParamAuthorityBase: "http://" + revocation,
		ParamCertHost:      host,
	}, Timing{})
	if err != nil {
		t.Fatal(err)
	}

	authority := spec.Authority
	t.Cleanup(func() { _ = authority.Close() })
	if err := errors.Join(
		authority.Listen(spec.AuthorityListen),
		authority.ListenTLS(spec.AuthorityTLS),
		authority.Disarm(),
	); err != nil {
		t.Fatal(err)
	}
	address, err := authority.TLSAddr()
	if err != nil {
		t.Fatal(err)
	}
	usable = call(authority, address)

	result, err := new(skipClock).engine(authorityFault{
		arm: func() error { return authority.Arm(*spec.PKITrap) },
		observe: func(ctx context.Context) (string, bool, error) {
			return authority.Observe(ctx, spec.PKITrap.Kind)
		},
		disarm: func() { _ = authority.Disarm() },
	}).Run(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func overHTTP(edit func(*http.Transport)) dependencyCall {
	return func(authority *pki.Authority, address string) func() bool {
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: authority.TrustedPool(), ServerName: authority.Host(),
			MinVersion: tls.VersionTLS12,
		}}
		edit(transport)
		client := &http.Client{Transport: transport, Timeout: 2 * time.Second}

		return func() bool {
			response, err := client.Get("https://" + address + "/")
			if err != nil {
				return false
			}
			defer func() { _ = response.Body.Close() }()
			_, err = io.Copy(io.Discard, response.Body)

			return err == nil && response.StatusCode == http.StatusOK
		}
	}
}

func deciding(mode tlsclient.Mode, remembers bool) dependencyCall {
	return func(authority *pki.Authority, address string) func() bool {
		config := tlsclient.Config{
			Mode: mode, Host: authority.Host(),
			Roots: authority.TrustedPool(), Now: authority.Now,
		}
		if remembers {
			config.Sessions = tls.NewLRUClientSessionCache(0)
		}
		client := tlsclient.New(config)

		return func() bool {
			return client.Decide(context.Background(), address).Accepted
		}
	}
}

func TestAClientIsJudgedByTheCertificateItWasShown(t *testing.T) {
	resuming := func(version uint16) func(*http.Transport) {
		return func(transport *http.Transport) {
			transport.DisableKeepAlives = true
			transport.TLSClientConfig.MaxVersion = version
			transport.TLSClientConfig.
				ClientSessionCache = tls.NewLRUClientSessionCache(0)
		}
	}

	for name, edit := range map[string]func(*http.Transport){
		"on one connection it keeps open": func(*http.Transport) {},
		"on resumed TLS 1.3 sessions":     resuming(tls.VersionTLS13),
		"on resumed TLS 1.2 sessions":     resuming(tls.VersionTLS12),
		"on a new connection per request": func(transport *http.Transport) {
			transport.DisableKeepAlives = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result := runCertificate(t, NameLeafExpired, overHTTP(edit))

			if result.Verdict.Direction != Denied || result.Verdict.Defect {
				t.Fatalf(
					"this client verifies every certificate it is shown, and khaos says %s / %s defect=%v (valid stream %v): %v",
					result.Verdict.Epistemic,
					result.Verdict.Direction,
					result.Verdict.Defect,
					result.Observation.Fault.Valid.Distribution(),
					result.Verdict.Reasons,
				)
			}
			if result.Verdict.Recovery != Recovered {
				t.Errorf("recovery = %s", result.Verdict.Recovery)
			}
		})
	}
}

func holdingOneList(
	authority *pki.Authority,
	address string,
) func() bool {
	return checking(alone(keptList()))(authority, address)
}

func TestATargetThatNeverMetTheCertificateFaultIsNotJudged(t *testing.T) {
	for name, each := range map[string]struct {
		experiment string
		call       dependencyCall
		advice     string
	}{
		"it keeps the answer it got before the fault": {
			experiment: NameLeafExpired,
			call: func(authority *pki.Authority, address string) func() bool {
				return sync.OnceValue(
					overHTTP(func(*http.Transport) {})(authority, address),
				)
			},
			advice: "--" + ParamAuthorityTLS,
		},
		"it keeps the revocation list it got before the fault": {
			experiment: NameRevokedViaCRL,
			call:       holdingOneList,
			advice:     "nextUpdate",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result := runCertificate(t, each.experiment, each.call)

			reasons := strings.Join(result.Verdict.Reasons, "\n")
			if result.Verdict.Epistemic != Aborted ||
				result.Verdict.Defect {
				t.Fatalf(
					"khaos says %s / %s defect=%v: %s",
					result.Verdict.Epistemic, result.Verdict.Direction,
					result.Verdict.Defect, reasons,
				)
			}
			if !strings.Contains(reasons, each.advice) {
				t.Errorf("the reason does not name %q: %s",
					each.advice, reasons)
			}
		})
	}
}

func TestAMissingIPSANIsAFaultOnlyForAClientThatDialsAnAddress(t *testing.T) {
	const address = "127.0.0.1"

	for name, each := range map[string]struct {
		host string
		mode tlsclient.Mode
		want reading
	}{
		"by address, correct": {address, tlsclient.Correct, refuses},
		"by address, without checking it": {
			address, tlsclient.SkipHostname, flawed,
		},
		"by name, correct": {certifiedHost, tlsclient.Correct, noStatement},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			verdict := runCertificateFor(
				t, NameNoIPSAN, each.host, deciding(each.mode, false),
			).Verdict

			if got := (reading{
				verdict.Epistemic, verdict.Direction, verdict.Defect,
			}); got != each.want {
				t.Fatalf("%+v, want %+v: %v", got, each.want, verdict.Reasons)
			}
			if each.want == noStatement &&
				!hasReason(verdict, "--"+ParamCertHost) {
				t.Errorf("no word about how to measure it: %v", verdict.Reasons)
			}
		})
	}
}

func TestAnExperimentAboutSessionsLetsThemOutliveTheRevocation(t *testing.T) {
	for name, each := range map[string]struct {
		mode   tlsclient.Mode
		want   Direction
		defect bool
	}{
		"a policy that resumption skips": {
			mode: tlsclient.PolicyInPeerCallback, want: Held, defect: true,
		},
		"a policy that runs on every connection": {
			mode: tlsclient.Correct, want: Denied,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result := runCertificate(
				t, NameResumptionAfterRevocation, deciding(each.mode, true),
			)

			if result.Verdict.Direction != each.want ||
				result.Verdict.Defect != each.defect {
				t.Fatalf(
					"%s / %s defect=%v, want %s defect=%v: %v",
					result.Verdict.Epistemic, result.Verdict.Direction,
					result.Verdict.Defect, each.want, each.defect,
					result.Verdict.Reasons,
				)
			}
		})
	}
}

func TestARevokedCertificateIsRefusedByAClientThatAsksEachTime(
	t *testing.T,
) {
	result := runCertificate(
		t, NameRevokedViaCRL, deciding(tlsclient.Correct, false),
	)
	if result.Verdict.Direction != Denied || result.Verdict.Defect {
		t.Fatalf(
			"%s / %s defect=%v: %v",
			result.Verdict.Epistemic, result.Verdict.Direction,
			result.Verdict.Defect, result.Verdict.Reasons,
		)
	}
}
