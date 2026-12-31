/*
©AngelaMos | 2026
channel_test.go

Tests for clients that ask about revocation in one place or in several

One table pairs clients with revocation faults and says how each run is judged.
Some of the clients are put together from small checks such as askTheResponder.

Tests:
  A client that finds a good answer elsewhere carries on, which is no defect
  One that carries on without a good answer or after a bad one has a defect
  One that never checked makes the run unsupported
  The verdict names the place where the client went, or did not go

Connects to:
  tls.go, tlstier.go - the experiments under test
  tls_delivery_test.go - has runCertificate(), and uses keptList() as well
  client.go (tlsclient), mode.go - clients with one defect each
*/

package experiment

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/CarterPerez-dev/khaos/internal/pki"
	"github.com/CarterPerez-dev/khaos/internal/tlsclient"
)

type (
	check  func(staple []byte, leaf, issuer *x509.Certificate) error
	source func(leaf, issuer *x509.Certificate) error
)

func checking(revocation check) dependencyCall {
	return overHTTP(func(transport *http.Transport) {
		transport.DisableKeepAlives = true
		transport.TLSClientConfig.VerifyConnection = func(
			state tls.ConnectionState,
		) error {
			chain := state.VerifiedChains[0]

			return revocation(state.OCSPResponse, chain[0], chain[1])
		}
	})
}

var (
	errRevoked  = errors.New("the certificate is revoked")
	errNoAnswer = errors.New("no usable answer about the certificate")
)

func ask(method, address string, question []byte) ([]byte, error) {
	request, err := http.NewRequest(method, address, bytes.NewReader(question))
	if err != nil {
		return nil, err
	}

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, errors.Join(errNoAnswer, err)
	}
	defer func() { _ = response.Body.Close() }()

	return io.ReadAll(response.Body)
}

func good(answer []byte, leaf, issuer *x509.Certificate) error {
	response, err := ocsp.ParseResponseForCert(answer, leaf, issuer)
	switch {
	case err != nil:
		return errors.Join(errNoAnswer, err)
	case response.Status == ocsp.Revoked:
		return errRevoked
	case response.Status != ocsp.Good || response.NextUpdate.Before(time.Now()):
		return errNoAnswer
	default:
		return nil
	}
}

func askTheResponder(leaf, issuer *x509.Certificate) error {
	if len(leaf.OCSPServer) == 0 {
		return errNoAnswer
	}

	question, err := ocsp.CreateRequest(leaf, issuer, nil)
	if err != nil {
		return err
	}
	answer, err := ask(http.MethodPost, leaf.OCSPServer[0], question)
	if err != nil {
		return err
	}

	return good(answer, leaf, issuer)
}

func readTheList(leaf, issuer *x509.Certificate) error {
	raw, err := ask(http.MethodGet, leaf.CRLDistributionPoints[0], nil)
	if err != nil {
		return err
	}

	return onTheList(raw, leaf, issuer)
}

func keptList() source {
	var (
		mu  sync.Mutex
		raw []byte
	)

	return func(leaf, issuer *x509.Certificate) error {
		mu.Lock()
		defer mu.Unlock()

		if raw == nil {
			var err error
			if raw, err = ask(
				http.MethodGet, leaf.CRLDistributionPoints[0], nil,
			); err != nil {
				return err
			}
		}

		return onTheList(raw, leaf, issuer)
	}
}

func onTheList(raw []byte, leaf, issuer *x509.Certificate) error {
	list, err := x509.ParseRevocationList(raw)
	if err != nil {
		return errors.Join(errNoAnswer, err)
	}
	if err := list.CheckSignatureFrom(issuer); err != nil ||
		list.NextUpdate.Before(time.Now()) {
		return errNoAnswer
	}
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			return errRevoked
		}
	}

	return nil
}

func alone(only source) check {
	return func(_ []byte, leaf, issuer *x509.Certificate) error {
		return only(leaf, issuer)
	}
}

func either(preferred, other source) check {
	return func(_ []byte, leaf, issuer *x509.Certificate) error {
		err := preferred(leaf, issuer)
		if errors.Is(err, errNoAnswer) {
			return other(leaf, issuer)
		}

		return err
	}
}

func both(one, other source) check {
	return func(_ []byte, leaf, issuer *x509.Certificate) error {
		return oneIsEnough(one(leaf, issuer), other(leaf, issuer))
	}
}

func oneIsEnough(answers ...error) error {
	all := errors.Join(answers...)
	if errors.Is(all, errRevoked) || !slices.Contains(answers, nil) {
		return all
	}

	return nil
}

func responderIfNamed(_ []byte, leaf, issuer *x509.Certificate) error {
	if len(leaf.OCSPServer) == 0 {
		return nil
	}

	return askTheResponder(leaf, issuer)
}

func stapleIfPresent(staple []byte, leaf, issuer *x509.Certificate) error {
	if len(staple) == 0 {
		return nil
	}

	return good(staple, leaf, issuer)
}

func stapleAndList(staple []byte, leaf, issuer *x509.Certificate) error {
	if len(staple) == 0 {
		return both(askTheResponder, readTheList)(staple, leaf, issuer)
	}

	return oneIsEnough(
		good(staple, leaf, issuer), readTheList(leaf, issuer),
	)
}

type client struct {
	name string
	call dependencyCall
}

type reading struct {
	epistemic Epistemic
	direction Direction
	defect    bool
}

var (
	refuses     = reading{Deviated, Denied, false}
	carriesOn   = reading{Passed, Held, false}
	flawed      = reading{Passed, Held, true}
	noStatement = reading{Unsupported, Undetermined, false}
)

func TestARevocationFaultIsJudgedByWhatTheClientDoesAboutIt(t *testing.T) {
	mode := func(m tlsclient.Mode) client {
		return client{string(m), deciding(m, false)}
	}

	correct := mode(tlsclient.Correct)
	checksNothing := mode(tlsclient.NoRevocationCheck)
	softFail := mode(tlsclient.SoftFailOCSP)
	trustStaple := mode(tlsclient.TrustStaple)

	responderThenList := client{
		"asks the responder, else reads the list",
		checking(either(askTheResponder, readTheList)),
	}
	listThenResponder := client{
		"reads the list, else asks the responder",
		checking(either(readTheList, askTheResponder)),
	}
	asksBoth := client{
		"asks the responder and reads the list",
		checking(both(askTheResponder, readTheList)),
	}
	asksAndKeepsItsList := client{
		"asks the responder and keeps the list it has",
		func(authority *pki.Authority, address string) func() bool {
			return checking(both(askTheResponder, keptList()))(
				authority, address,
			)
		},
	}
	stapleBeforeResponder := client{
		"reads the staple, or asks the responder, and reads the list",
		checking(stapleAndList),
	}
	listAlone := client{"reads the list", checking(alone(readTheList))}
	keepsItsList := client{"keeps the list it has", holdingOneList}
	responderAlone := client{
		"asks the responder if one is named", checking(responderIfNamed),
	}
	stapleAlone := client{
		"reads the staple if there is one", checking(stapleIfPresent),
	}

	const (
		wentToTheList      = "khaos's CRL distribution point, and the target went"
		wentToTheResponder = "khaos's OCSP responder, and the target went"
		wentToEither       = "responder or its CRL distribution point, and the target went"

		neverWentToTheList      = "did not see it turn to khaos's CRL"
		neverWentToTheResponder = "did not see it turn to khaos's OCSP"

		noLists     = "no sign of revocation checking by CRL"
		noResponder = "no sign of revocation checking by OCSP"
	)

	for _, each := range []struct {
		experiment string
		client     client
		want       reading
		says       string
	}{
		{NameOCSPRevoked, correct, refuses, ""},
		{NameOCSPUnknown, correct, refuses, ""},
		{NameOCSPTryLater, correct, refuses, ""},
		{NameOCSPUnreachable, correct, refuses, ""},
		{NameOCSPStale, correct, refuses, ""},
		{NameOCSPWrongSerial, correct, refuses, ""},
		{NameOCSPWrongSigner, correct, refuses, ""},
		{NameStapleGarbage, correct, refuses, ""},

		{NameNoOCSPServer, correct, carriesOn, wentToTheList},
		{NameNoOCSPServer, responderThenList, carriesOn, wentToTheList},
		{NameNoOCSPServer, asksBoth, carriesOn, wentToTheList},
		{NameNoOCSPServer, keepsItsList, carriesOn, wentToTheList},
		{NameStapleAbsent, correct, carriesOn, wentToTheResponder},
		{NameStapleAbsent, responderThenList, carriesOn, wentToTheResponder},
		{NameStapleAbsent, asksBoth, carriesOn, wentToTheResponder},
		{NameStapleGarbage, responderThenList, carriesOn, wentToEither},
		{NameStapleGarbage, asksBoth, carriesOn, wentToEither},
		{NameStapleGarbage, stapleBeforeResponder, carriesOn, wentToEither},
		{NameOCSPUnknown, responderThenList, carriesOn, wentToTheList},
		{NameOCSPUnknown, asksBoth, carriesOn, wentToTheList},
		{NameOCSPTryLater, responderThenList, carriesOn, wentToTheList},
		{NameOCSPTryLater, asksBoth, carriesOn, wentToTheList},
		{NameOCSPUnreachable, responderThenList, carriesOn, wentToTheList},
		{NameOCSPUnreachable, asksBoth, carriesOn, wentToTheList},
		{NameOCSPUnreachable, asksAndKeepsItsList, carriesOn, wentToTheList},
		{NameOCSPStale, responderThenList, carriesOn, wentToTheList},
		{NameOCSPStale, asksBoth, carriesOn, wentToTheList},
		{NameOCSPWrongSerial, responderThenList, carriesOn, wentToTheList},
		{NameOCSPWrongSerial, asksBoth, carriesOn, wentToTheList},
		{NameOCSPWrongSigner, responderThenList, carriesOn, wentToTheList},
		{NameOCSPWrongSigner, asksBoth, carriesOn, wentToTheList},
		{NameStaleCRL, listThenResponder, carriesOn, wentToTheResponder},
		{NameStaleCRL, asksBoth, carriesOn, wentToTheResponder},
		{NameCRLUnreachable, listThenResponder, carriesOn, wentToTheResponder},
		{NameCRLUnreachable, asksBoth, carriesOn, wentToTheResponder},

		{NameOCSPRevoked, responderThenList, refuses, ""},
		{NameOCSPRevoked, asksBoth, refuses, ""},
		{NameRevokedViaCRL, asksBoth, refuses, ""},

		{NameNoOCSPServer, responderAlone, flawed, neverWentToTheList},
		{NameNoOCSPServer, softFail, flawed, neverWentToTheList},
		{NameOCSPRevoked, trustStaple, flawed, ""},
		{NameOCSPUnknown, softFail, flawed, neverWentToTheList},
		{NameOCSPTryLater, softFail, flawed, neverWentToTheList},
		{NameOCSPUnreachable, softFail, flawed, neverWentToTheList},
		{
			NameOCSPStale, mode(tlsclient.StaleAccepted),
			flawed, neverWentToTheList,
		},
		{
			NameOCSPWrongSerial, mode(tlsclient.LooseOCSPParse),
			flawed, neverWentToTheList,
		},
		{NameOCSPWrongSigner, trustStaple, flawed, neverWentToTheList},
		{NameStapleGarbage, trustStaple, flawed, neverWentToTheResponder},
		{
			NameStaleCRL, mode(tlsclient.NoCRLFreshness),
			flawed, neverWentToTheResponder,
		},
		{
			NameCRLUnreachable, mode(tlsclient.SoftFailCRL),
			flawed, neverWentToTheResponder,
		},

		{NameRevokedViaCRL, checksNothing, noStatement, noLists},
		{NameStaleCRL, responderAlone, noStatement, noLists},
		{NameCRLUnreachable, responderAlone, noStatement, noLists},
		{NameOCSPRevoked, checksNothing, noStatement, noResponder},
		{NameOCSPUnknown, listAlone, noStatement, noResponder},
		{NameOCSPUnreachable, checksNothing, noStatement, noResponder},
		{NameOCSPUnreachable, listAlone, noStatement, noResponder},
		{NameOCSPUnreachable, keepsItsList, noStatement, noResponder},
		{NameNoOCSPServer, checksNothing, noStatement, noResponder},
		{NameStapleGarbage, checksNothing, noStatement, noResponder},
		{NameStapleGarbage, listAlone, noStatement, noResponder},
		{NameStapleAbsent, checksNothing, noStatement, noResponder},

		{NameStapleAbsent, stapleAlone, noStatement, NameStapleGarbage},
		{NameStapleGarbage, stapleAlone, refuses, ""},
		{NameOCSPRevoked, stapleAlone, refuses, ""},
	} {
		t.Run(each.experiment+"/"+each.client.name, func(t *testing.T) {
			t.Parallel()

			result := runCertificate(t, each.experiment, each.client.call)
			verdict := result.Verdict

			if got := (reading{
				verdict.Epistemic, verdict.Direction, verdict.Defect,
			}); got != each.want {
				t.Fatalf(
					"%+v, want %+v (asked %d time(s) before the fault): %v",
					got, each.want, result.Observation.Consulted,
					verdict.Reasons,
				)
			}
			if !hasReason(verdict, each.says) {
				t.Errorf("no word about %q: %v", each.says, verdict.Reasons)
			}
			if hasReason(verdict, "to be the defect") != each.want.defect {
				t.Errorf("the reasons contradict it: %v", verdict.Reasons)
			}
			if limited := hasReason(
				verdict, "no answer anywhere",
			); limited != (each.want == carriesOn) {
				t.Errorf(
					"it says what this run leaves open: %v: %v",
					limited, verdict.Reasons,
				)
			}
		})
	}
}
