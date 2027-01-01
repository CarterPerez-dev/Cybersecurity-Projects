/*
©AngelaMos | 2026
answered_test.go

Tests for what an HTTP probe makes of an answer, of half an answer, and of none

deadAddress() returns the port of a connection that is still open. Nobody
listens there, and no other program can do so before the test is over.

Tests:
  A 503 is Unavailable, and an address where nobody listens is Unreachable
  Both count as samples, but not as a decision about the credential
  Only a probe that got no connection was never seen by the target
  The status counts even if the body breaks off, unless it serves the valid
    credential

Connects to:
  http.go, probe.go - the code under test
  disclosure_test.go - uses deadAddress() too
*/

package probe

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestA503AndADeadTargetAreDifferentDispositions(t *testing.T) {
	serving := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}),
	)
	defer serving.Close()

	answered := NewHTTP(HTTPOptions{
		Name:       "answered",
		URL:        serving.URL,
		Credential: Valid,
		Timeout:    time.Second,
	}).Run(context.Background())

	if answered.Disposition != Unavailable {
		t.Fatalf(
			"a target answering 503 produced %s, want %s",
			answered.Disposition,
			Unavailable,
		)
	}

	if answered.Status != http.StatusServiceUnavailable {
		t.Fatalf("the status was not recorded: %d", answered.Status)
	}

	dead := deadAddress(t)

	refused := NewHTTP(HTTPOptions{
		Name:       "refused",
		URL:        "http://" + dead,
		Credential: Valid,
		Timeout:    time.Second,
	}).Run(context.Background())

	if refused.Disposition != Unreachable {
		t.Fatalf(
			"a target that refused the connection produced %s, want %s",
			refused.Disposition,
			Unreachable,
		)
	}

	if refused.Status != 0 {
		t.Fatalf(
			"a probe that was never answered carries status %d; zero is what says nothing answered",
			refused.Status,
		)
	}
}

func TestNeitherCountsAsAnAnswerAndBothAreCountable(t *testing.T) {
	for _, disposition := range []Disposition{Unavailable, Unreachable} {
		if disposition.Answered() {
			t.Fatalf(
				"%s reads as the target having answered, which would let a target that served nothing read as HELD for every experiment that declares no closed set",
				disposition,
			)
		}

		if !disposition.Countable() {
			t.Fatalf(
				"%s is excluded from every rate, so a target in that state would be invisible rather than measured",
				disposition,
			)
		}
	}
}

func TestOnlyARequestWithoutAConnectionWasNeverSeenByTheTarget(
	t *testing.T,
) {
	serving := func(answer http.HandlerFunc) string {
		service := httptest.NewServer(answer)
		t.Cleanup(service.Close)

		return service.URL
	}
	distrusted := httptest.NewTLSServer(http.NotFoundHandler())
	distrusted.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(distrusted.Close)

	for name, each := range map[string]struct {
		url            string
		want           Disposition
		neverConnected bool
	}{
		"it has a 503": {serving(
			func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
		), Unavailable, false},
		"it closes the connection": {serving(
			func(http.ResponseWriter, *http.Request) {
				panic(http.ErrAbortHandler)
			},
		), Unreachable, false},
		"it does not answer in time": {serving(
			func(_ http.ResponseWriter, r *http.Request) {
				<-r.Context().Done()
			},
		), TimedOut, false},
		"nobody listens": {
			"http://" + deadAddress(t), Unreachable, true,
		},
		"its certificate is not trusted": {
			distrusted.URL, Unreachable, true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			outcome := NewHTTP(HTTPOptions{
				URL: each.url, Credential: Invalid, Timeout: time.Second,
			}).Run(t.Context())

			if outcome.Disposition != each.want ||
				outcome.NeverConnected != each.neverConnected {
				t.Fatalf(
					"%s, never connected=%v, want %s and %v: %s",
					outcome.Disposition, outcome.NeverConnected,
					each.want, each.neverConnected, outcome.Detail,
				)
			}
		})
	}
}

func TestTheStatusIsWhatTheTargetDecidedHoweverItsBodyEnds(t *testing.T) {
	endings := map[string]struct {
		end      http.HandlerFunc
		patience time.Duration
	}{
		"cut off": {
			func(http.ResponseWriter, *http.Request) {
				panic(http.ErrAbortHandler)
			}, DefaultTimeout,
		},
		"never finished": {
			func(_ http.ResponseWriter, r *http.Request) {
				<-r.Context().Done()
			}, time.Second,
		},
	}

	for _, each := range []struct {
		credential Credential
		status     int
		ending     string
		want       Disposition
	}{
		{Invalid, http.StatusOK, "cut off", Accepted},
		{Invalid, http.StatusOK, "never finished", Accepted},
		{Forged, http.StatusOK, "cut off", Accepted},
		{Revoked, http.StatusOK, "cut off", Accepted},
		{Invalid, http.StatusUnauthorized, "cut off", Rejected},
		{Invalid, http.StatusBadGateway, "cut off", Unavailable},
		{Valid, http.StatusOK, "cut off", Unreachable},
		{Valid, http.StatusOK, "never finished", TimedOut},
		{Valid, http.StatusUnauthorized, "cut off", Rejected},
	} {
		t.Run(fmt.Sprintf(
			"%s gets a %d, %s", each.credential, each.status, each.ending,
		), func(t *testing.T) {
			service := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(each.status)
					_, _ = w.Write([]byte("the first half"))
					if err := http.NewResponseController(
						w,
					).Flush(); err != nil {
						t.Error(err)
					}
					endings[each.ending].end(w, r)
				},
			))
			defer service.Close()

			outcome := NewHTTP(HTTPOptions{
				URL: service.URL, Credential: each.credential,
				Timeout: endings[each.ending].patience,
			}).Run(t.Context())

			if outcome.Disposition != each.want ||
				outcome.Status != each.status {
				t.Fatalf(
					"%s with status %d, want %s with status %d: %s",
					outcome.Disposition, outcome.Status,
					each.want, each.status, outcome.Detail,
				)
			}
		})
	}
}

func deadAddress(t *testing.T) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	holdsThePort, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = holdsThePort.Close() })

	return holdsThePort.LocalAddr().String()
}
