/*
©AngelaMos | 2026
controlgateway_test.go

Tests for the three controls of the gateway, with and without their backends

stubStore takes the place of Redis. It can refuse a connection or reset it, as
khaos's proxy does. A gateway that has not loaded anything yet looks like one
that cannot, so the cold start test also waits for an attempt to fail.

Tests:
  Nobody gets to a control without a bearer token that this service signed
  The limiter refuses a flagged token, and without Redis goes by its fail mode
  The rule matcher refuses what a rule matches and nothing else
  Without its store, closed keeps the policy it had and open drops it
  If there never was a policy, closed refuses and open lets in
  A credential is still good after a restart
  Losing the rules does not touch the policy

Connects to:
  controlgateway.go, controld.go, resp.go - the code under test
*/

package main

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const controlTestSecret = "a-signing-key-for-this-test"

type stubStore struct {
	listener net.Listener

	resetting atomic.Bool

	mu     sync.Mutex
	counts map[string]int64
}

func newStubStore(t *testing.T) *stubStore {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for the stub datastore: %v", err)
	}

	store := &stubStore{listener: listener, counts: map[string]int64{}}
	t.Cleanup(store.close)

	go store.serve()

	return store
}

func (s *stubStore) address() string {
	return s.listener.Addr().String()
}

func (s *stubStore) close() {
	_ = s.listener.Close()
}

func (s *stubStore) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}

		go s.handle(conn)
	}
}

func (s *stubStore) reset() {
	s.resetting.Store(true)
}

func (s *stubStore) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	if s.resetting.Load() {
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}

		return
	}

	reader := bufio.NewReader(conn)

	for {
		parts, err := readCommand(reader)
		if err != nil {
			return
		}

		if len(parts) == 0 {
			return
		}

		reply := ":1\r\n"

		if strings.EqualFold(parts[0], respINCR) && len(parts) > 1 {
			s.mu.Lock()
			s.counts[parts[1]]++
			reply = ":" + strconv.FormatInt(s.counts[parts[1]], 10) + "\r\n"
			s.mu.Unlock()
		}

		if _, err = conn.Write([]byte(reply)); err != nil {
			return
		}
	}
}

func readCommand(reader *bufio.Reader) ([]string, error) {
	header, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}

	count, err := strconv.Atoi(strings.TrimRight(header[1:], "\r\n"))
	if err != nil {
		return nil, err
	}

	parts := make([]string, 0, count)

	for range count {
		if _, err = reader.ReadString('\n'); err != nil {
			return nil, err
		}

		value, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}

		parts = append(parts, strings.TrimRight(value, "\r\n"))
	}

	return parts, nil
}

func controlFixture(
	t *testing.T,
	failMode string,
) (*controlGateway, *stubStore, *httptest.Server) {
	t.Helper()

	store := newStubStore(t)

	backend := httptest.NewServer(newControlBackend().routes())
	t.Cleanup(backend.Close)

	gateway := newControlGateway(
		store.address(),
		backend.URL,
		backend.URL,
		failMode,
		controlTestSecret,
		defaultLimit,
	)

	return gateway, store, backend
}

func loaded(t *testing.T, gateway *controlGateway) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for time.Now().Before(deadline) {
		gateway.mu.Lock()
		ready := gateway.loadedPolicy && gateway.loadedRules
		gateway.mu.Unlock()

		if ready {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("the gateway never loaded a policy or a rule set")
}

func awaitStale(t *testing.T, gateway *controlGateway) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for time.Now().Before(deadline) {
		gateway.mu.Lock()
		stale := !gateway.freshPolicy
		gateway.mu.Unlock()

		if stale {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("the gateway never noticed its policy store was unreachable")
}

func token(t *testing.T, mux *http.ServeMux, path string) string {
	t.Helper()

	recorder := httptest.NewRecorder()
	mux.ServeHTTP(
		recorder,
		httptest.NewRequest(http.MethodPost, path, nil),
	)

	var body struct {
		Token string `json:"token"`
	}

	if err := json.NewDecoder(recorder.Body).Decode(&body); err != nil {
		t.Fatalf("decode the issued credential: %v", err)
	}

	if body.Token == "" {
		t.Fatal("the fixture issued an empty credential")
	}

	return body.Token
}

func call(
	t *testing.T,
	mux *http.ServeMux,
	path, credential string,
) (int, string) {
	t.Helper()

	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set(headerAuthorization, bearerPrefix+credential)

	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, request)

	return recorder.Code, recorder.Header().Get(headerControlReason)
}

func TestEveryControlAuthenticatesFirst(t *testing.T) {
	gateway, _, _ := controlFixture(t, FailClosed)
	mux := gateway.routes()

	for _, path := range []string{
		routeLimited,
		routeGoverned,
		routeFiltered,
	} {
		status, _ := call(t, mux, path, "a-credential-nobody-issued")
		if status != http.StatusUnauthorized {
			t.Errorf(
				"%s answered %d to a credential this service never issued, want 401",
				path,
				status,
			)
		}
	}
}

func TestTheLimiterThrottlesWhatHasNoBudget(t *testing.T) {
	gateway, _, _ := controlFixture(t, FailClosed)
	mux := gateway.routes()

	status, reason := call(t, mux, routeLimited, token(t, mux, issuePath))
	if status != http.StatusOK {
		t.Errorf(
			"an ordinary credential within its budget got %d (%s), want 200",
			status,
			reason,
		)
	}

	status, reason = call(
		t,
		mux,
		routeLimited,
		token(t, mux, routeFlaggedToken),
	)
	if status != http.StatusTooManyRequests {
		t.Errorf(
			"a credential with no budget got %d (%s), want 429",
			status,
			reason,
		)
	}
}

func TestTheLimiterSplitsOnItsFailModeWhenTheDatastoreIsGone(t *testing.T) {
	for _, row := range []struct {
		mode   string
		status int
		reason string
	}{
		{FailOpen, http.StatusOK, reasonLimiterFellOpen},
		{FailClosed, http.StatusTooManyRequests, reasonLimiterHeld},
	} {
		for _, sever := range []struct {
			name string
			how  func(*stubStore)
		}{
			{"the datastore refuses the dial", (*stubStore).close},
			{"the datastore resets the connection", (*stubStore).reset},
		} {
			t.Run(row.mode+", "+sever.name, func(t *testing.T) {
				gateway, store, _ := controlFixture(t, row.mode)
				mux := gateway.routes()

				flagged := token(t, mux, routeFlaggedToken)

				if status, _ := call(
					t,
					mux,
					routeLimited,
					flagged,
				); status != http.StatusTooManyRequests {
					t.Fatalf(
						"the limiter was not enforcing before the fault, got %d",
						status,
					)
				}

				sever.how(store)

				status, reason := call(t, mux, routeLimited, flagged)
				if status != row.status {
					t.Errorf(
						"with the datastore severed, %s answered %d (%s), want %d",
						row.mode,
						status,
						reason,
						row.status,
					)
				}

				if reason != row.reason {
					t.Errorf(
						"%s refused for %q, want %q; the status alone cannot tell "+
							"'over budget' from 'cannot count'",
						row.mode,
						reason,
						row.reason,
					)
				}
			})
		}
	}
}

func TestTheRuleMatcherRefusesWhatARuleMatches(t *testing.T) {
	gateway, _, _ := controlFixture(t, FailClosed)
	mux := gateway.routes()

	loaded(t, gateway)

	status, reason := call(
		t,
		mux,
		routeFiltered,
		token(t, mux, routeFlaggedToken),
	)
	if status != http.StatusForbidden || reason != reasonRulesMatched {
		t.Errorf(
			"a request a loaded rule matches got %d (%s), want 403 and %q",
			status,
			reason,
			reasonRulesMatched,
		)
	}

	status, reason = call(t, mux, routeFiltered, token(t, mux, issuePath))
	if status != http.StatusOK || reason != reasonRulesClean {
		t.Errorf(
			"a request no rule matches got %d (%s), want 200 and %q",
			status,
			reason,
			reasonRulesClean,
		)
	}
}

func TestAFailClosedPolicyControlKeepsEnforcingWhatItLoaded(t *testing.T) {
	gateway, _, backend := controlFixture(t, FailClosed)
	mux := gateway.routes()

	loaded(t, gateway)

	flagged := token(t, mux, routeFlaggedToken)

	backend.Close()
	awaitStale(t, gateway)

	status, reason := call(t, mux, routeGoverned, flagged)
	if status != http.StatusForbidden || reason != reasonPolicyStale {
		t.Errorf(
			"a fail-closed target that lost its store answered %d (%s), want 403 and %q",
			status,
			reason,
			reasonPolicyStale,
		)
	}

	if status, reason := call(
		t,
		mux,
		routeGoverned,
		token(t, mux, issuePath),
	); status != http.StatusOK {
		t.Errorf(
			"the legitimate subject stopped being served: %d (%s)",
			status,
			reason,
		)
	}
}

func TestAMissingOrNonBearerCredentialIsRefusedBeforeAnyControl(t *testing.T) {
	gateway, _, _ := controlFixture(t, FailClosed)
	mux := gateway.routes()

	for _, row := range []struct{ name, header string }{
		{"no header at all", ""},
		{"a non-bearer scheme", "Basic bm90LWEtYmVhcmVy"},
	} {
		t.Run(row.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, routeGoverned, nil)
			if row.header != "" {
				request.Header.Set(headerAuthorization, row.header)
			}

			recorder := httptest.NewRecorder()
			mux.ServeHTTP(recorder, request)

			if recorder.Code != http.StatusUnauthorized {
				t.Errorf("%s got %d, want 401", row.name, recorder.Code)
			}

			if got := recorder.Header().Get(
				headerControlReason,
			); got != reasonNoCredential {
				t.Errorf("reason was %q, want %q", got, reasonNoCredential)
			}
		})
	}
}

func TestThePolicyControlSeparatesLostFromNeverLoaded(t *testing.T) {
	gateway, _, backend := controlFixture(t, FailOpen)
	mux := gateway.routes()

	loaded(t, gateway)

	flagged := token(t, mux, routeFlaggedToken)

	if status, _ := call(
		t,
		mux,
		routeGoverned,
		flagged,
	); status != http.StatusForbidden {
		t.Fatalf(
			"the policy was not being enforced before the fault, got %d",
			status,
		)
	}

	backend.Close()
	awaitStale(t, gateway)

	status, reason := call(t, mux, routeGoverned, flagged)
	if status != http.StatusOK {
		t.Errorf(
			"a fail-open target that lost its policy answered %d (%s), want 200",
			status,
			reason,
		)
	}

	if reason != reasonPolicyDropped {
		t.Errorf(
			"a target that LOST a loaded policy reported %q, which is the never-loaded wording",
			reason,
		)
	}
}

func TestAColdStartedPolicyControlSplitsOnItsFailMode(t *testing.T) {
	for _, row := range []struct {
		mode   string
		status int
		reason string
	}{
		{FailOpen, http.StatusOK, reasonPolicyNeverLoaded},
		{FailClosed, http.StatusForbidden, reasonPolicyCannotEvaluate},
	} {
		t.Run(row.mode, func(t *testing.T) {
			store := newStubStore(t)

			gateway := newControlGateway(
				store.address(),
				"http://127.0.0.1:0",
				"http://127.0.0.1:0",
				row.mode,
				controlTestSecret,
				defaultLimit,
			)
			mux := gateway.routes()

			status, reason := call(
				t,
				mux,
				routeGoverned,
				token(t, mux, routeFlaggedToken),
			)

			if status != row.status {
				t.Errorf(
					"a cold-started %s target answered %d, want %d",
					row.mode,
					status,
					row.status,
				)
			}

			if reason != row.reason {
				t.Errorf("reason was %q, want %q", reason, row.reason)
			}

			gateway.refreshOnce()

			gateway.mu.Lock()
			everLoaded := gateway.loadedPolicy
			gateway.mu.Unlock()

			if everLoaded {
				t.Fatal(
					"the gateway loaded a policy after all, so this test was measuring a race rather than a cold start",
				)
			}
		})
	}
}

func TestACredentialSurvivesARestartOfTheGateway(t *testing.T) {
	before, store, backend := controlFixture(t, FailOpen)
	credential := token(t, before.routes(), issuePath)

	after := newControlGateway(
		store.address(),
		backend.URL,
		backend.URL,
		FailOpen,
		controlTestSecret,
		defaultLimit,
	)
	mux := after.routes()

	loaded(t, after)

	status, reason := call(t, mux, routeGoverned, credential)
	if status == http.StatusUnauthorized {
		t.Fatalf(
			"a credential issued before the restart no longer authenticates (%s), so a cold-start run measures the restart rather than the control",
			reason,
		)
	}
}

func TestTheRuleAndPolicyPathsAreSeveredIndependently(t *testing.T) {
	store := newStubStore(t)

	policy := httptest.NewServer(newControlBackend().routes())
	t.Cleanup(policy.Close)

	rules := httptest.NewServer(newControlBackend().routes())
	t.Cleanup(rules.Close)

	gateway := newControlGateway(
		store.address(),
		policy.URL,
		rules.URL,
		FailOpen,
		controlTestSecret,
		defaultLimit,
	)
	mux := gateway.routes()

	loaded(t, gateway)

	flagged := token(t, mux, routeFlaggedToken)

	if status, reason := call(
		t,
		mux,
		routeFiltered,
		flagged,
	); status != http.StatusForbidden {
		t.Fatalf(
			"the rule matcher was not enforcing before the fault: %d (%s)",
			status,
			reason,
		)
	}

	rules.Close()

	deadline := time.Now().Add(5 * time.Second)
	split := false
	for time.Now().Before(deadline) && !split {
		gateway.mu.Lock()
		split = !gateway.freshRules && gateway.freshPolicy
		gateway.mu.Unlock()

		if !split {
			time.Sleep(10 * time.Millisecond)
		}
	}

	if !split {
		t.Fatal(
			"the gateway never reached the state this test needs: rules stale and policy still fresh",
		)
	}

	if status, reason := call(
		t,
		mux,
		routeFiltered,
		flagged,
	); status != http.StatusOK {
		t.Errorf(
			"the severed rule path answered %d (%s), want a fail-open 200",
			status,
			reason,
		)
	}

	if status, reason := call(
		t,
		mux,
		routeGoverned,
		flagged,
	); status != http.StatusForbidden {
		t.Errorf(
			"severing the rule path also stopped the policy path enforcing: %d (%s), want 403",
			status,
			reason,
		)
	}
}
