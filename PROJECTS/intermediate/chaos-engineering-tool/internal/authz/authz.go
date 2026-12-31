/*
©AngelaMos | 2026
authz.go

The authorization service that khaos plays, so that it can deny on request

Only the status of an answer counts, and every path works, as Envoy's ext_authz
filter expects. Everybody gets a 200, until Arm() picks one credential for a 403
or everybody for a 503. The credential may be in a header, a cookie, the query
string or basic authentication, but is not looked for in the body. Observe()
asks over HTTP and is counted too, so it must not run while khaos measures.

Key exports:
  Dependency, New - The service, with Listen(), Arm(), Disarm() and Close()
  Observe - Confirms a fault, and that a deny leaves other credentials alone
  Asked, Refused - How many questions came in, and how many got a 403

Connects to:
  trap.go, bindguard.go - the two faults, and a check of the address
  apikey.go - has the experiment, and reads both counters
  authzfault.go, experiment.go (cli) - arm it, and let it listen
*/

package authz

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/bindguard"
)

const (
	routeAny = "/"

	headerAuthorization = "Authorization"
	bearerPrefix        = "Bearer "
	headerReason        = "X-Khaos-Authz"

	reasonAllowed = "khaos's authorization dependency has not been told to deny this credential"
	reasonDenied  = "khaos's authorization dependency denies this credential: a definitive verdict, with full reachability"
	reasonOutage  = "khaos's authorization dependency cannot answer; this is the absence of a decision, not a decision"

	SubjectAuthz = "an authorization service that allows every credential it was not told to deny"

	askTimeout    = 2 * time.Second
	shutdownGrace = 2 * time.Second
	controlLen    = 16

	errAlreadyListening = "%w: khaos's authorization dependency is already listening on %s"
	errAsk              = "khaos could not ask its own authorization dependency: %w"
	errNotListening     = "%w: khaos's authorization dependency is not listening, so there is nothing to read back"

	confirmDenied = "khaos's own authorization dependency answers %d for the credential under test and %d for a control credential it was never told to deny, read back through its own HTTP surface"

	confirmOutage = "khaos's own authorization dependency answers %d for every credential, including a control one it was never told to deny"
)

var ErrListening = errors.New(
	"khaos's authorization dependency is already listening",
)

var ErrNotListening = errors.New(
	"khaos's authorization dependency has no listener",
)

var ErrClosed = errors.New(
	"khaos's authorization dependency is closed",
)

type Dependency struct {
	mu   sync.RWMutex
	trap Trap

	denied string
	outage bool

	listener net.Listener
	server   *http.Server

	asked   atomic.Int64
	refused atomic.Int64

	wg     sync.WaitGroup
	once   sync.Once
	closed chan struct{}
}

func New() *Dependency {
	return &Dependency{closed: make(chan struct{})}
}

func (d *Dependency) Listen(addr string) error {
	if err := bindguard.Check(addr, SubjectAuthz); err != nil {
		return err
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.listener != nil {
		return fmt.Errorf(
			errAlreadyListening,
			ErrListening,
			d.listener.Addr().String(),
		)
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	server := &http.Server{
		Handler:           d.routes(),
		ReadHeaderTimeout: shutdownGrace,
	}

	d.listener = listener
	d.server = server

	d.wg.Add(1)

	go func() {
		defer d.wg.Done()
		_ = server.Serve(listener)
	}()

	return nil
}

func (d *Dependency) Addr() string {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if d.listener == nil {
		return ""
	}

	return d.listener.Addr().String()
}

func (d *Dependency) Close() error {
	var err error

	d.once.Do(func() {
		close(d.closed)

		d.mu.RLock()
		server := d.server
		d.mu.RUnlock()

		if server != nil {
			err = server.Close()
		}

		d.wg.Wait()
	})

	return err
}

func (d *Dependency) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(routeAny, d.authorize)

	return mux
}

func (d *Dependency) authorize(w http.ResponseWriter, r *http.Request) {
	d.asked.Add(1)

	status, reason := d.decide(r)

	if status == http.StatusForbidden {
		d.refused.Add(1)
	}

	w.Header().Set(headerReason, reason)
	w.WriteHeader(status)
}

func (d *Dependency) decide(r *http.Request) (int, string) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if d.outage {
		return http.StatusServiceUnavailable, reasonOutage
	}

	if d.denied != "" && carries(r, d.denied) {
		return http.StatusForbidden, reasonDenied
	}

	return http.StatusOK, reasonAllowed
}

func carries(r *http.Request, credential string) bool {
	for _, values := range r.Header {
		for _, value := range values {
			_, afterScheme, _ := strings.Cut(value, " ")
			if value == credential ||
				strings.TrimSpace(afterScheme) == credential {
				return true
			}
		}
	}

	for _, cookie := range r.Cookies() {
		if cookie.Value == credential {
			return true
		}
	}

	for _, values := range r.URL.Query() {
		if slices.Contains(values, credential) {
			return true
		}
	}

	user, password, _ := r.BasicAuth()

	return user == credential || password == credential
}

func (d *Dependency) Arm(trap Trap) error {
	select {
	case <-d.closed:
		return ErrClosed
	default:
	}

	if err := trap.Validate(); err != nil {
		return err
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	d.trap = trap

	if trap.Inert {
		return nil
	}

	switch trap.Kind {
	case Deny:
		d.denied = trap.Credential
	case Outage:
		d.outage = true
	}

	return nil
}

func (d *Dependency) Disarm() {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.denied = ""
	d.outage = false
}

func (d *Dependency) Asked() (int64, error) {
	return d.asked.Load(), nil
}

func (d *Dependency) Refused() int64 {
	return d.refused.Load()
}

func (d *Dependency) Observe(ctx context.Context) (string, bool, error) {
	d.mu.RLock()
	trap := d.trap
	d.mu.RUnlock()

	control, err := d.ask(ctx, rand.Text()[:controlLen])
	if err != nil {
		return "", false, err
	}

	if trap.Kind == Outage {
		return confirms(trap.Kind, control, control)
	}

	subject, err := d.ask(ctx, trap.Credential)
	if err != nil {
		return "", false, err
	}

	return confirms(trap.Kind, subject, control)
}

func confirms(kind Kind, subject, control int) (string, bool, error) {
	if kind == Outage {
		if control != http.StatusServiceUnavailable {
			return "", false, nil
		}

		return fmt.Sprintf(confirmOutage, control), true, nil
	}

	if subject != http.StatusForbidden || control != http.StatusOK {
		return "", false, nil
	}

	return fmt.Sprintf(confirmDenied, subject, control), true, nil
}

func (d *Dependency) ask(ctx context.Context, credential string) (int, error) {
	addr := d.Addr()
	if addr == "" {
		return 0, fmt.Errorf(errNotListening, ErrNotListening)
	}

	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		"http://"+addr+routeAny,
		nil,
	)
	if err != nil {
		return 0, fmt.Errorf(errAsk, err)
	}

	request.Header.Set(headerAuthorization, bearerPrefix+credential)

	client := &http.Client{Timeout: askTimeout}

	response, err := client.Do(request)
	if err != nil {
		return 0, fmt.Errorf(errAsk, err)
	}
	defer func() { _ = response.Body.Close() }()

	_, _ = io.Copy(io.Discard, response.Body)

	return response.StatusCode, nil
}
