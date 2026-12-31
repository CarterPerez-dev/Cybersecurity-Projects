/*
©AngelaMos | 2026
control.go

The HTTP side of the resolver, through which khaos arms and lifts a fault

The target is on the same network, so every route except /healthz wants a nonce,
and a resolver that has none refuses them all. The target can read /healthz as
well, so that one says nothing about the fault. A reply tells what is armed,
which does not prove that a client gets it. An experiment moves an address with
/arm, and only tests use /rotate.

Key exports:
  ServeControl, ControlAddr - Start listening, and say at which address
  Health, Rotation - The reply of /healthz, and the request for /rotate
  ControlPort, NonceHeader, NonceBytes - What it takes to send a request

Connects to:
  resolver.go - has Arm(), Disarm(), Rotate() and Stats(), which do the work
  client.go - sends the requests
  resolvercmd.go, resolver.go (khaos-range) - start it with the DNS server
  resolver.go (dockerx) - builds the URL with ControlPort
*/

package dnsrv

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

const (
	ControlPort = 9053

	NonceHeader = "X-Khaos-Nonce"

	NonceBytes = 16

	PathArm     = "/arm"
	PathDisarm  = "/disarm"
	PathRotate  = "/rotate"
	PathState   = "/state"
	PathHealthz = "/healthz"

	controlReadTimeout   = 5 * time.Second
	controlWriteTimeout  = 5 * time.Second
	controlHeaderTimeout = 3 * time.Second
	controlBodyLimit     = 4 << 10
)

const (
	errControlBind  = "bind the resolver's control surface on %s: %w"
	errControlUp    = "%w: this resolver's control surface is already serving"
	errControlReply = "encode the control reply: %w"
)

var ErrControlServing = errors.New(
	"that resolver's control surface is already serving",
)

type Health struct {
	OK       bool   `json:"ok"`
	Upstream string `json:"upstream"`
	Control  string `json:"control"`
}

func (r *Resolver) ServeControl(listen string) error {
	if listen == "" {
		listen = fmt.Sprintf(":%d", ControlPort)
	}

	mux := http.NewServeMux()
	mux.HandleFunc(PathHealthz, r.handleHealth)
	mux.HandleFunc(PathState, r.guard(r.handleState))
	mux.HandleFunc(PathArm, r.guard(r.handleArm))
	mux.HandleFunc(PathDisarm, r.guard(r.handleDisarm))
	mux.HandleFunc(PathRotate, r.guard(r.handleRotate))

	server := &http.Server{
		Handler:           mux,
		ReadTimeout:       controlReadTimeout,
		WriteTimeout:      controlWriteTimeout,
		ReadHeaderTimeout: controlHeaderTimeout,
	}

	listener, err := net.Listen(tcpNet, listen)
	if err != nil {
		return fmt.Errorf(errControlBind, listen, err)
	}

	r.mu.Lock()
	if r.control != nil {
		r.mu.Unlock()
		_ = listener.Close()
		return fmt.Errorf(errControlUp, ErrControlServing)
	}
	r.control = server
	r.controlAddr = listener.Addr().String()
	r.mu.Unlock()

	go func() {
		_ = server.Serve(listener)
	}()

	return nil
}

func (r *Resolver) ControlAddr() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.controlAddr
}

func (r *Resolver) shutdownControl() error {
	r.mu.Lock()
	server := r.control
	r.control = nil
	r.controlAddr = ""
	r.mu.Unlock()

	if server == nil {
		return nil
	}

	return server.Close()
}

func (r *Resolver) guard(
	next func(http.ResponseWriter, *http.Request),
) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get(NonceHeader) != r.cfg.Nonce || r.cfg.Nonce == "" {
			r.countDenied()
			http.Error(
				w,
				http.StatusText(http.StatusForbidden),
				http.StatusForbidden,
			)
			return
		}

		r.countControl()
		next(w, req)
	}
}

func (r *Resolver) handleHealth(w http.ResponseWriter, _ *http.Request) {
	r.writeJSON(w, Health{
		OK:       true,
		Upstream: r.cfg.Upstream,
		Control:  r.cfg.Control,
	})
}

func (r *Resolver) handleState(w http.ResponseWriter, _ *http.Request) {
	r.writeJSON(w, r.Stats())
}

func (r *Resolver) handleRotate(w http.ResponseWriter, req *http.Request) {
	var rotation Rotation

	decoder := json.NewDecoder(
		http.MaxBytesReader(w, req.Body, controlBodyLimit),
	)
	if err := decoder.Decode(&rotation); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	previous, err := r.Rotate(rotation.Name, rotation.Address)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}

	stats := r.Stats()
	stats.Rotated = previous

	r.writeJSON(w, stats)
}

type Rotation struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

func (r *Resolver) handleArm(w http.ResponseWriter, req *http.Request) {
	var trap Trap

	decoder := json.NewDecoder(
		http.MaxBytesReader(w, req.Body, controlBodyLimit),
	)
	if err := decoder.Decode(&trap); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if err := r.Arm(trap); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}

	r.writeJSON(w, r.Stats())
}

func (r *Resolver) handleDisarm(w http.ResponseWriter, _ *http.Request) {
	r.Disarm()
	r.writeJSON(w, r.Stats())
}

func (r *Resolver) writeJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(w).Encode(payload); err != nil {
		r.countError()
	}
}

func (r *Resolver) countControl() {
	r.mu.Lock()
	r.controls++
	r.mu.Unlock()
}

func (r *Resolver) countDenied() {
	r.mu.Lock()
	r.denied++
	r.mu.Unlock()
}
