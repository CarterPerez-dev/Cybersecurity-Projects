/*
©AngelaMos | 2026
handler.go

Answers whether the backend runs and whether it can work

/healthz and /livez only show that the process answers. /readyz also pings
Postgres and Redis, and answers 503 if one of them fails. Anybody can ask, so
the answer says only which one it is. The reason goes into the log, once when an
outage begins and not for every request. Once a shutdown has begun, all three
answer 503.

Key exports:
  Handler, NewHandler - The three routes
  Handler.BeginShutdown - From then on they answer 503
  IsProbe - Whether a request goes to one of the three
  Checker - What /readyz can ping

Connects to:
  server.go - calls BeginShutdown() before it stops the HTTP server
  main.go (canary) - mounts the routes and leaves them out of the traces
  main.go (healthcheck) - asks /healthz inside the container
  database.go, redis.go - implement Checker
*/

package health

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
)

const (
	pathHealthz = "/healthz"
	pathLivez   = "/livez"
	pathReadyz  = "/readyz"

	pingTimeout = 5 * time.Second
)

type Checker interface {
	Ping(ctx context.Context) error
}

type dependency struct {
	Checker
	name string
	away atomic.Bool
}

type Handler struct {
	logger       *slog.Logger
	dependencies []*dependency
	shutdown     atomic.Bool
}

func NewHandler(logger *slog.Logger, db, redis Checker) *Handler {
	return &Handler{
		logger: logger,
		dependencies: []*dependency{
			{Checker: db, name: "database"},
			{Checker: redis, name: "redis"},
		},
	}
}

func (h *Handler) RegisterRoutes(r chi.Router) {
	r.Get(pathHealthz, h.Liveness)
	r.Get(pathLivez, h.Liveness)
	r.Get(pathReadyz, h.Readiness)
}

func IsProbe(r *http.Request) bool {
	switch r.URL.Path {
	case pathHealthz, pathLivez, pathReadyz:
		return true
	}
	return false
}

func (h *Handler) BeginShutdown() {
	h.shutdown.Store(true)
}

func (h *Handler) Liveness(w http.ResponseWriter, _ *http.Request) {
	if h.shutdown.Load() {
		h.writeShuttingDown(w)
		return
	}

	h.writeStatus(w, http.StatusOK, StatusResponse{Status: "ok"})
}

func (h *Handler) Readiness(w http.ResponseWriter, r *http.Request) {
	if h.shutdown.Load() {
		h.writeShuttingDown(w)
		return
	}

	ctx, cancel := context.WithTimeout(
		context.WithoutCancel(r.Context()),
		pingTimeout,
	)
	defer cancel()

	answer := ReadinessResponse{Status: "ok", Checks: h.checkAll(ctx)}
	statusCode := http.StatusOK
	for _, check := range answer.Checks {
		if !check.Healthy {
			answer.Status = "degraded"
			statusCode = http.StatusServiceUnavailable
		}
	}
	h.writeStatus(w, statusCode, answer)
}

func (h *Handler) checkAll(ctx context.Context) []HealthCheck {
	checks := make([]HealthCheck, len(h.dependencies))
	var pings sync.WaitGroup
	for i, d := range h.dependencies {
		pings.Go(func() { checks[i] = h.check(ctx, d) })
	}
	pings.Wait()
	return checks
}

func (h *Handler) check(ctx context.Context, d *dependency) HealthCheck {
	start := time.Now()
	err := d.Ping(ctx)
	h.logChange(ctx, d, err)
	check := HealthCheck{
		Name:    d.name,
		Healthy: err == nil,
		Latency: time.Since(start).String(),
	}
	if err != nil {
		check.Message = "ping failed"
	}
	return check
}

func (h *Handler) logChange(ctx context.Context, d *dependency, err error) {
	away := err != nil
	if d.away.Swap(away) == away {
		return
	}
	if away {
		h.logger.WarnContext(ctx, "not ready, a dependency does not answer",
			"dependency", d.name, "error", err)
		return
	}
	h.logger.InfoContext(ctx, "the dependency answers again",
		"dependency", d.name)
}

func (h *Handler) writeShuttingDown(w http.ResponseWriter) {
	h.writeStatus(w, http.StatusServiceUnavailable, StatusResponse{
		Status: "shutting_down",
	})
}

func (h *Handler) writeStatus(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		h.logger.Error("failed to encode health response", "error", err)
	}
}

type StatusResponse struct {
	Status string `json:"status"`
}

type ReadinessResponse struct {
	Status string        `json:"status"`
	Checks []HealthCheck `json:"checks"`
}

type HealthCheck struct {
	Name    string `json:"name"`
	Healthy bool   `json:"healthy"`
	Latency string `json:"latency,omitempty"`
	Message string `json:"message,omitempty"`
}
