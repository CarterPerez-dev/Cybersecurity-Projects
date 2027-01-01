// ©AngelaMos | 2026
// handler.go

package state

import (
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
)

const staleAfterPolls = 2

// Status is what anyone may know about a collector. The last error stays
// out because it can quote an upstream response.
type Status struct {
	Name            string         `json:"name"`
	State           CollectorState `json:"state"`
	Stale           bool           `json:"stale"`
	LastSuccessAt   *time.Time     `json:"last_success_at"`
	IntervalSeconds int            `json:"interval_seconds"`
}

type Handler struct {
	repo      *Repo
	intervals map[string]time.Duration
}

func NewHandler(repo *Repo, intervals map[string]time.Duration) *Handler {
	return &Handler{repo: repo, intervals: intervals}
}

func (h *Handler) RegisterRoutes(r chi.Router) {
	r.Get("/collectors", h.list)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	rows, err := h.repo.All(r.Context())
	if err != nil {
		core.InternalServerError(w, err)
		return
	}
	polled := make(map[string]Row, len(rows))
	for _, row := range rows {
		polled[row.Name] = row
	}

	statuses := make([]Status, 0, len(h.intervals))
	for _, name := range slices.Sorted(maps.Keys(h.intervals)) {
		interval := h.intervals[name]
		status := Status{
			Name:            name,
			State:           StatePending,
			IntervalSeconds: int(interval.Seconds()),
		}
		if row, ok := polled[name]; ok {
			status.State = row.State
			status.LastSuccessAt = row.LastSuccessAt
			status.Stale = row.isStale(interval)
		}
		statuses = append(statuses, status)
	}
	core.OK(w, statuses)
}

func (r Row) isStale(interval time.Duration) bool {
	if r.LastSuccessAt == nil {
		return true
	}
	return time.Since(*r.LastSuccessAt) > staleAfterPolls*interval
}
