// ©AngelaMos | 2026
// handler.go

package snapshot

import (
	"encoding/json"
	"net/http"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

type Handler struct {
	store *Store
}

func NewHandler(store *Store) *Handler { return &Handler{store: store} }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	all, err := h.store.GetAll(r.Context())
	if err != nil {
		core.InternalServerError(w, err)
		return
	}
	keepPublicFields(all)
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	core.OK(w, all)
}

// Redis keeps an event across updates of the backend, so it can have fields
// that a Victim must not have. The terms of ransomware.live forbid sending them.
func keepPublicFields(all map[string]json.RawMessage) {
	const topic = string(events.TopicRansomwareVictim)
	stored, ok := all[topic]
	if !ok {
		return
	}
	delete(all, topic)
	var victim ransomware.Victim
	if err := json.Unmarshal(stored, &victim); err != nil {
		return
	}
	if public, err := json.Marshal(victim); err == nil {
		all[topic] = public
	}
}
