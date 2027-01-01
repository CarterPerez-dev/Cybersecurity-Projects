/*
©AngelaMos | 2026
handler.go

Endpoint that returns the last event of every topic in one answer

A page that opens takes the prices, the ISS position, the scan data and the
space weather from it. Of a ransomware victim only the fields of Victim are
sent, and an event that cannot be read as one is left out. No cache may keep
the answer.

Connects to:
  store.go - GetAll() reads the events
  client.go (ransomware) - Victim has the fields that may be sent
  main.go - serves it at /v1/snapshot
  snapshot.ts - loads it in the frontend
*/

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
