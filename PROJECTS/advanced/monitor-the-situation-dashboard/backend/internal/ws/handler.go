// ©AngelaMos | 2026
// handler.go

package ws

import (
	"net/http"
	"strings"
	"sync"

	cdrws "github.com/coder/websocket"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
)

// defaultMaxConnsPerIP is permissive — a single user with React
// StrictMode in dev (effect runs twice), two tabs, and a brief reconnect
// race already burns ~6 simultaneous connections from one IP. The hub-
// level MaxSubscribers (default 5000) is the real DoS guard; this just
// blocks a single host from running thousands of sockets.
const defaultMaxConnsPerIP = 25

type HandlerConfig struct {
	Hub              *Hub
	MaxConnsPerIP    int
	TrustedProxyHops int
}

type Handler struct {
	hub              *Hub
	maxConnsPerIP    int
	trustedProxyHops int

	mu    sync.Mutex
	conns map[string]int
}

func NewHandler(hub *Hub) *Handler {
	return NewHandlerWithConfig(HandlerConfig{Hub: hub})
}

func NewHandlerWithConfig(cfg HandlerConfig) *Handler {
	if cfg.MaxConnsPerIP <= 0 {
		cfg.MaxConnsPerIP = defaultMaxConnsPerIP
	}
	return &Handler{
		hub:              cfg.Hub,
		maxConnsPerIP:    cfg.MaxConnsPerIP,
		trustedProxyHops: cfg.TrustedProxyHops,
		conns:            make(map[string]int),
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	client := middleware.ClientKey(r, h.trustedProxyHops)
	if !h.enter(client) {
		http.Error(w, "too many connections", http.StatusTooManyRequests)
		return
	}
	defer h.leave(client)

	c, err := cdrws.Accept(w, r, &cdrws.AcceptOptions{
		InsecureSkipVerify: false,
	})
	if err != nil {
		return
	}

	topics := parseTopics(r.URL.Query().Get("topics"))
	_ = h.hub.Serve(r.Context(), c, topics)
}

func (h *Handler) enter(client string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conns[client] >= h.maxConnsPerIP {
		return false
	}
	h.conns[client]++
	return true
}

func (h *Handler) leave(client string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.conns[client]--
	if h.conns[client] == 0 {
		delete(h.conns, client)
	}
}

func parseTopics(raw string) []events.Topic {
	if raw == "" {
		return events.AllTopics()
	}
	parts := strings.Split(raw, ",")
	out := make([]events.Topic, 0, len(parts))
	for _, p := range parts {
		t := events.Topic(strings.TrimSpace(p))
		if t.IsValid() {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return events.AllTopics()
	}
	return out
}
