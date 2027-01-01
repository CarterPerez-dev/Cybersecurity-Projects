/*
©AngelaMos | 2026
handler.go

Endpoint for the WebSocket connections of the browsers

A client gets 25 connections by default, and all addresses of an IPv6 /64
network count as one client. Everybody behind one address shares them, and a tab
can take three: StrictMode opens two in development, and a lost one counts until
a ping fails. The address of the request says which topics it wants, as in
?topics=cve_new,kev_added. Unknown ones are ignored, and without a known one it
gets all topics. Pages of another origin are refused.

Key exports:
  Handler, NewHandler, NewHandlerWithConfig - The endpoint
  HandlerConfig - The hub, the limit, and the number of proxies in front

Connects to:
  hub.go - Serve() runs the connection until it ends
  clientip.go - ClientKey() tells one client from another
  topic.go - knows all topics
  main.go - creates it and serves it at /v1/ws
*/

package ws

import (
	"net/http"
	"strings"
	"sync"

	cdrws "github.com/coder/websocket"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
)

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
