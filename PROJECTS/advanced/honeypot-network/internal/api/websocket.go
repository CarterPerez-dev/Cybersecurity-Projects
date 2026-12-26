/*
©AngelaMos | 2026
websocket.go

Real-time event streaming over WebSocket

Clients connect to /ws/events and receive a JSON stream of honeypot
events as they occur. Each connection subscribes to the feed of
processed events and forwards them as text frames until the client
disconnects or the server shuts down. Nothing is expected from the
client, but the connection has to be read all the same, because that is
how a close is noticed when there is no event to write.

A browser may connect from the address it loaded the dashboard from and
from the configured origins. The library compares hosts, so an origin
is reduced to its host and port.
*/

package api

import (
	"encoding/json"
	"net/http"
	"net/url"

	"nhooyr.io/websocket"

	"github.com/CarterPerez-dev/hive/internal/config"
)

func originHosts(origins []string) []string {
	hosts := make([]string, len(origins))
	for i, origin := range origins {
		hosts[i] = origin
		if parsed, err := url.Parse(origin); err == nil &&
			parsed.Host != "" {
			hosts[i] = parsed.Host
		}
	}
	return hosts
}

func (s *Server) handleWebSocket(
	w http.ResponseWriter, r *http.Request,
) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns: originHosts(s.cfg.API.CORSOrigins),
	})
	if err != nil {
		s.logger.Error().Err(err).
			Msg("websocket accept failed")
		return
	}
	defer func() { _ = conn.CloseNow() }()

	ctx := conn.CloseRead(r.Context())

	events := s.feed.Subscribe(
		wsEventBuffer, config.TopicAll,
	)
	defer s.feed.Unsubscribe(events)

	s.logger.Debug().
		Str("remote", r.RemoteAddr).
		Msg("websocket client connected")

	for {
		select {
		case <-ctx.Done():
			s.logger.Debug().
				Str("remote", r.RemoteAddr).
				Msg("websocket client disconnected")
			return

		case ev, ok := <-events:
			if !ok {
				_ = conn.Close(
					websocket.StatusNormalClosure,
					"event feed closed",
				)
				return
			}

			data, marshalErr := json.Marshal(ev)
			if marshalErr != nil {
				s.logger.Error().Err(marshalErr).
					Msg("marshaling websocket event")
				continue
			}

			if writeErr := conn.Write(
				ctx, websocket.MessageText, data,
			); writeErr != nil {
				s.logger.Debug().
					Str("remote", r.RemoteAddr).
					Msg("websocket client disconnected")
				return
			}
		}
	}
}
