/*
©AngelaMos | 2026
handler.go

One connection to the MySQL decoy, from the greeting to the refusal

HandleConnection greets the client, reads its login and refuses it, whoever it
is. If the user name is canary_ and the ID of a token, it records the hit first.
The login gets ten seconds, and storing the hit up to five more. Both go on when
the context that is passed in ends, so a login that has begun still counts when
the backend shuts down.

Key exports:
  Handler, NewHandler - What server.go calls for every connection
  TokenLookup, EventRecorder - What it needs from the rest of the backend

Connects to:
  server.go - accepts the connections
  protocol.go - builds and reads the packets
  main.go (canary) - implements both interfaces
  clientip.go - Parse() makes the address storable
*/

package mysql

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/clientip"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
)

const (
	connectionDeadline = 10 * time.Second

	mysqlUsernamePrefix = "canary_"

	extraMySQLUsername     = "mysql_username"
	extraMySQLCapabilities = "mysql_client_capabilities"
	extraMySQLCharset      = "mysql_client_charset"

	capabilitiesFormat = "0x%08x"
)

type TokenLookup interface {
	GetByID(ctx context.Context, id string) (*token.Token, error)
}

type EventRecorder interface {
	Record(ctx context.Context, t *token.Token, evt *event.Event) error
}

type Handler struct {
	tokens      TokenLookup
	events      EventRecorder
	connections atomic.Uint32
}

func NewHandler(tokens TokenLookup, events EventRecorder) *Handler {
	h := &Handler{tokens: tokens, events: events}
	h.connections.Store(randomConnectionCount())
	return h
}

func (h *Handler) HandleConnection(ctx context.Context, conn net.Conn) {
	ctx, cancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		connectionDeadline,
	)
	defer cancel()
	defer func() {
		if err := conn.Close(); err != nil {
			slog.WarnContext(ctx, "mysql: close connection", "error", err)
		}
	}()

	if err := conn.SetDeadline(time.Now().Add(connectionDeadline)); err != nil {
		slog.WarnContext(ctx, "mysql: set deadline", "error", err)
		return
	}

	if err := h.writeHandshake(conn); err != nil {
		return
	}

	auth, err := ReadClientAuth(conn)
	if err != nil {
		return
	}

	sourceHost := remoteHost(conn)
	if tokenID, ok := strings.CutPrefix(
		auth.Username,
		mysqlUsernamePrefix,
	); ok {
		h.recordHit(ctx, tokenID, sourceHost, auth)
	}

	if err := h.writeAccessDenied(conn, auth, sourceHost); err != nil {
		slog.WarnContext(ctx, "mysql: write err packet", "error", err)
	}
}

func (h *Handler) recordHit(
	ctx context.Context,
	tokenID, sourceHost string,
	auth *ClientAuth,
) {
	tok, err := h.tokens.GetByID(ctx, tokenID)
	if err != nil {
		slog.WarnContext(ctx, "mysql: token lookup",
			"error", err, "token_id", tokenID)
		return
	}
	if tok == nil || h.events == nil {
		return
	}
	if err := h.recordEvent(ctx, tok, sourceHost, auth); err != nil {
		slog.WarnContext(ctx, "mysql: record event",
			"error", err, "token_id", tok.ID)
	}
}

func (h *Handler) writeHandshake(conn net.Conn) error {
	authData, err := NewRandomAuthData()
	if err != nil {
		return fmt.Errorf("auth data: %w", err)
	}
	pkt, err := BuildHandshakeV10(h.connections.Add(1), authData)
	if err != nil {
		return fmt.Errorf("build handshake: %w", err)
	}
	if _, err := conn.Write(pkt); err != nil {
		return fmt.Errorf("write handshake: %w", err)
	}
	return nil
}

func (h *Handler) writeAccessDenied(
	conn net.Conn,
	auth *ClientAuth,
	sourceHost string,
) error {
	pkt, err := BuildAccessDeniedErr(auth, sourceHost)
	if err != nil {
		return fmt.Errorf("build err packet: %w", err)
	}
	if _, err := conn.Write(pkt); err != nil {
		return fmt.Errorf("write err packet: %w", err)
	}
	return nil
}

func (h *Handler) recordEvent(
	ctx context.Context,
	tok *token.Token,
	sourceHost string,
	auth *ClientAuth,
) error {
	extra, err := buildMySQLExtra(auth)
	if err != nil {
		return fmt.Errorf("build extra: %w", err)
	}
	evt := &event.Event{
		TokenID:  tok.ID,
		SourceIP: sourceHost,
		Extra:    extra,
	}
	if err := h.events.Record(ctx, tok, evt); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	return nil
}

func buildMySQLExtra(auth *ClientAuth) (json.RawMessage, error) {
	extra := map[string]any{
		extraMySQLUsername: auth.Username,
		extraMySQLCapabilities: fmt.Sprintf(
			capabilitiesFormat,
			auth.Capabilities,
		),
		extraMySQLCharset: auth.Charset,
	}
	body, err := json.Marshal(extra)
	if err != nil {
		return nil, fmt.Errorf("marshal mysql extra: %w", err)
	}
	return body, nil
}

func remoteHost(conn net.Conn) string {
	addr := conn.RemoteAddr()
	if addr == nil {
		return ""
	}
	ip, ok := clientip.Parse(addr.String())
	if !ok {
		return addr.String()
	}
	return ip.String()
}
