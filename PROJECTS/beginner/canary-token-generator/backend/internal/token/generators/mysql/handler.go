/*
©AngelaMos | 2026
handler.go

One connection to the MySQL decoy, from the greeting to the refusal

HandleConnection greets the client, reads its login, refuses it and hangs up,
whoever it is. That takes ten seconds at most. Only then does it look whether
the user name is canary_ and the ID of a token, and records the hit, so that a
slow database neither delays the refusal nor tells a token from root. Finding
the token and storing the hit get five seconds each. If the database does not
answer in that time, both go on in the background. All of it goes on when the
context that is passed in ends, so a login that has begun still counts when the
backend shuts down.

Key exports:
  Handler, NewHandler - What server.go calls for every connection
  TokenLookup, EventRecorder - What it needs from the rest of the backend

Connects to:
  server.go - accepts the connections
  protocol.go - builds and reads the packets
  service.go (token), recorder.go (token) - implement the two interfaces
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
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
)

const (
	connectionDeadline = 10 * time.Second
	lookupTimeout      = 5 * time.Second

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
	RecordLater(tokenID, sourceIP string, at time.Time, find token.FindHit)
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
	ctx = context.WithoutCancel(ctx)
	sourceHost := remoteHost(conn)
	auth := h.refuseLogin(ctx, conn, sourceHost)
	if err := conn.Close(); err != nil {
		slog.WarnContext(ctx, "mysql: close connection", "error", err)
	}
	if auth == nil {
		return
	}
	if tokenID, ok := strings.CutPrefix(
		auth.Username,
		mysqlUsernamePrefix,
	); ok {
		h.recordHit(ctx, tokenID, sourceHost, auth)
	}
}

func (h *Handler) refuseLogin(
	ctx context.Context,
	conn net.Conn,
	sourceHost string,
) *ClientAuth {
	if err := conn.SetDeadline(time.Now().Add(connectionDeadline)); err != nil {
		slog.WarnContext(ctx, "mysql: set deadline", "error", err)
		return nil
	}

	if err := h.writeHandshake(conn); err != nil {
		return nil
	}

	auth, err := ReadClientAuth(conn)
	if err != nil {
		return nil
	}

	if err := h.writeAccessDenied(conn, auth, sourceHost); err != nil {
		slog.WarnContext(ctx, "mysql: write err packet", "error", err)
	}
	return auth
}

func (h *Handler) recordHit(
	ctx context.Context,
	tokenID, sourceHost string,
	auth *ClientAuth,
) {
	if h.events == nil {
		return
	}
	extra, err := buildMySQLExtra(auth)
	if err != nil {
		slog.WarnContext(ctx, "mysql: build extra",
			"error", err, "token_id", tokenID)
		return
	}
	came := time.Now().UTC()
	find := func(ctx context.Context) (*token.Token, *event.Event, error) {
		tok, lookupErr := h.tokens.GetByID(ctx, tokenID)
		if lookupErr != nil || tok == nil {
			return nil, nil, lookupErr
		}
		return tok, &event.Event{
			TokenID:     tok.ID,
			TriggeredAt: came,
			SourceIP:    sourceHost,
			Extra:       extra,
		}, nil
	}

	lookupCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	tok, evt, err := find(lookupCtx)
	if err != nil {
		slog.WarnContext(ctx, "mysql: token lookup",
			"error", err, "token_id", tokenID)
		if core.CanWorkLater(err) {
			h.events.RecordLater(tokenID, sourceHost, came, find)
		}
		return
	}
	if tok == nil {
		return
	}
	if err := h.events.Record(ctx, tok, evt); err != nil {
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
