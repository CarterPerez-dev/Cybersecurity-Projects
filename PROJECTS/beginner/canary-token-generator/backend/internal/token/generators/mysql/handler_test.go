/*
©AngelaMos | 2026
handler_test.go

Tests for whole logins, over real connections on 127.0.0.1

The token lookup and the event recorder are fakes. The two tests about a slow
database use pipes, because they run on the fake clock of testing/synctest.

Tests:
  The greeting comes first and does not mention the canary
  The connection number goes up by one, from a random start
  root, an unknown token and a failed lookup are refused without an event
  The refusal says whether a password was sent
  The refusal does not wait for the database, and nobody waits for one that
    hangs
  A login during an outage is looked up again later, and has its own time
  A login that has begun is still recorded after the signal to stop
  The event has the address without a zone, the user name, flags and charset

Connects to:
  handler.go - the code under test
  protocol_test.go - builds the packets of the client
  server_test.go - uses closeQuietly() as well
*/

package mysql_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/mysql"
)

const largerThanAGreeting = 1024

func closeQuietly(t *testing.T, closers ...io.Closer) {
	t.Helper()
	for _, c := range closers {
		if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Logf("close: %v", err)
		}
	}
}

type fakeTokenLookup struct {
	tokens map[string]*token.Token
	takes  time.Duration
	err    error
}

func (f *fakeTokenLookup) GetByID(
	ctx context.Context,
	id string,
) (*token.Token, error) {
	select {
	case <-time.After(f.takes):
	case <-ctx.Done():
	}
	if err := errors.Join(ctx.Err(), f.err); err != nil {
		return nil, err
	}
	tok, ok := f.tokens[id]
	if !ok {
		return nil, nil
	}
	return tok, nil
}

type loginForLater struct {
	tokenID, sourceIP string
	at                time.Time
	find              token.FindHit
}

type fakeEventRecorder struct {
	mu     sync.Mutex
	events []*event.Event
	later  []loginForLater
	takes  time.Duration
}

func (f *fakeEventRecorder) RecordLater(
	tokenID, sourceIP string,
	at time.Time,
	find token.FindHit,
) {
	f.later = append(f.later, loginForLater{tokenID, sourceIP, at, find})
}

func (f *fakeEventRecorder) Record(
	ctx context.Context,
	_ *token.Token,
	evt *event.Event,
) error {
	select {
	case <-time.After(f.takes):
	case <-ctx.Done():
		return ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, evt)
	return nil
}

func (f *fakeEventRecorder) snapshot() []*event.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*event.Event, len(f.events))
	copy(out, f.events)
	return out
}

func newConnPair(t *testing.T) (clientSide, serverSide net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() {
		require.NoError(t, listener.Close())
	}()

	type accepted struct {
		conn net.Conn
		err  error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, aErr := listener.Accept()
		ch <- accepted{conn: c, err: aErr}
	}()

	dialed, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)

	a := <-ch
	require.NoError(t, a.err)
	return dialed, a.conn
}

func buildHandshakeResponse41ForHandler(t *testing.T, username string) []byte {
	t.Helper()
	var payload bytes.Buffer
	var caps [4]byte
	binary.LittleEndian.PutUint32(caps[:], 0x0001a285)
	payload.Write(caps[:])
	var maxPkt [4]byte
	binary.LittleEndian.PutUint32(maxPkt[:], 0x01000000)
	payload.Write(maxPkt[:])
	payload.WriteByte(0x21)
	var filler [23]byte
	payload.Write(filler[:])
	payload.WriteString(username)
	payload.WriteByte(0x00)
	body := payload.Bytes()
	out := make([]byte, 4+len(body))
	n := len(body)
	out[0] = byte(n & 0xff)
	out[1] = byte((n >> 8) & 0xff)
	out[2] = byte((n >> 16) & 0xff)
	out[3] = 0x01
	copy(out[4:], body)
	return out
}

func readAllAvailable(t *testing.T, conn net.Conn, want int) []byte {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, want)
	total := 0
	for total < want {
		n, err := conn.Read(buf[total:])
		if err != nil {
			break
		}
		total += n
	}
	return buf[:total]
}

func greeting(t *testing.T, h *mysql.Handler) []byte {
	t.Helper()
	client, server := newConnPair(t)
	defer closeQuietly(t, client, server)
	done := make(chan struct{})
	go func() {
		h.HandleConnection(context.Background(), server)
		close(done)
	}()

	got := readAllAvailable(t, client, 80)
	require.NoError(t, client.Close())
	<-done
	return got
}

func TestHandleConnection_WritesHandshakeFirst(t *testing.T) {
	got := greeting(
		t, mysql.NewHandler(&fakeTokenLookup{}, &fakeEventRecorder{}),
	)

	require.NotEmpty(t, got)
	require.Equal(t, byte(0x00), got[3], "handshake sequence ID 0")
	require.Equal(t, byte(0x0a), got[4], "protocol version 10")
	require.NotContains(t, string(got), "canary")
}

func TestHandleConnection_NumbersConnectionsLikeAServer(t *testing.T) {
	const restarts = 20
	connectionID := func(h *mysql.Handler) uint32 {
		_, afterVersion, found := bytes.Cut(
			greeting(t, h)[packetHeaderSize:],
			[]byte{0x00},
		)
		require.True(t, found)
		return binary.LittleEndian.Uint32(afterVersion)
	}
	firstIDs := make(map[uint32]struct{})
	for range restarts {
		h := mysql.NewHandler(&fakeTokenLookup{}, &fakeEventRecorder{})
		first := connectionID(h)
		require.Equal(t, first+1, connectionID(h),
			"a server counts its connections, and scanners print the number")
		firstIDs[first] = struct{}{}
	}
	require.Greater(t, len(firstIDs), 1,
		"a number that every decoy starts at would give all of them away")
}

func login(
	t *testing.T,
	h *mysql.Handler,
	username string,
	afterUsername ...byte,
) string {
	t.Helper()
	client, server := newConnPair(t)
	defer closeQuietly(t, client, server)
	done := make(chan struct{})
	go func() {
		h.HandleConnection(context.Background(), server)
		close(done)
	}()

	_ = readAllAvailable(t, client, 80)
	_, err := client.Write(
		buildHandshakeResponse41(t, username, afterUsername...),
	)
	require.NoError(t, err)
	reply, err := io.ReadAll(client)
	require.NoError(t, err)
	<-done
	return string(reply)
}

func TestHandleConnection_DeniesALoginThatNamesNoToken(t *testing.T) {
	cases := []struct {
		name     string
		username string
		lookup   *fakeTokenLookup
	}{
		{"ordinary user", "root", &fakeTokenLookup{}},
		{"unknown token", "canary_does-not-exist", &fakeTokenLookup{}},
		{
			"token lookup fails",
			"canary_anything",
			&fakeTokenLookup{err: errors.New("db down")},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &fakeEventRecorder{}

			reply := login(t, mysql.NewHandler(tc.lookup, rec), tc.username)

			require.Contains(
				t,
				reply,
				`Access denied for user '`+tc.username+`'`,
				"a server that hangs up instead is not a MySQL server",
			)
			require.Empty(t, rec.snapshot())
		})
	}
}

func TestHandleConnection_SaysWhetherAPasswordWasSent(t *testing.T) {
	h := mysql.NewHandler(&fakeTokenLookup{}, &fakeEventRecorder{})

	withPassword := login(t, h, "root", scrambledPassword()...)
	require.Contains(t, withPassword, "(using password: YES)")

	withoutPassword := login(t, h, "root", 0)
	require.Contains(t, withoutPassword, "(using password: NO)")
}

func TestHandleConnection_TheRefusalDoesNotWaitForTheDatabase(t *testing.T) {
	const (
		almostTooLate = 9 * time.Second
		queryTakes    = 4 * time.Second
	)
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		tok := &token.Token{ID: "mytoken", Type: token.TypeMySQL}
		rec := &fakeEventRecorder{takes: queryTakes}
		h := mysql.NewHandler(&fakeTokenLookup{
			tokens: map[string]*token.Token{"mytoken": tok},
			takes:  queryTakes,
		}, rec)
		done := make(chan struct{})
		go func() {
			h.HandleConnection(context.Background(), server)
			close(done)
		}()
		_, err := client.Read(make([]byte, largerThanAGreeting))
		require.NoError(t, err)

		time.Sleep(almostTooLate)
		start := time.Now()
		_, err = client.Write(buildHandshakeResponse41(t, "canary_mytoken"))
		require.NoError(t, err)
		reply, err := io.ReadAll(client)

		require.NoError(t, err)
		require.Contains(
			t, string(reply), "Access denied for user 'canary_mytoken'",
		)
		require.Zero(t, time.Since(start),
			"whoever compares it with root would see the difference")
		<-done
		require.Len(t, rec.snapshot(), 1)
		require.WithinDuration(t, start, rec.snapshot()[0].TriggeredAt, 0)
	})
}

func TestHandleConnection_GivesUpOnADatabaseThatHangs(t *testing.T) {
	const patience = 5 * time.Second
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		rec := &fakeEventRecorder{}
		h := mysql.NewHandler(&fakeTokenLookup{takes: time.Hour}, rec)
		done := make(chan struct{})
		go func() {
			h.HandleConnection(context.Background(), server)
			close(done)
		}()
		_, err := client.Read(make([]byte, largerThanAGreeting))
		require.NoError(t, err)
		_, err = client.Write(buildHandshakeResponse41(t, "canary_mytoken"))
		require.NoError(t, err)
		_, err = io.ReadAll(client)
		require.NoError(t, err)
		start := time.Now()

		<-done

		require.Equal(t, patience, time.Since(start),
			"a connection that waits for longer holds up the shutdown")
		require.Len(t, rec.later, 1)
		require.WithinDuration(t, start, rec.later[0].at, 0)
	})
}

func TestHandleConnection_ALoginDuringAnOutageIsLookedUpAgain(t *testing.T) {
	outage := io.ErrUnexpectedEOF
	lookup := &fakeTokenLookup{
		tokens: map[string]*token.Token{"mytoken": {ID: "mytoken"}},
		err:    outage,
	}
	rec := &fakeEventRecorder{}

	reply := login(t, mysql.NewHandler(lookup, rec), "canary_mytoken")

	require.Contains(t, reply, "Access denied for user 'canary_mytoken'")
	require.Len(t, rec.later, 1)
	later := rec.later[0]
	require.Equal(t, "mytoken", later.tokenID)
	require.Equal(t, "127.0.0.1", later.sourceIP)
	_, _, err := later.find(context.Background())
	require.ErrorIs(t, err, outage)

	lookup.err = nil
	tok, evt, err := later.find(context.Background())
	require.NoError(t, err)
	require.Equal(t, "mytoken", tok.ID)
	require.Equal(t, "mytoken", evt.TokenID)
	require.Equal(t, "127.0.0.1", evt.SourceIP)
	require.Contains(t, string(evt.Extra), `"mysql_username":"canary_mytoken"`)
}

func TestHandleConnection_ANameThatPostgresRefusesIsNotLookedUpAgain(
	t *testing.T,
) {
	rec := &fakeEventRecorder{}
	lookup := &fakeTokenLookup{err: &pgconn.PgError{Code: "22021"}}

	login(t, mysql.NewHandler(lookup, rec), "canary_\xff")

	require.Empty(t, rec.later)
}

func TestHandleConnection_LoginInProgressOutlivesTheShutdownSignal(
	t *testing.T,
) {
	client, server := newConnPair(t)
	t.Cleanup(func() { closeQuietly(t, client, server) })
	tok := &token.Token{ID: "mytoken", Type: token.TypeMySQL}
	rec := &fakeEventRecorder{}
	h := mysql.NewHandler(
		&fakeTokenLookup{tokens: map[string]*token.Token{"mytoken": tok}},
		rec,
	)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		h.HandleConnection(ctx, server)
		close(done)
	}()

	_ = readAllAvailable(t, client, 80)
	cancel()
	_, err := client.Write(buildHandshakeResponse41(t, "canary_mytoken"))
	require.NoError(t, err)
	<-done

	require.Len(t, rec.snapshot(), 1)
}

func TestHandleConnection_KnownTokenRecordsEventAndSendsErr(t *testing.T) {
	client, server := newConnPair(t)
	t.Cleanup(func() { closeQuietly(t, client, server) })

	tok := &token.Token{ID: "mytoken", Type: token.TypeMySQL}
	lookup := &fakeTokenLookup{
		tokens: map[string]*token.Token{"mytoken": tok},
	}
	rec := &fakeEventRecorder{}
	h := mysql.NewHandler(lookup, rec)

	done := make(chan struct{})
	go func() {
		h.HandleConnection(context.Background(), server)
		close(done)
	}()

	_ = readAllAvailable(t, client, 80)
	pkt := buildHandshakeResponse41ForHandler(t, "canary_mytoken")
	_, err := client.Write(pkt)
	require.NoError(t, err)

	errPkt := readAllAvailable(t, client, 200)
	require.NotEmpty(t, errPkt)
	require.Contains(
		t,
		string(errPkt),
		`Access denied for user 'canary_mytoken'`,
	)
	require.Contains(t, string(errPkt), "28000")

	<-done

	events := rec.snapshot()
	require.Len(t, events, 1)
	require.Equal(t, "mytoken", events[0].TokenID)
	require.NotEmpty(
		t,
		events[0].SourceIP,
		"source IP must be captured from RemoteAddr",
	)
}

type linkLocalConn struct{ net.Conn }

func (linkLocalConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 9, Zone: "eth0"}
}

func TestHandleConnection_LinkLocalPeerIsRecordedWithoutItsZone(
	t *testing.T,
) {
	client, server := newConnPair(t)
	t.Cleanup(func() { closeQuietly(t, client, server) })

	tok := &token.Token{ID: "mytoken", Type: token.TypeMySQL}
	rec := &fakeEventRecorder{}
	h := mysql.NewHandler(
		&fakeTokenLookup{tokens: map[string]*token.Token{"mytoken": tok}},
		rec,
	)
	done := make(chan struct{})
	go func() {
		h.HandleConnection(context.Background(), linkLocalConn{server})
		close(done)
	}()

	_ = readAllAvailable(t, client, 80)
	_, err := client.Write(
		buildHandshakeResponse41ForHandler(t, "canary_mytoken"),
	)
	require.NoError(t, err)
	<-done

	events := rec.snapshot()
	require.Len(t, events, 1)
	require.Equal(t, "fe80::1", events[0].SourceIP,
		"Postgres INET refuses an address with a zone")
}

func TestHandleConnection_RecordsWhatTheClientSaysAboutItself(t *testing.T) {
	client, server := newConnPair(t)
	t.Cleanup(func() { closeQuietly(t, client, server) })

	tok := &token.Token{ID: "extra-probe", Type: token.TypeMySQL}
	lookup := &fakeTokenLookup{
		tokens: map[string]*token.Token{"extra-probe": tok},
	}
	rec := &fakeEventRecorder{}
	h := mysql.NewHandler(lookup, rec)

	done := make(chan struct{})
	go func() {
		h.HandleConnection(context.Background(), server)
		close(done)
	}()

	_ = readAllAvailable(t, client, 80)
	_, err := client.Write(
		buildHandshakeResponse41ForHandler(t, "canary_extra-probe"),
	)
	require.NoError(t, err)
	_ = readAllAvailable(t, client, 200)
	<-done

	events := rec.snapshot()
	require.Len(t, events, 1)
	require.NotEmpty(t, events[0].Extra)

	var extra map[string]any
	require.NoError(t, json.Unmarshal(events[0].Extra, &extra))
	require.Equal(t, "canary_extra-probe", extra["mysql_username"])
	require.Equal(
		t,
		"0x0001a285",
		extra["mysql_client_capabilities"],
		"capabilities formatted as 0x + 8 hex digits",
	)
	charset, ok := extra["mysql_client_charset"].(float64)
	require.True(t, ok, "charset must decode as a JSON number")
	require.Equal(t, 0x21, int(charset))
}

func TestHandleConnection_NilEventRecorderTolerated(t *testing.T) {
	client, server := newConnPair(t)
	t.Cleanup(func() { closeQuietly(t, client, server) })

	tok := &token.Token{ID: "noevents", Type: token.TypeMySQL}
	lookup := &fakeTokenLookup{tokens: map[string]*token.Token{"noevents": tok}}
	h := mysql.NewHandler(lookup, nil)

	done := make(chan struct{})
	go func() {
		h.HandleConnection(context.Background(), server)
		close(done)
	}()

	_ = readAllAvailable(t, client, 80)
	_, err := client.Write(
		buildHandshakeResponse41ForHandler(t, "canary_noevents"),
	)
	require.NoError(t, err)

	errPkt := readAllAvailable(t, client, 200)
	require.NotEmpty(
		t,
		errPkt,
		"ERR packet still sent even without recorder wired",
	)
	<-done
}

func TestHandleConnection_BadAuthPacketDropsSilently(t *testing.T) {
	client, server := newConnPair(t)
	t.Cleanup(func() { closeQuietly(t, client, server) })

	rec := &fakeEventRecorder{}
	h := mysql.NewHandler(&fakeTokenLookup{}, rec)

	done := make(chan struct{})
	go func() {
		h.HandleConnection(context.Background(), server)
		close(done)
	}()

	_ = readAllAvailable(t, client, 80)
	_, err := client.Write([]byte{0x00, 0x00, 0x00, 0x01})
	require.NoError(t, err)
	<-done

	require.Empty(t, rec.snapshot())
}
