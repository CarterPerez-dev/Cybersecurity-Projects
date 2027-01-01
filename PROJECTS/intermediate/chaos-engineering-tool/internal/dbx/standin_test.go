/*
©AngelaMos | 2026
standin_test.go

A small PostgreSQL in memory, which the tests of a Tier connect to

It keeps passwords, expiries and sessions, and knows no more of the protocol
than lib/pq needs for the statements in dbx.go. parameter() reads a Bind message
only if it is unnamed and has one text parameter, as the one of Terminate() is.
A session that was told to end still answers one statement, because PostgreSQL
only sends it a signal. With full only the admin gets a connection. With blind
the admin sees no session, and with deaf none of them really ends.

Connects to:
  dbx.go - has the statements that it has to understand
  tier_test.go - uses it in every test, and sets the three switches
*/

package dbx

import (
	"encoding/binary"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	standInAdmin    = "postgres"
	standInPassword = "admin-password"
	standInVersion  = "PostgreSQL stand-in"

	askForPassword = "\x00\x00\x00\x03"
	loggedIn       = "\x00\x00\x00\x00"
	oneTextParam   = "\x00\x01\x00\x00\x00\x19"
	oneTextColumn  = "\x00\x01column\x00\x00\x00\x00\x00\x00\x00" +
		"\x00\x00\x00\x19\xff\xff\xff\xff\xff\xff\x00\x00"

	lengthSize = 4

	parameterAt = 6
)

var (
	setPassword = regexp.MustCompile(
		`^(?:CREATE|ALTER) ROLE "([^"]+)"(?: LOGIN)? PASSWORD '([^']*)'$`,
	)
	setValidity = regexp.MustCompile(
		`^ALTER ROLE "([^"]+)" VALID UNTIL '([^']*)'$`,
	)
)

type backend struct {
	conn      net.Conn
	role      string
	signalled bool
}

type standIn struct {
	mu        sync.Mutex
	listener  net.Listener
	passwords map[string]string
	expired   map[string]bool
	sessions  map[*backend]bool

	full bool

	blind bool

	deaf bool
}

func startStandIn(t *testing.T) (*standIn, Config) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	engine := &standIn{
		listener:  listener,
		passwords: map[string]string{standInAdmin: standInPassword},
		expired:   map[string]bool{},
		sessions:  map[*backend]bool{},
	}
	t.Cleanup(engine.stop)

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go engine.serve(conn)
		}
	}()

	return engine, Config{
		Engine:   Postgres,
		Address:  listener.Addr().String(),
		Database: "postgres",
		Admin:    Credential{Role: standInAdmin, Password: standInPassword},
	}
}

func (s *standIn) set(change func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change()
}

func (s *standIn) stop() {
	_ = s.listener.Close()
	s.set(func() {
		for session := range s.sessions {
			_ = session.conn.Close()
		}
	})
}

func (s *standIn) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	session := &backend{conn: conn, role: startupRole(conn)}
	send(conn, 'R', askForPassword)
	_, password := receive(conn)
	if code, message := s.admit(session, terminated(password)); code != "" {
		send(conn, 'E', fatal(code, message))
		return
	}
	defer s.set(func() { delete(s.sessions, session) })
	send(conn, 'R', loggedIn)
	send(conn, 'Z', "I")

	role := ""
	for {
		kind, body := receive(conn)
		last := false
		s.set(func() { last = session.signalled })

		switch kind {
		case 'Q':
			s.query(conn, terminated(body))
			send(conn, 'Z', "I")
		case 'P':
			send(conn, '1', "")
		case 'D':
			send(conn, 't', oneTextParam)
			send(conn, 'T', oneTextColumn)
		case 'B':
			role = parameter(body)
			send(conn, '2', "")
		case 'E':
			row(conn, strconv.Itoa(s.terminate(role)))
		case 'S':
			send(conn, 'Z', "I")
		default:
			return
		}
		if last {
			return
		}
	}
}

func (s *standIn) admit(session *backend, password string) (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case s.full && session.role != standInAdmin:
		return "53300", "remaining connection slots are reserved"
	case s.passwords[session.role] != password || s.expired[session.role]:
		return "28P01", "password authentication failed"
	}
	s.sessions[session] = true

	return "", ""
}

func (s *standIn) query(conn net.Conn, statement string) {
	if statement == ";" {
		send(conn, 'I', "")
		return
	}
	if statement == probeQuery || statement == versionQuery {
		answer := "1"
		if statement == versionQuery {
			answer = standInVersion
		}
		send(conn, 'T', oneTextColumn)
		row(conn, answer)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if set := setPassword.FindStringSubmatch(statement); set != nil {
		s.passwords[set[1]] = set[2]
	}
	if set := setValidity.FindStringSubmatch(statement); set != nil {
		s.expired[set[1]] = set[2] != "infinity"
	}
	send(conn, 'C', "ALTER ROLE\x00")
}

func (s *standIn) terminate(role string) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	signalled := 0
	for session := range s.sessions {
		if s.blind || session.role != role {
			continue
		}
		session.signalled = !s.deaf
		signalled++
	}

	return signalled
}

func startupRole(conn net.Conn) string {
	_, role, _ := strings.Cut(receiveBody(conn), "user\x00")
	return terminated(role)
}

func receive(conn net.Conn) (byte, string) {
	kind := make([]byte, 1)
	if _, err := io.ReadFull(conn, kind); err != nil {
		return 0, ""
	}

	return kind[0], receiveBody(conn)
}

func receiveBody(conn net.Conn) string {
	header := make([]byte, lengthSize)
	if _, err := io.ReadFull(conn, header); err != nil {
		return ""
	}
	body := make([]byte, binary.BigEndian.Uint32(header)-lengthSize)
	if _, err := io.ReadFull(conn, body); err != nil {
		return ""
	}

	return string(body)
}

func parameter(bind string) string {
	value := bind[parameterAt+lengthSize:]
	length := binary.BigEndian.Uint32([]byte(bind[parameterAt:]))

	return value[:length]
}

func send(conn net.Conn, kind byte, body string) {
	length := uint32(lengthSize + len(body)) //nolint:gosec // short
	frame := binary.BigEndian.AppendUint32([]byte{kind}, length)
	_, _ = conn.Write(append(frame, body...))
}

func row(conn net.Conn, value string) {
	length := uint32(len(value)) //nolint:gosec // short
	cell := binary.BigEndian.AppendUint32([]byte{0, 1}, length)
	send(conn, 'D', string(cell)+value)
	send(conn, 'C', "SELECT 1\x00")
}

func fatal(code, message string) string {
	return "SFATAL\x00C" + code + "\x00M" + message + "\x00\x00"
}

func terminated(field string) string {
	value, _, _ := strings.Cut(field, "\x00")
	return value
}
