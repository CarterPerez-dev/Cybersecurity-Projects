/*
©AngelaMos | 2026
server_test.go

Tests for the MySQL honeypot, with a client that builds its packets itself

receive() ignores the sequence number of a reply. A real client refuses a wrong
one, but no test would notice it.

Tests:
  Every salt is new and has no NUL or $, and the hash of a password has it
  A password counts as blank only if the client has sent it that way
  Answers about the server and its client follow the configuration and the login
  A SELECT that is too long gets no table
  A client that hangs up loses no query, unless it has flooded the sensor
  Silent and idle clients are dropped, and a login lifts the first limit

Connects to:
  server.go, handler.go, queries.go - the code under test
  service.go (testkit) - NewHarness() has all that the service needs
*/

package mysqld

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/testkit"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

func startMySQL(
	t *testing.T, configure ...func(h *testkit.Harness),
) (string, *testkit.Harness) {
	t.Helper()

	h := testkit.NewHarness(t)
	h.Config.MySQL.Port = testkit.FreePort(t)
	for _, apply := range configure {
		apply(h)
	}
	svc := New(h.Config, h.Events, h.Logger, h.Tracker, h.Limiter)
	return h.Run(t, svc, h.Config.MySQL.Port), h
}

func receive(t *testing.T, conn net.Conn) []byte {
	t.Helper()

	_, packet, err := readPacket(conn)
	require.NoError(t, err)
	return packet
}

func exchange(t *testing.T, conn net.Conn, seq byte, data []byte) {
	t.Helper()

	require.NoError(t, writePacket(conn, seq, data))
	require.Equal(t, okPacket(), receive(t, conn))
}

func authentication(username, response, plugin string) []byte {
	packet := append(make([]byte, 32), username...)
	packet = append(packet, 0, byte(len(response)))
	packet = append(packet, response...)
	if plugin != "" {
		packet = append(append(packet, plugin...), 0)
	}
	return packet
}

func login(t *testing.T, conn net.Conn) {
	t.Helper()

	greeting := receive(t, conn)
	require.Contains(t, string(greeting), "mysql_native_password")
	exchange(t, conn, 1, authentication("root", "", ""))
}

func loginAndQueries(count int) string {
	packet := func(seq byte, data []byte) string {
		return string([]byte{byte(len(data)), 0, 0, seq}) + string(data)
	}
	query := packet(0, append([]byte{comQuery}, "DROP TABLE t"...))
	return packet(1, authentication("root", "", "")) +
		strings.Repeat(query, count)
}

func saltOf(t *testing.T, greeting []byte) []byte {
	t.Helper()

	_, afterVersion, found := bytes.Cut(greeting, []byte{0})
	require.True(t, found)
	const (
		firstPart  = 4
		secondPart = 31
	)
	return bytes.Join([][]byte{
		afterVersion[firstPart : firstPart+8],
		afterVersion[secondPart : secondPart+12],
	}, nil)
}

func texts(packet []byte, count int) []string {
	values := make([]string, count)
	for i := range values {
		size := int(packet[0])
		values[i] = string(packet[1 : 1+size])
		packet = packet[1+size:]
	}
	return values
}

func table(t *testing.T, conn net.Conn, query string) [][]string {
	t.Helper()

	const nameInColumnDefinition = 4
	require.NoError(t, writePacket(
		conn, 0, append([]byte{comQuery}, query...),
	))
	count := receive(t, conn)
	require.Len(t, count, 1, "%s: not a table", query)

	header := make([]string, count[0])
	for i := range header {
		definition := texts(receive(t, conn), nameInColumnDefinition+1)
		header[i] = definition[nameInColumnDefinition]
	}
	require.Equal(t, eofPacket(), receive(t, conn))

	rows := [][]string{header}
	for {
		packet := receive(t, conn)
		if bytes.Equal(packet, eofPacket()) {
			return rows
		}
		rows = append(rows, texts(packet, len(header)))
	}
}

func TestPasswordIsKeptAsACrackableHash(t *testing.T) {
	addr, h := startMySQL(t)
	logins := h.Bus.Subscribe(1, config.TopicAuth)

	conn := testkit.Dial(t, addr)
	salt := saltOf(t, receive(t, conn))
	response := strings.Repeat("\xab", 20)
	exchange(t, conn, 1, authentication(
		"root", response, "mysql_native_password",
	))

	assert.JSONEq(t, fmt.Sprintf(`{
		"username": "root", "auth_method": "mysql_native_password",
		"hash": "$mysqlna$%x*%x"
	}`, salt, response), string(testkit.Next(t, logins).ServiceData))
}

func TestPasswordIsBlankOnlyIfItWasSentThatWay(t *testing.T) {
	const (
		blank = `{
			"username": "root", "auth_method": "mysql_native_password",
			"password": ""
		}`
		unknown = `{
			"username": "root", "auth_method": "mysql_native_password"
		}`
	)
	complete := authentication("root", "", "")

	for name, tt := range map[string]struct {
		packet []byte
		want   string
	}{
		"no password": {
			authentication("root", "", "mysql_native_password"), blank,
		},
		"no password from a client without plugins": {complete, blank},
		"client that expects another challenge": {
			authentication("root", "", "caching_sha2_password"), unknown,
		},
		"packet cut short": {complete[:len(complete)-1], unknown},
		"response cut short": {
			append(complete[:len(complete)-1:len(complete)-1], 20, 1, 2),
			unknown,
		},
	} {
		t.Run(name, func(t *testing.T) {
			addr, h := startMySQL(t)
			logins := h.Bus.Subscribe(1, config.TopicAuth)
			conn := testkit.Dial(t, addr)
			receive(t, conn)
			exchange(t, conn, 1, tt.packet)

			assert.JSONEq(t,
				tt.want, string(testkit.Next(t, logins).ServiceData),
			)
		})
	}
}

func TestEveryConnectionGetsItsOwnSalt(t *testing.T) {
	addr, _ := startMySQL(t)

	first := saltOf(t, receive(t, testkit.Dial(t, addr)))
	second := saltOf(t, receive(t, testkit.Dial(t, addr)))
	assert.NotEqual(t, first, second)
}

func TestSaltIsTextThatClientsCanRead(t *testing.T) {
	for range 1000 {
		for _, char := range newSalt() {
			require.NotContains(t, []byte{0, '$'}, char)
			require.Less(t, char, byte(0x80))
		}
	}
}

func TestServerDescribesItselfConsistently(t *testing.T) {
	const version = "8.0.36-0ubuntu0.22.04.1"
	addr, _ := startMySQL(t, func(h *testkit.Harness) {
		h.Config.MySQL.ServerVersion = version
		h.Config.SSH.Hostname = "db-03"
	})
	conn := testkit.Dial(t, addr)
	greeting := receive(t, conn)
	assert.Contains(t, string(greeting), version)
	exchange(t, conn, 1, authentication("admin", "", ""))

	for query, want := range map[string][][]string{
		"SELECT VERSION()":  {{"VERSION()"}, {version}},
		"select version();": {{"version()"}, {version}},
		"SELECT @@version":  {{"@@version"}, {version}},
		"select @@GLOBAL.version limit 1": {
			{"@@GLOBAL.version"}, {version},
		},
		"select @@version_comment limit 1": {
			{"@@version_comment"}, {"MySQL Community Server (GPL)"},
		},
		"SELECT USER(), @@hostname, @@version_compile_os": {
			{"USER()", "@@hostname", "@@version_compile_os"},
			{"admin@127.0.0.1", "db-03", "Linux"},
		},
		"SELECT @@sql_mode": {{"@@sql_mode"}, {""}},
		"SELECT 1":          {{"1"}, {"1"}},
	} {
		assert.Equal(t, want, table(t, conn, query), query)
	}

	variables := table(t, conn, "SHOW VARIABLES;")
	assert.Equal(t, []string{"Variable_name", "Value"}, variables[0])
	assert.Contains(t, variables, []string{"version", version})
	assert.Contains(t, variables, []string{"hostname", "db-03"})
	assert.Contains(t, table(t, conn, "SHOW DATABASES;"), []string{"sys"})
}

func TestEndlessSelectGetsNoTable(t *testing.T) {
	addr, _ := startMySQL(t)
	conn := testkit.Dial(t, addr)
	login(t, conn)

	endless := "SELECT 1" + strings.Repeat(",1", maxSelectLength)
	exchange(t, conn, 0, append([]byte{comQuery}, endless...))
}

func TestEveryCommandIsCounted(t *testing.T) {
	addr, h := startMySQL(t)
	ended := make(chan *types.Session, 1)
	h.Tracker.SetOnEnd(func(sess *types.Session) { ended <- sess })

	conn := testkit.Dial(t, addr)
	login(t, conn)
	exchange(t, conn, 0, append([]byte{comInitDB}, "wordpress"...))
	exchange(t, conn, 0, append([]byte{comQuery}, "DROP TABLE wp_users"...))
	require.NoError(t, writePacket(conn, 0, []byte{comQuit}))

	sess := <-ended
	assert.Equal(t, 2, sess.CommandCount)
	assert.Equal(t, "root", sess.Username)
}

func TestHangingUpLosesNoCommand(t *testing.T) {
	addr, h := startMySQL(t)
	const queries = 50
	sess := h.SendAndHangUp(t, addr, loginAndQueries(queries))
	assert.Equal(t, queries, sess.CommandCount)
	assert.Equal(t, "root", sess.Username)
}

func TestLostClientLeavesNoBacklog(t *testing.T) {
	addr, h := startMySQL(t, func(h *testkit.Harness) {
		h.LimitEvents(t, 5*testkit.Tick, 20)
	})
	const queries = 1000
	sess := h.SendAndHangUp(t, addr, loginAndQueries(queries))
	assert.Less(t, sess.CommandCount, queries)
}

func TestSilentClientIsDropped(t *testing.T) {
	addr, _ := startMySQL(t, func(h *testkit.Harness) {
		h.Config.Timeouts.Login = testkit.Limit
	})
	testkit.RequireClosed(t, testkit.Dial(t, addr))
}

func TestLoginLiftsTheLoginLimit(t *testing.T) {
	addr, _ := startMySQL(t, func(h *testkit.Harness) {
		h.Config.Timeouts.Login = testkit.Limit
	})
	conn := testkit.Dial(t, addr)
	login(t, conn)

	time.Sleep(testkit.Limit * 3 / 2)
	exchange(t, conn, 0, []byte{comPing})
}

func TestIdleClientIsDropped(t *testing.T) {
	addr, _ := startMySQL(t, func(h *testkit.Harness) {
		h.Config.Timeouts.Idle = testkit.Limit
	})
	conn := testkit.Dial(t, addr)
	login(t, conn)
	testkit.RequireClosed(t, conn)
}
