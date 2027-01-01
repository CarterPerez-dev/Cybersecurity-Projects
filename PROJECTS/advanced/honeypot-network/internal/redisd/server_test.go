/*
©AngelaMos | 2026
server_test.go

Tests for the Redis honeypot, with requests that are written out by hand

Three tests compare the heap of the whole process with heapLimit, so none of the
tests here may run in parallel.

Tests:
  Impossible lengths end the connection, and no client can fill the memory
  Inline and RESP commands get the replies of Redis
  Every server has an identity of its own, and keeps it while it runs
  Logins and exploits are reported, and AUTH without a password is no login
  A client that hangs up loses no command, unless it has flooded the sensor
  Silent and idle clients are dropped, and a command lifts the first limit

Connects to:
  server.go, protocol.go, commands.go - the code under test
  service.go (testkit) - Harness runs the service, HeapInUse() measures the heap
*/

package redisd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/testkit"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const heapLimit = 64 << 20

func startRedis(
	t *testing.T, configure ...func(h *testkit.Harness),
) (string, *testkit.Harness) {
	t.Helper()

	h := testkit.NewHarness(t)
	h.Config.Redis.Port = testkit.FreePort(t)
	for _, apply := range configure {
		apply(h)
	}
	svc := New(h.Config, h.Events, h.Logger, h.Tracker, h.Limiter)
	return h.Run(t, svc, h.Config.Redis.Port), h
}

func send(t *testing.T, conn net.Conn, raw string) {
	t.Helper()

	_, err := io.WriteString(conn, raw)
	require.NoError(t, err)
}

func readReply(t *testing.T, r *bufio.Reader) string {
	t.Helper()

	line, err := r.ReadString('\n')
	require.NoError(t, err)
	return strings.TrimRight(line, "\r\n")
}

func requirePong(t *testing.T, addr string) {
	t.Helper()

	conn := testkit.Dial(t, addr)
	send(t, conn, "PING\r\n")
	require.Equal(t, "+PONG", readReply(t, bufio.NewReader(conn)))
}

func TestHostileLengthsEndOnlyTheirConnection(t *testing.T) {
	tests := []struct {
		name   string
		packet string
		reply  string
	}{
		{
			"bulk length near the integer limit",
			"*1\r\n$9223372036854775806\r\n",
			"-ERR Protocol error: invalid bulk length",
		},
		{
			"negative bulk length",
			"*1\r\n$-2\r\n",
			"-ERR Protocol error: invalid bulk length",
		},
		{
			"argument count at the integer limit",
			"*9223372036854775807\r\n",
			"-ERR Protocol error: invalid multibulk length",
		},
		{
			"argument count that is not a number",
			"*x\r\n",
			"-ERR Protocol error: invalid multibulk length",
		},
		{
			"argument count with a leading zero",
			"*01\r\n$4\r\nPING\r\n",
			"-ERR Protocol error: invalid multibulk length",
		},
		{
			"argument without a length",
			"*1\r\nPING\r\n",
			"-ERR Protocol error: expected '$', got 'P'",
		},
		{
			"inline command without an end",
			strings.Repeat("A", 2*config.DefaultMaxLineLength),
			"-ERR Protocol error: too big inline request",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr, h := startRedis(t)

			conn := testkit.Dial(t, addr)
			send(t, conn, tt.packet)
			assert.Equal(t, tt.reply, readReply(t, bufio.NewReader(conn)))

			require.Eventually(t, func() bool {
				return h.Tracker.Count() == 0
			}, testkit.Timeout, testkit.Tick, "session must end")
			requirePong(t, addr)
		})
	}
}

func TestUnfinishedBulkStringDoesNotGrowTheHeap(t *testing.T) {
	addr, _ := startRedis(t)

	conn := testkit.Dial(t, addr)
	send(t, conn, "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$536870912\r\n")
	chunk := make([]byte, 1<<20)
	for range 200 {
		if _, err := conn.Write(chunk); err != nil {
			break
		}
	}

	assert.Less(t, testkit.HeapInUse(), uint64(heapLimit))
	requirePong(t, addr)
}

func TestStoredKeysAreBounded(t *testing.T) {
	addr, _ := startRedis(t)

	conn := testkit.Dial(t, addr)
	replies := make(chan string, 1)
	go func() {
		all, _ := io.ReadAll(conn)
		replies <- string(all)
	}()

	const keys = 1200
	value := strings.Repeat("v", 64<<10)
	for i := range keys {
		_, err := fmt.Fprintf(conn,
			"*3\r\n$3\r\nSET\r\n$4\r\n%04d\r\n$%d\r\n%s\r\n",
			i, len(value), value,
		)
		require.NoError(t, err)
	}
	require.Eventually(t, func() bool {
		return testkit.HeapInUse() < heapLimit
	}, testkit.Timeout, testkit.Tick)

	send(t, conn, "QUIT\r\n")
	assert.Contains(t, <-replies, "-OOM command not allowed")
}

func TestLargeRepliesAreNotQueuedForASlowReader(t *testing.T) {
	addr, _ := startRedis(t)

	conn := testkit.Dial(t, addr)
	value := strings.Repeat("v", 512<<10)
	send(t, conn, fmt.Sprintf(
		"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$%d\r\n%s\r\n", len(value), value,
	))
	require.Equal(t, "+OK", readReply(t, bufio.NewReader(conn)))

	send(t, conn, strings.Repeat("GET k\r\n", 1000))
	assert.Never(t, func() bool {
		return testkit.HeapInUse() > heapLimit
	}, 50*testkit.Tick, testkit.Tick)
}

func TestCommandsOverBothRequestFormats(t *testing.T) {
	tests := []struct {
		name    string
		request string
		want    string
	}{
		{"inline ping", "PING\r\n", "+PONG\r\n"},
		{"bulk ping", "*1\r\n$4\r\nPING\r\n", "+PONG\r\n"},
		{"ping with payload", "PING hi\r\n", "$2\r\nhi\r\n"},
		{
			"quoted inline value",
			"SET k \"a b\\n\"\r\nGET k\r\n",
			"+OK\r\n$4\r\na b\n\r\n",
		},
		{
			"binary bulk value",
			"*3\r\n$3\r\nset\r\n$1\r\nk\r\n$3\r\n\r\n\x00\r\nGET k\r\n",
			"+OK\r\n$3\r\n\r\n\x00\r\n",
		},
		{
			"unbalanced quotes",
			"SET k \"a b\r\n",
			"-ERR Protocol error: unbalanced quotes in request\r\n",
		},
		{
			"escapes in double quotes",
			"PING \"\\x41\\x00\\xzz\\a\\b\\\"\\\\\"\r\n",
			"$9\r\nA\x00xzz\a\b\"\\\r\n",
		},
		{
			"quoted part of an inline argument",
			"PING a'b c'\r\nPING \"\"\r\nPING 'it\\'s'\r\nPING a\\nb\r\n",
			"$4\r\nab c\r\n$0\r\n\r\n$4\r\nit's\r\n$4\r\na\\nb\r\n",
		},
		{
			"blank lines and empty arrays",
			"\r\n*0\r\n*-1\r\nPING\r\n",
			"+PONG\r\n",
		},
		{
			"login without or with too many arguments",
			"AUTH\r\nAUTH a b c\r\n",
			"-ERR wrong number of arguments for 'auth' command\r\n" +
				"-ERR syntax error\r\n",
		},
		{"missing key", "GET nope\r\n", "$-1\r\n"},
		{"key count", "SET a 1\r\nDBSIZE\r\n", "+OK\r\n:1\r\n"},
		{
			"config parameter",
			"CONFIG GET dir\r\n",
			"*2\r\n$3\r\ndir\r\n$14\r\n/var/lib/redis\r\n",
		},
		{
			"line break in an unknown command name",
			"*1\r\n$6\r\nA\r\n+OK\r\n",
			"-ERR unknown command 'a  +ok'\r\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr, _ := startRedis(t)

			conn := testkit.Dial(t, addr)
			send(t, conn, tt.request+"QUIT\r\n")
			got, err := io.ReadAll(conn)
			require.NoError(t, err)
			assert.Equal(t, tt.want, string(
				bytes.TrimSuffix(got, []byte("+OK\r\n")),
			))
		})
	}
}

func serverInfo(t *testing.T, addr string) map[string]string {
	t.Helper()

	conn := testkit.Dial(t, addr)
	send(t, conn, "INFO\r\nQUIT\r\n")
	reply, err := io.ReadAll(conn)
	require.NoError(t, err)

	info := make(map[string]string)
	for line := range strings.SplitSeq(string(reply), "\r\n") {
		if name, value, ok := strings.Cut(line, ":"); ok {
			info[name] = value
		}
	}
	return info
}

func TestEveryServerHasItsOwnIdentity(t *testing.T) {
	first, h := startRedis(t)
	second, _ := startRedis(t)

	info, other := serverInfo(t, first), serverInfo(t, second)
	assert.Equal(t, h.Config.Redis.ServerVersion, info["redis_version"])
	assert.Regexp(t, `^[0-9a-f]{40}$`, info["run_id"])
	assert.Regexp(t, `^[0-9a-f]{16}$`, info["redis_build_id"])
	for _, name := range []string{"run_id", "redis_build_id"} {
		assert.NotEqual(t, other[name], info[name], name)
		assert.Equal(t, serverInfo(t, first)[name], info[name], name)
	}

	uptime, err := strconv.Atoi(info["uptime_in_seconds"])
	require.NoError(t, err)
	assert.Less(t, time.Duration(uptime)*time.Second, 2*testkit.Timeout)
}

func TestCommandsAreCountedAndPublished(t *testing.T) {
	addr, h := startRedis(t)
	commands := h.Bus.Subscribe(10, config.TopicCommand)

	conn := testkit.Dial(t, addr)
	send(t, conn, "CONFIG SET dir /tmp\r\n")
	require.Equal(t, "+OK", readReply(t, bufio.NewReader(conn)))

	ev := <-commands
	assert.Equal(t, types.EventCommand, ev.EventType)
	assert.JSONEq(
		t,
		`{"command":"CONFIG SET","raw":"CONFIG SET dir /tmp"}`,
		string(ev.ServiceData),
	)
	sess := h.Tracker.Get(ev.SessionID)
	require.NotNil(t, sess)
	assert.Equal(t, 1, sess.CommandCount)
}

func TestLoginsAreAnsweredLikeRedisAndReported(t *testing.T) {
	const (
		noPassword = "-ERR AUTH <password> called without any password " +
			"configured for the default user. Are you sure your " +
			"configuration is correct?"
		wrongUser = "-WRONGPASS invalid username-password pair or user " +
			"is disabled."
	)
	tests := []struct {
		request  string
		reply    string
		kind     types.EventType
		username string
		password string
	}{
		{
			"AUTH hunter2", noPassword,
			types.EventLoginFailed, "default", "hunter2",
		},
		{
			`AUTH ""`, noPassword,
			types.EventLoginFailed, "default", "",
		},
		{
			"auth admin s3cret", wrongUser,
			types.EventLoginFailed, "admin", "s3cret",
		},
		{
			"AUTH default s3cret", "+OK",
			types.EventLoginSuccess, "default", "s3cret",
		},
		{
			"HELLO 3 AUTH default s3cret SETNAME x",
			"-ERR unknown command 'hello'",
			types.EventLoginFailed, "default", "s3cret",
		},
	}

	for _, tt := range tests {
		t.Run(tt.request, func(t *testing.T) {
			addr, h := startRedis(t)
			logins := h.Bus.Subscribe(1, config.TopicAuth)
			conn := testkit.Dial(t, addr)
			send(t, conn, tt.request+"\r\n")
			assert.Equal(t, tt.reply, readReply(t, bufio.NewReader(conn)))

			ev := testkit.Next(t, logins)
			assert.Equal(t, tt.kind, ev.EventType)
			assert.NotZero(t, ev.SourcePort)
			assert.Equal(t,
				tt.kind == types.EventLoginSuccess,
				h.Tracker.Get(ev.SessionID).LoginSuccess,
			)
			var data map[string]string
			require.NoError(t, json.Unmarshal(ev.ServiceData, &data))
			assert.Equal(t, map[string]string{
				"username":    tt.username,
				"password":    tt.password,
				"auth_method": "password",
			}, data)
		})
	}
}

func TestCommandsWithoutCredentialsAreNoLogins(t *testing.T) {
	addr, h := startRedis(t)
	logins := h.Bus.Subscribe(10, config.TopicAuth)

	conn := testkit.Dial(t, addr)
	send(t, conn,
		"AUTH\r\nAUTH a b c\r\nHELLO 3\r\nHELLO 3 AUTH x\r\nQUIT\r\n",
	)
	testkit.RequireClosed(t, conn)
	assert.Empty(t, logins)
}

func TestExploitsAreReportedWithTheirTags(t *testing.T) {
	for request, tag := range map[string]string{
		"CONFIG SET dir /tmp":       "redis-rce",
		"SLAVEOF 203.0.113.7 6379":  "unauthorized-replication",
		"REPLICAOF 203.0.113.7 637": "unauthorized-replication",
		"MODULE LOAD /tmp/x.so":     "module-load",
	} {
		t.Run(request, func(t *testing.T) {
			addr, h := startRedis(t)
			exploits := h.Bus.Subscribe(1, config.TopicExploit)
			send(t, testkit.Dial(t, addr), request+"\r\n")

			ev := testkit.Next(t, exploits)
			assert.Contains(t, ev.Tags, "redis-exploit")
			assert.Contains(t, ev.Tags, tag)
			assert.Contains(t, string(ev.ServiceData), request)
		})
	}
}

func TestHangingUpLosesNoCommand(t *testing.T) {
	addr, h := startRedis(t)
	const commands = 50
	sess := h.SendAndHangUp(
		t, addr, strings.Repeat("SAVE\r\n", commands),
	)
	assert.Equal(t, commands, sess.CommandCount)
}

func TestLostClientLeavesNoBacklog(t *testing.T) {
	addr, h := startRedis(t, func(h *testkit.Harness) {
		h.LimitEvents(t, 5*testkit.Tick, 20)
	})
	const commands = 1000
	sess := h.SendAndHangUp(
		t, addr, strings.Repeat("SAVE\r\n", commands),
	)
	assert.Less(t, sess.CommandCount, commands)
}

func TestSilentClientIsDropped(t *testing.T) {
	addr, _ := startRedis(t, func(h *testkit.Harness) {
		h.Config.Timeouts.Login = testkit.Limit
	})
	testkit.RequireClosed(t, testkit.Dial(t, addr))
}

func TestFirstCommandLiftsTheLoginLimit(t *testing.T) {
	addr, _ := startRedis(t, func(h *testkit.Harness) {
		h.Config.Timeouts.Login = testkit.Limit
	})
	conn := testkit.Dial(t, addr)
	replies := bufio.NewReader(conn)
	send(t, conn, "PING\r\n")
	require.Equal(t, "+PONG", readReply(t, replies))

	time.Sleep(testkit.Limit * 3 / 2)
	send(t, conn, "PING\r\n")
	assert.Equal(t, "+PONG", readReply(t, replies))
}

func TestIdleClientIsDropped(t *testing.T) {
	addr, _ := startRedis(t, func(h *testkit.Harness) {
		h.Config.Timeouts.Idle = testkit.Limit
	})
	conn := testkit.Dial(t, addr)
	send(t, conn, "PING\r\n")
	require.Equal(t, "+PONG", readReply(t, bufio.NewReader(conn)))
	testkit.RequireClosed(t, conn)
}
