/*
©AngelaMos | 2026
commands.go

Redis command handlers for the RESP protocol honeypot

Emulates enough Redis commands to engage automated scanners and
manual attackers. CONFIG SET and SLAVEOF commands are logged as
exploit attempts since they are commonly used for cryptominer
deployment and unauthorized replication attacks. The identifiers that a
real server draws at random are random here too, because a fixed one
would let a single search find every hive.
*/

package redisd

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const (
	maxKeyspaceSize = 4 << 20
	keyOverhead     = 64

	buildIDSize   = 8
	runIDSize     = 20
	secondsPerDay = 24 * 60 * 60
)

type keyStore struct {
	data  map[string]string
	bytes int
}

func newKeyStore() *keyStore {
	return &keyStore{data: make(map[string]string)}
}

func (s *keyStore) set(k, v string) bool {
	bytes := s.bytes + len(k) + len(v) + keyOverhead
	if old, exists := s.data[k]; exists {
		bytes -= len(k) + len(old) + keyOverhead
	}
	if bytes > maxKeyspaceSize {
		return false
	}

	s.data[k] = v
	s.bytes = bytes
	return true
}

func (s *keyStore) get(k string) (string, bool) {
	v, ok := s.data[k]
	return v, ok
}

func (s *keyStore) size() int {
	return len(s.data)
}

func (s *keyStore) flush() {
	s.data = make(map[string]string)
	s.bytes = 0
}

type identity struct {
	version string
	buildID string
	runID   string
	started time.Time
}

func newIdentity(version string) *identity {
	return &identity{
		version: version,
		buildID: randomHex(buildIDSize),
		runID:   randomHex(runIDSize),
		started: time.Now(),
	}
}

func randomHex(size int) string {
	id := make([]byte, size)
	_, _ = rand.Read(id)
	return hex.EncodeToString(id)
}

func handleCommand(
	w *replyWriter, args []string,
	server *identity, keys *keyStore,
) string {
	name := strings.ToUpper(args[0])

	switch name {
	case "PING":
		if len(args) > 1 {
			w.WriteBulk(args[1])
			return name
		}
		w.WriteString("PONG")
		return name

	case cmdAuth:
		handleAuth(w, args)
		return name

	case "INFO":
		w.WriteBulk(server.info())
		return name

	case "CONFIG":
		return handleConfig(w, args)

	case "SET":
		if len(args) < 3 {
			w.WriteError(
				"ERR wrong number of arguments for 'set' command",
			)
			return name
		}
		if !keys.set(args[1], args[2]) {
			w.WriteError(
				"OOM command not allowed when used memory > 'maxmemory'.",
			)
			return name
		}
		w.WriteString("OK")
		return name

	case "GET":
		if len(args) < 2 {
			w.WriteError(
				"ERR wrong number of arguments for 'get' command",
			)
			return name
		}
		val, ok := keys.get(args[1])
		if ok {
			w.WriteBulk(val)
		} else {
			w.WriteNull()
		}
		return name

	case "KEYS":
		if len(args) < 2 {
			w.WriteError(
				"ERR wrong number of arguments for 'keys' command",
			)
			return name
		}
		w.WriteArray(0)
		return name

	case "DBSIZE":
		w.WriteInt(keys.size())
		return name

	case "COMMAND":
		w.WriteArray(0)
		return name

	case "SELECT":
		w.WriteString("OK")
		return name

	case "FLUSHALL", "FLUSHDB":
		keys.flush()
		w.WriteString("OK")
		return name

	case cmdQuit:
		w.WriteString("OK")
		return name

	case cmdSlaveOf, cmdReplicaOf:
		w.WriteString("OK")
		return name

	case "MODULE":
		w.WriteError(
			"ERR unknown command 'MODULE'",
		)
		return name

	case "EVAL", "EVALSHA":
		w.WriteError(
			"NOSCRIPT No matching script",
		)
		return name

	case "DEBUG":
		w.WriteError(
			"ERR DEBUG command not allowed",
		)
		return name

	case "CLUSTER":
		w.WriteError(
			"ERR This instance has cluster support disabled",
		)
		return name

	default:
		w.WriteError(
			fmt.Sprintf(
				"ERR unknown command '%s'",
				strings.ToLower(name),
			),
		)
		return name
	}
}

func handleAuth(w *replyWriter, args []string) {
	switch {
	case len(args) < 2:
		w.WriteError("ERR wrong number of arguments for 'auth' command")
	case len(args) == 2:
		w.WriteError(
			"ERR AUTH <password> called without any password " +
				"configured for the default user. Are you sure " +
				"your configuration is correct?",
		)
	case len(args) > 3:
		w.WriteError("ERR syntax error")
	case args[1] != defaultUser:
		w.WriteError(
			"WRONGPASS invalid username-password pair " +
				"or user is disabled.",
		)
	default:
		w.WriteString("OK")
	}
}

func handleConfig(w *replyWriter, args []string) string {
	if len(args) < 2 {
		w.WriteError(
			"ERR wrong number of arguments for 'config' command",
		)
		return "CONFIG"
	}

	sub := strings.ToUpper(args[1])

	switch sub {
	case "GET":
		if len(args) < 3 {
			w.WriteError(
				"ERR wrong number of arguments for 'config|get' command",
			)
			return "CONFIG GET"
		}
		param := strings.ToLower(args[2])
		switch param {
		case "dir":
			w.WriteArray(2)
			w.WriteBulk("dir")
			w.WriteBulk("/var/lib/redis")
		case "dbfilename":
			w.WriteArray(2)
			w.WriteBulk("dbfilename")
			w.WriteBulk("dump.rdb")
		case "save":
			w.WriteArray(2)
			w.WriteBulk("save")
			w.WriteBulk("3600 1 300 100 60 10000")
		default:
			w.WriteArray(0)
		}
		return "CONFIG GET"

	case "SET":
		w.WriteString("OK")
		return cmdConfigSet

	case "RESETSTAT":
		w.WriteString("OK")
		return "CONFIG RESETSTAT"

	default:
		w.WriteError(
			fmt.Sprintf(
				"ERR Unknown subcommand or wrong number of arguments for 'config|%s' command",
				strings.ToLower(sub),
			),
		)
		return "CONFIG " + sub
	}
}

func (id *identity) info() string {
	uptime := int(time.Since(id.started).Seconds())
	return fmt.Sprintf(
		"# Server\r\n"+
			"redis_version:%s\r\n"+
			"redis_git_sha1:00000000\r\n"+
			"redis_git_dirty:0\r\n"+
			"redis_build_id:%s\r\n"+
			"redis_mode:standalone\r\n"+
			"os:Linux 5.15.0-105-generic x86_64\r\n"+
			"arch_bits:64\r\n"+
			"multiplexing_api:epoll\r\n"+
			"gcc_version:11.4.0\r\n"+
			"process_id:1024\r\n"+
			"run_id:%s\r\n"+
			"tcp_port:6379\r\n"+
			"uptime_in_seconds:%d\r\n"+
			"uptime_in_days:%d\r\n"+
			"hz:10\r\n\r\n"+
			"# Clients\r\n"+
			"connected_clients:1\r\n"+
			"blocked_clients:0\r\n\r\n"+
			"# Memory\r\n"+
			"used_memory:1048576\r\n"+
			"used_memory_human:1.00M\r\n"+
			"used_memory_rss:2097152\r\n"+
			"used_memory_peak:2097152\r\n"+
			"used_memory_peak_human:2.00M\r\n\r\n"+
			"# Keyspace\r\n"+
			"db0:keys=0,expires=0,avg_ttl=0\r\n",
		id.version, id.buildID, id.runID, uptime, uptime/secondsPerDay,
	)
}
