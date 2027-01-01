/*
©AngelaMos | 2026
silent_redis.go

Stands in for a Redis that hangs, without a container

It greets a client and answers PING, so core.NewRedis takes it for a working
server. After that it accepts every command and says nothing, unless the test
has given it an answer for that command. After FallSilent it answers nothing at
all.

Key exports:
  SilentRedis, NewSilentRedis - The server, with its URL and FallSilent()
  Received - The commands that have arrived so far, with their arguments

Connects to:
  redis_test.go (core), ratelimit_test.go (middleware), snapshot_test.go and
    cached_test.go (enrich) - check that nobody waits for long
  stages_test.go (cmd/api) - looks for the last event in what has arrived
*/

package testdb

import (
	"bufio"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

type SilentRedis struct {
	URL string

	mu       sync.Mutex
	answers  map[string]string
	received [][]string
}

func NewSilentRedis(
	t *testing.T,
	answers map[string]string,
) *SilentRedis {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	s := &SilentRedis{
		URL: "redis://" + listener.Addr().String(),
		answers: map[string]string{
			"HELLO":  "-ERR unknown command",
			"CLIENT": "+OK",
			"PING":   "+PONG",
		},
	}
	maps.Copy(s.answers, answers)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *SilentRedis) FallSilent() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.answers)
}

func (s *SilentRedis) Received() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.received)
}

func (s *SilentRedis) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	commands := bufio.NewReader(conn)
	for {
		command, err := readCommand(commands)
		if err != nil {
			return
		}
		answer, isKnown := s.answerTo(command)
		if !isKnown {
			continue
		}
		if _, err := io.WriteString(conn, answer+"\r\n"); err != nil {
			return
		}
	}
}

func (s *SilentRedis) answerTo(
	command []string,
) (answer string, isKnown bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.received = append(s.received, command)
	answer, isKnown = s.answers[strings.ToUpper(command[0])]
	return answer, isKnown
}

func readCommand(r *bufio.Reader) ([]string, error) {
	var length int
	if _, err := fmt.Fscanf(r, "*%d\r\n", &length); err != nil {
		return nil, err
	}
	command := make([]string, length)
	for i := range command {
		var size int
		if _, err := fmt.Fscanf(r, "$%d\r\n", &size); err != nil {
			return nil, err
		}
		word := make([]byte, size+len("\r\n"))
		if _, err := io.ReadFull(r, word); err != nil {
			return nil, err
		}
		command[i] = string(word[:size])
	}
	return command, nil
}
