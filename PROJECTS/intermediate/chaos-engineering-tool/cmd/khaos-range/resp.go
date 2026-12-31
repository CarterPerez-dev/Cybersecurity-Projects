/*
©AngelaMos | 2026
resp.go

Counts requests in Redis with INCR and EXPIRE, on a new connection each time

The expiry is only set when INCR has made a new key. If EXPIRE gets lost, the
key stays in Redis, but the limit still works, because every window has a key of
its own. Both answers are integers in RESP2 and in RESP3, and the Redis of the
range has no password, so there is no HELLO and no AUTH. The timeouts are short,
because khaos waits 5 seconds for an answer and has to see what the limiter
decides.

Connects to:
  controlgateway.go - calls respCount() with the key of the current window
  compose.yml - starts that Redis
  controlgateway_test.go - has a stand-in for it
*/

package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	respINCR   = "INCR"
	respEXPIRE = "EXPIRE"

	respInteger = ':'
	respError   = '-'
	respCRLF    = "\r\n"

	respDialTimeout = 400 * time.Millisecond
	respIOTimeout   = 400 * time.Millisecond

	errRESPReply = "the datastore answered %q, which is not an integer reply"
)

var errRESPRefused = errors.New("the datastore refused the command")

func respCount(address, key string, window time.Duration) (int64, error) {
	conn, err := net.DialTimeout("tcp", address, respDialTimeout)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()

	if err = conn.SetDeadline(time.Now().Add(respIOTimeout)); err != nil {
		return 0, err
	}

	reader := bufio.NewReader(conn)

	count, err := respCommand(conn, reader, respINCR, key)
	if err != nil {
		return 0, err
	}

	if count == 1 {
		seconds := strconv.FormatInt(int64(window.Seconds()), 10)
		if _, err = respCommand(
			conn,
			reader,
			respEXPIRE,
			key,
			seconds,
		); err != nil {
			return 0, err
		}
	}

	return count, nil
}

func respCommand(
	conn net.Conn,
	reader *bufio.Reader,
	parts ...string,
) (int64, error) {
	if _, err := conn.Write([]byte(respEncode(parts))); err != nil {
		return 0, err
	}

	return respInteger64(reader)
}

func respEncode(parts []string) string {
	var out strings.Builder

	out.WriteString("*" + strconv.Itoa(len(parts)) + respCRLF)

	for _, part := range parts {
		out.WriteString("$" + strconv.Itoa(len(part)) + respCRLF)
		out.WriteString(part + respCRLF)
	}

	return out.String()
}

func respInteger64(reader *bufio.Reader) (int64, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return 0, err
	}

	line = strings.TrimRight(line, respCRLF)

	if line == "" {
		return 0, fmt.Errorf(errRESPReply, line)
	}

	if line[0] == respError {
		return 0, fmt.Errorf("%w: %s", errRESPRefused, line[1:])
	}

	if line[0] != respInteger {
		return 0, fmt.Errorf(errRESPReply, line)
	}

	count, err := strconv.ParseInt(line[1:], 10, 64)
	if err != nil {
		return 0, err
	}

	return count, nil
}
