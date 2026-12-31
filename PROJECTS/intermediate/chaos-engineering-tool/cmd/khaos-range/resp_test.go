/*
©AngelaMos | 2026
resp_test.go

Tests for the commands that the limiter sends to Redis, and for the replies

The stand-in for Redis in controlgateway_test.go skips the length in front of
each part, so a wrong one is noticed only here.

Tests:
  Only an integer is a count, and any other reply is an error with a zero
  An error that Redis sends can be told from a broken connection
  A command is an array of bulk strings with the right lengths

Connects to:
  resp.go - the code under test
*/

package main

import (
	"bufio"
	"errors"
	"strings"
	"testing"
)

func TestOnlyAnIntegerReplyIsReadAsACount(t *testing.T) {
	for _, row := range []struct {
		name    string
		reply   string
		want    int64
		counted bool
	}{
		{"an integer", ":5\r\n", 5, true},
		{"zero", ":0\r\n", 0, true},
		{"an unknown command", "-ERR unknown command\r\n", 0, false},
		{
			"the wrong type",
			"-WRONGTYPE Operation against a key holding the wrong kind of value\r\n",
			0,
			false,
		},
		{
			"a non-integer value",
			"-ERR value is not an integer or out of range\r\n",
			0,
			false,
		},
		{"an empty reply", "\r\n", 0, false},
		{"a simple string", "+PONG\r\n", 0, false},
		{"an int64 overflow", ":9223372036854775808\r\n", 0, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			count, err := respInteger64(
				bufio.NewReader(strings.NewReader(row.reply)),
			)

			if row.counted {
				if err != nil {
					t.Fatalf("an integer reply errored: %v", err)
				}

				if count != row.want {
					t.Fatalf("count = %d, want %d", count, row.want)
				}

				return
			}

			if err == nil {
				t.Fatalf(
					"%q was read as the count %d rather than refused",
					row.reply,
					count,
				)
			}

			if count != 0 {
				t.Fatalf(
					"%q errored AND returned %d; a caller reading the count "+
						"before the error gets garbage",
					row.reply,
					count,
				)
			}
		})
	}
}

func TestARefusalIsDistinguishableFromATransportFailure(t *testing.T) {
	_, err := respInteger64(
		bufio.NewReader(strings.NewReader("-ERR unknown command\r\n")),
	)

	if !errors.Is(err, errRESPRefused) {
		t.Fatalf("an -ERR reply did not classify as a refusal: %v", err)
	}
}

func TestTheEncodingIsAnArrayOfBulkStrings(t *testing.T) {
	got := respEncode([]string{respINCR, "a-key"})
	want := "*2\r\n$4\r\nINCR\r\n$5\r\na-key\r\n"

	if got != want {
		t.Fatalf("respEncode = %q, want %q", got, want)
	}
}
