/*
©AngelaMos | 2026
storable.go

Text that Postgres can store, and the error about text that it cannot

A text column takes valid UTF-8 without zero bytes. A client that sends anything
else, as a name for example, has made a mistake and gets a 400. Text that is
only written down, such as the user agent of a browser, is repaired instead.

Key exports:
  StorableText - Replaces what cannot be stored

Connects to:
  response.go - InternalServerError() asks isUnstorable()
  handler.go (auth) - stores the user agent of a session
  repo.go (state) - stores the errors of the collectors
*/

package core

import (
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	zeroByte = "\x00"

	invalidByteSequence = "22021"
)

func StorableText(text string) string {
	const unreadable = string(utf8.RuneError)
	return strings.ReplaceAll(
		strings.ToValidUTF8(text, unreadable), zeroByte, unreadable)
}

func isUnstorable(err error) bool {
	var refusal *pgconn.PgError
	return errors.As(err, &refusal) && refusal.Code == invalidByteSequence
}
