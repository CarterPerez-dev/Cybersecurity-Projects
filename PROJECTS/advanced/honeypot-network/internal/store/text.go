/*
©AngelaMos | 2026
text.go

Makes bytes from the network storable in PostgreSQL

TEXT and JSONB reject NUL, and TEXT rejects invalid UTF-8. Attackers
send both in names, passwords, paths, and commands. NUL is kept as the
visible text \x00 so that a record is never lost to the value it holds.
A B-tree index rejects a row as well if its value is longer than about
2,700 bytes, so a value with such an index is cut before that.

The replacer for JSON matches escaped backslashes only to step over
them. Without that, the text \u0000 typed by an attacker would lose its
backslash and leave broken JSON behind.
*/

package store

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"github.com/CarterPerez-dev/hive/internal/config"
)

const (
	nul        = "\x00"
	visibleNUL = `\x00`

	nulInJSON        = `\u0000`
	visibleNULInJSON = `\\x00`
	backslashInJSON  = `\\`
)

var jsonCleaner = strings.NewReplacer(
	backslashInJSON, backslashInJSON,
	nulInJSON, visibleNULInJSON,
)

func cleanText(s string) string {
	s = strings.ToValidUTF8(s, string(utf8.RuneError))
	return strings.ReplaceAll(s, nul, visibleNUL)
}

func indexedText(s string) string {
	s = cleanText(s)
	if len(s) > config.DefaultMaxIndexedSize {
		s = strings.ToValidUTF8(s[:config.DefaultMaxIndexedSize], "")
	}
	return s
}

func cleanJSON(data []byte) []byte {
	if !bytes.Contains(data, []byte(nulInJSON)) {
		return data
	}
	return []byte(jsonCleaner.Replace(string(data)))
}
