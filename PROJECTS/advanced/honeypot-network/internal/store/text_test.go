/*
©AngelaMos | 2026
text_test.go

Tests for making captured bytes storable in PostgreSQL

Tests:
  A NUL in JSON becomes the visible text \x00
  \u0000 that somebody typed stays as it is, and so do other characters
  Text for an index is cut at the limit, and never inside a character

Connects to:
  text.go - the code under test
  constants.go - DefaultMaxIndexedSize is the limit
*/

package store

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
)

func TestCapturedDataKeepsNULAsVisibleText(t *testing.T) {
	tests := []struct {
		name     string
		captured string
		want     string
	}{
		{"NUL", "/etc/passwd\x00.jpg", `/etc/passwd\x00.jpg`},
		{"several", "\x00\x00", `\x00\x00`},
		{"behind a backslash", "\\\x00", `\\x00`},
		{"typed as an escape", `\u0000`, `\u0000`},
		{"typed behind a backslash", `\\u0000`, `\\u0000`},
		{"other characters", "\x01\t\"\\\u2028", "\x01\t\"\\\u2028"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(map[string]string{"raw": tt.captured})
			require.NoError(t, err)

			var stored map[string]string
			require.NoError(t, json.Unmarshal(cleanJSON(data), &stored))
			assert.Equal(t, tt.want, stored["raw"])
		})
	}

	assert.Nil(t, cleanJSON(nil))
}

func TestIndexedTextIsCutBetweenCharacters(t *testing.T) {
	const limit = config.DefaultMaxIndexedSize
	longest := strings.Repeat("a", limit)
	accents := "a" + strings.Repeat("é", limit)

	for captured, want := range map[string]string{
		"":             "",
		"ro\x00ot\xff": `ro\x00ot` + "\uFFFD",
		longest:        longest,
		longest + "a":  longest,
		accents:        accents[:limit-1],
	} {
		assert.Equal(t, want, indexedText(captured))
	}
}
