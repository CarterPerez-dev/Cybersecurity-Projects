/*
©AngelaMos | 2026
cursor_test.go

Tests for the text form of a cursor

Tests:
  A cursor comes back from its text as it was, up to the highest time and ID
  A text that no page has given out is refused

Connects to:
  cursor.go - the code under test
*/

package event_test

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
)

func TestCursor_ComesBackFromItsText(t *testing.T) {
	t.Parallel()
	for text, cursor := range map[string]event.Cursor{
		"1767139200123456-42": {
			TriggeredAt: time.Date(2025, 12, 31, 0, 0, 0, 123456000, time.UTC),
			ID:          42,
		},
		"0-1": {TriggeredAt: time.UnixMicro(0).UTC(), ID: 1},
		"9223372036854775807-9223372036854775807": {
			TriggeredAt: time.UnixMicro(math.MaxInt64).UTC(),
			ID:          math.MaxInt64,
		},
	} {
		t.Run(text, func(t *testing.T) {
			t.Parallel()

			parsed, err := event.ParseCursor(text)

			require.NoError(t, err)
			require.Equal(t, cursor, parsed)
			require.Equal(t, text, cursor.String())
		})
	}
}

func TestParseCursor_RefusesWhatNoPageHasGivenOut(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"", "-", "42", "42-", "-42", "42-0", "-1-42", "1--42", "+1-42", "1-2-3",
		"1 -42", "1e3-42", "soon-42", "1-soon", "9223372036854775808-1",
		"1-9223372036854775808", "18446744073709551616-1",
	} {
		t.Run(text, func(t *testing.T) {
			t.Parallel()

			_, err := event.ParseCursor(text)

			require.ErrorContains(t, err, "invalid cursor")
		})
	}
}
