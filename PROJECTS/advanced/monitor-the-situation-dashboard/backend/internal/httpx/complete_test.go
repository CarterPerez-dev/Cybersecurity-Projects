/*
©AngelaMos | 2026
complete_test.go

Tests for the filter of incomplete entries

Tests:
  Incomplete entries are left out
  An empty list is fine, a missing one is an error
  If all entries are incomplete, the error quotes the beginning of the first

Connects to:
  complete.go - the code under test
*/

package httpx_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

type entry struct {
	ID   string
	Text string
}

func (e entry) hasID() bool { return e.ID != "" }

func TestComplete_LeavesOutIncompleteEntries(t *testing.T) {
	complete, err := httpx.Complete("test",
		[]entry{{ID: "a"}, {Text: "no id"}, {ID: "b"}}, entry.hasID)
	require.NoError(t, err)
	require.Equal(t, []entry{{ID: "a"}, {ID: "b"}}, complete)
}

func TestComplete_AListCanBeEmptyButNotMissing(t *testing.T) {
	complete, err := httpx.Complete("test", []entry{}, entry.hasID)
	require.NoError(t, err)
	require.Empty(t, complete)

	_, err = httpx.Complete("test", nil, entry.hasID)
	require.ErrorContains(t, err, "no list of entries")
}

func TestComplete_ShowsAnEntryIfAllAreIncomplete(t *testing.T) {
	_, err := httpx.Complete("test", []entry{
		{Text: "first " + strings.Repeat("long ", 100)}, {Text: "second"},
	}, entry.hasID)
	require.ErrorContains(t, err,
		"all 2 entries are incomplete: {ID: Text:first long")
	require.Less(t, len(err.Error()), 300)
}
