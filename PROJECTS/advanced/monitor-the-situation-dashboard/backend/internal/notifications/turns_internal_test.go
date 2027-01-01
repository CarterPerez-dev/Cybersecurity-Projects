/*
©AngelaMos | 2026
turns_internal_test.go

Test for what stays in memory after a change to a Telegram bot

It is in the package notifications itself, because it looks at the queues.

Tests:
  A queue is forgotten with its last request, also if that has given up

Connects to:
  turns.go - the code under test
*/

package notifications

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTurns_ForgetAQueueThatNobodyNeeds(t *testing.T) {
	const token = "123456789:SECRET"
	changes := newTurns()
	end, err := changes.take(t.Context(), token)
	require.NoError(t, err)

	over, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = changes.take(over, token)
	require.ErrorIs(t, err, context.Canceled)
	require.Contains(t, changes.queues, token)

	end()
	require.Empty(t, changes.queues)
}
