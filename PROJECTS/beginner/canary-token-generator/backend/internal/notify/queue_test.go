/*
©AngelaMos | 2026
queue_test.go

Tests for the order of the queue and for what it keeps

They belong to the package itself, because fairQueue is not exported. How the
workers get along with it is tested in service_test.go.

Tests:
  After its first alert, a token with three waits for the others
  An alert that is dropped or done leaves nothing behind

Connects to:
  queue.go - the code under test
*/

package notify

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
)

func jobFor(tokenID string) dispatchJob {
	return dispatchJob{
		info: event.NotifyInfo{TokenID: tokenID},
		evt:  &event.Event{},
	}
}

func TestFairQueue_TokensTakeTurns(t *testing.T) {
	t.Parallel()
	q := newFairQueue(10)
	for _, token := range []string{"a", "a", "a", "b", "c"} {
		require.Nil(t, q.push(jobFor(token)))
	}

	var order []string
	for range 5 {
		job, ok := q.pop()
		require.True(t, ok)
		order = append(order, job.info.TokenID)
		q.done(job)
	}

	require.Equal(t, []string{"a", "b", "c", "a", "a"}, order)
}

func TestFairQueue_ForgetsIdleTokens(t *testing.T) {
	t.Parallel()
	q := newFairQueue(1)
	require.Nil(t, q.push(jobFor("first")))

	dropped := q.push(jobFor("second"))
	require.NotNil(t, dropped)
	require.Equal(t, "second", dropped.info.TokenID)
	require.Len(t, q.lanes, 1)

	job, ok := q.pop()
	require.True(t, ok)
	q.done(job)
	require.Empty(t, q.lanes)
	require.Zero(t, q.queued)
}
