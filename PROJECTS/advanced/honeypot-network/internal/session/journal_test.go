/*
©AngelaMos | 2026
journal_test.go
*/

package session

import (
	"bytes"
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type stallingStore struct {
	release chan struct{}
	saved   []types.Session
}

func (s *stallingStore) SaveSession(
	ctx context.Context, sess *types.Session,
) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.release:
		s.saved = append(s.saved, *sess)
		return nil
	}
}

func journaledTracker(
	log *bytes.Buffer,
) (*Tracker, *Journal, *stallingStore) {
	store := &stallingStore{release: make(chan struct{})}
	journal := NewJournal(store, zerolog.New(log))
	tracker := NewTracker()
	tracker.SetOnStart(journal.Record)
	tracker.SetOnEnd(journal.Record)
	return tracker, journal, store
}

func startSession(tracker *Tracker) *types.Session {
	return tracker.Start(
		"sensor-01", types.ServiceSSH, "10.0.0.1", 54321, 2222,
	)
}

func TestStalledStoreHoldsUpNoSession(t *testing.T) {
	var log bytes.Buffer
	tracker, journal, store := journaledTracker(&log)
	stopped := make(chan error, 1)
	go func() { stopped <- journal.Start(t.Context()) }()

	sess := startSession(tracker)
	tracker.SetLogin(sess.ID, true, "root", "SSH-2.0-test")
	tracker.End(sess.ID)
	assert.Zero(t, tracker.Count())

	close(store.release)
	journal.Close()
	require.NoError(t, <-stopped)

	require.Len(t, store.saved, 2)
	start, end := store.saved[0], store.saved[1]
	assert.Equal(t, sess.ID, start.ID)
	assert.Nil(t, start.EndedAt)
	assert.Empty(t, start.Username, "a copy from the time of the start")
	assert.Equal(t, sess.ID, end.ID)
	assert.NotNil(t, end.EndedAt)
	assert.Equal(t, "root", end.Username)
	assert.Empty(t, log.String())
}

func TestHangingWriteIsGivenUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		tracker, journal, store := journaledTracker(&log)
		go func() { _ = journal.Start(t.Context()) }()

		first := startSession(tracker)
		time.Sleep(config.DefaultDBTimeout + time.Second)
		synctest.Wait()
		assert.Contains(t, log.String(), first.ID)

		close(store.release)
		second := startSession(tracker)
		journal.Close()
		synctest.Wait()
		require.Len(t, store.saved, 1)
		assert.Equal(t, second.ID, store.saved[0].ID)
	})
}

func TestFullJournalNamesTheLostSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		tracker, _, _ := journaledTracker(&log)
		for range config.DefaultEventBusBuffer {
			startSession(tracker)
		}
		assert.Empty(t, log.String())

		lost := startSession(tracker)
		assert.Contains(t, log.String(), lost.ID)
	})
}

func TestClosedJournalIgnoresSessions(t *testing.T) {
	var log bytes.Buffer
	tracker, journal, _ := journaledTracker(&log)
	sess := startSession(tracker)

	journal.Close()
	journal.Close()
	assert.NotPanics(t, func() { tracker.End(sess.ID) })
}
