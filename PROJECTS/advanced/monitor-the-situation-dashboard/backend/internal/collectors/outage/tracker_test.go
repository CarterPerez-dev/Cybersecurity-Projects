/*
©AngelaMos | 2026
tracker_test.go

Tests for which outages the tracker announces

Tests:
  A new outage is announced once, and not at all if it began weeks ago
  The end of a stored outage is announced, any other change is only stored
  An outage that cannot be stored is an error and is not announced

Connects to:
  tracker.go - the code under test
  repo.go - stores the outages in one of the two tests
  repo_test.go - makes the outages and lists what is stored
  testdb.go - starts Postgres for it
*/

package outage_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const source = "ioda"

type recorder struct {
	events []events.Event
}

func (r *recorder) Emit(ev events.Event) { r.events = append(r.events, ev) }

func (r *recorder) announced(t *testing.T) []string {
	t.Helper()
	names := []string{}
	for _, ev := range r.events {
		require.Equal(t, events.TopicInternetOutage, ev.Topic)
		require.Equal(t, source, ev.Source)
		raw, ok := ev.Payload.(json.RawMessage)
		require.True(t, ok)
		var o outage.Outage
		require.NoError(t, json.Unmarshal(raw, &o))
		state := " active"
		if o.EndDate != nil {
			state = " ended"
		}
		names = append(names, o.ID+state)
	}
	r.events = nil
	return names
}

func newTracker(
	repo outage.Repository,
	emitter outage.Emitter,
) *outage.Tracker {
	return outage.NewTracker(outage.TrackerConfig{
		Source: source, Repo: repo, Emitter: emitter,
	})
}

func TestTracker_AnnouncesNewOutagesAndTheirEnd(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	started, ended := now.AddDate(0, 0, -20), now.Add(-time.Hour)
	repo, emitter := outage.NewRepo(testdb.New(t), source), &recorder{}
	tracker := newTracker(repo, emitter)
	announced := func(outages ...outage.Outage) []string {
		t.Helper()
		n, err := tracker.Track(t.Context(), outages)
		require.NoError(t, err)
		names := emitter.announced(t)
		require.EqualValues(t, len(names), n)
		return names
	}

	long := inParaguay("long", started)
	recent := inParaguay("recent", now.Add(-2*time.Hour))
	require.Empty(t, announced(long))
	require.Equal(t, []string{"recent active"}, announced(long, recent))
	require.Empty(t, announced(long, recent))

	long.EndDate, long.Reason = &ended, "CABLE_CUT"
	require.Equal(t, []string{"long ended"}, announced(long, recent))

	recent.NetworksDownPct = 82
	require.Empty(t, announced(long, recent))
	require.Empty(t, announced())
	require.Equal(t, []outage.Outage{recent, long}, stored(t, repo))
}

type refusingRepo struct {
	outage.Repository
	known   error
	upserts map[string]error
}

func (r refusingRepo) Known(
	context.Context,
	[]string,
) (map[string]bool, error) {
	return map[string]bool{}, r.known
}

func (r refusingRepo) Upsert(_ context.Context, o outage.Outage) error {
	return r.upserts[o.ID]
}

func TestTracker_AnOutageThatCannotBeStoredIsAnErrorAndNoNews(t *testing.T) {
	refused := errors.New("refused by the database")
	now := time.Now().UTC()
	outages := []outage.Outage{
		{ID: "a", StartDate: now}, {ID: "b", StartDate: now},
	}
	for name, tc := range map[string]struct {
		repo      refusingRepo
		announced []string
	}{
		"one outage": {
			refusingRepo{upserts: map[string]error{"a": refused}},
			[]string{"b active"},
		},
		"no answer": {refusingRepo{known: refused}, []string{}},
	} {
		emitter := &recorder{}
		_, err := newTracker(tc.repo, emitter).Track(t.Context(), outages)
		require.ErrorIs(t, err, refused, name)
		require.Equal(t, tc.announced, emitter.announced(t), name)
	}
}
