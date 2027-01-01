/*
©AngelaMos | 2026
collector_test.go

Tests for the collector, with fakes for DShield, the database and the bus

Tests:
  Every poll stores the three lists and sends them in one event
  If the lists cannot be fetched, nothing is sent and the poll has failed
  A source gets what is known about it, also if a part of the lookup failed
  If a list cannot be stored, the event is sent, but the poll has failed

Connects to:
  collector.go - the code under test
*/

package dshield_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/dshield"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

type fakeFetcher struct {
	sources string

	mu    sync.Mutex
	calls int
	err   error
}

func (f *fakeFetcher) FetchAll(
	_ context.Context,
) ([]dshield.SnapshotPayload, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	sources := f.sources
	if sources == "" {
		sources = `[{"ip":"1.2.3.4"}]`
	}
	return []dshield.SnapshotPayload{
		{Kind: dshield.KindTopPorts, Payload: json.RawMessage(`[{"port":22}]`)},
		{Kind: dshield.KindTopIPs, Payload: json.RawMessage(sources)},
		{
			Kind:    dshield.KindDailySummary,
			Payload: json.RawMessage(`[{"records":42}]`),
		},
	}, nil
}

func (f *fakeFetcher) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type persistedRow struct {
	Kind string
	Body json.RawMessage
}

type fakePersister struct {
	refused string

	mu   sync.Mutex
	rows []persistedRow
}

func (p *fakePersister) PutSnapshot(
	_ context.Context,
	_ time.Time,
	kind string,
	body json.RawMessage,
) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if kind == p.refused {
		return errors.New("refused by the database")
	}
	p.rows = append(p.rows, persistedRow{Kind: kind, Body: body})
	return nil
}

func (p *fakePersister) Rows() []persistedRow {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]persistedRow, len(p.rows))
	copy(out, p.rows)
	return out
}

type fakeEmitter struct {
	mu     sync.Mutex
	events []events.Event
}

func (e *fakeEmitter) Emit(ev events.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, ev)
}

func (e *fakeEmitter) Events() []events.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]events.Event, len(e.events))
	copy(out, e.events)
	return out
}

type recordingState struct {
	mu        sync.Mutex
	successes int
	successN  int64
	failures  int
	lastErr   string
}

func (s *recordingState) RecordSuccess(_ context.Context, _ string, n int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.successes++
	s.successN += n
}

func (s *recordingState) RecordError(_ context.Context, _, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures++
	s.lastErr = msg
}

func TestCollector_TickPersistsAllAndEmitsScanFirehose(t *testing.T) {
	ftch := &fakeFetcher{}
	prst := &fakePersister{}
	emt := &fakeEmitter{}
	st := &recordingState{}

	c := dshield.NewCollector(dshield.CollectorConfig{
		Interval:  20 * time.Millisecond,
		Fetcher:   ftch,
		Persister: prst,
		Emitter:   emt,
		State:     st,
	})

	ctx, cancel := context.WithTimeout(
		context.Background(),
		70*time.Millisecond,
	)
	defer cancel()
	_ = c.Run(ctx)

	require.GreaterOrEqual(t, ftch.Calls(), 2)
	require.GreaterOrEqual(t, len(prst.Rows()), 6)

	evs := emt.Events()
	require.GreaterOrEqual(t, len(evs), 2)
	for _, ev := range evs {
		require.Equal(t, events.TopicScanFirehose, ev.Topic)
		require.Equal(t, dshield.Name, ev.Source)
		body, ok := ev.Payload.(json.RawMessage)
		require.True(t, ok, "payload must be json.RawMessage")

		var merged map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(body, &merged))
		require.Contains(t, merged, dshield.KindTopPorts)
		require.Contains(t, merged, dshield.KindTopIPs)
		require.Contains(t, merged, dshield.KindDailySummary)
		require.Contains(t, merged, "ts")
	}

	require.Positive(t, st.successes)
	require.Equal(t, 0, st.failures)
}

func TestCollector_FetchErrorRecordsState(t *testing.T) {
	ftch := &fakeFetcher{err: errors.New("upstream 503")}
	prst := &fakePersister{}
	emt := &fakeEmitter{}
	st := &recordingState{}

	c := dshield.NewCollector(dshield.CollectorConfig{
		Interval:  20 * time.Millisecond,
		Fetcher:   ftch,
		Persister: prst,
		Emitter:   emt,
		State:     st,
	})

	ctx, cancel := context.WithTimeout(
		context.Background(),
		50*time.Millisecond,
	)
	defer cancel()
	_ = c.Run(ctx)

	require.Empty(t, prst.Rows())
	require.Empty(t, emt.Events())
	require.Positive(t, st.failures)
	require.Contains(t, st.lastErr, "upstream 503")
}

type sourceBook map[string]struct {
	info dshield.DShieldEnrichment
	err  error
}

func (b sourceBook) Lookup(
	_ context.Context,
	ip string,
) (dshield.DShieldEnrichment, error) {
	return b[ip].info, b[ip].err
}

func TestCollector_DescribesTheSourcesAsFarAsTheyAreKnown(t *testing.T) {
	const sources = `[
		{"rank":1,"source":"192.0.2.1","reports":9,"targets":3},
		{"rank":2,"source":"192.0.2.2","reports":8,"targets":2}]`
	first := `{"rank":1,"source":"192.0.2.1","reports":9,"targets":3,
		"country":"FR","classification":"malicious","actor":"Example"}`
	known := dshield.DShieldEnrichment{
		Country: "FR", Classification: "malicious", Actor: "Example",
	}
	for name, tc := range map[string]struct {
		book    sourceBook
		second  string
		lastErr string
	}{
		"nothing to say": {
			book: sourceBook{"192.0.2.1": {info: known}},
			second: `{"rank":2,"source":"192.0.2.2","reports":8,
				"targets":2}`,
		},
		"a part is missing": {
			book: sourceBook{"192.0.2.1": {info: known}, "192.0.2.2": {
				info: dshield.DShieldEnrichment{Classification: "benign"},
				err:  errors.New("upstream 503"),
			}},
			second: `{"rank":2,"source":"192.0.2.2","reports":8,
				"targets":2,"classification":"benign"}`,
			lastErr: "upstream 503",
		},
	} {
		t.Run(name, func(t *testing.T) {
			prst, emt, st := &fakePersister{}, &fakeEmitter{}, &recordingState{}
			onePoll, cancel := context.WithCancel(context.Background())
			cancel()

			err := dshield.NewCollector(dshield.CollectorConfig{
				Fetcher: &fakeFetcher{sources: sources}, Persister: prst,
				Emitter: emt, State: st, Enricher: tc.book,
			}).Run(onePoll)

			require.ErrorIs(t, err, context.Canceled)
			require.Equal(t, tc.lastErr, st.lastErr)
			require.Equal(t, tc.lastErr == "", st.successes == 1)
			require.Len(t, emt.Events(), 1)
			raw, ok := emt.Events()[0].Payload.(json.RawMessage)
			require.True(t, ok)
			var merged map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(raw, &merged))
			require.JSONEq(t, "["+first+","+tc.second+"]",
				string(merged[dshield.KindTopIPs]))
			require.JSONEq(t, string(merged[dshield.KindTopIPs]),
				string(prst.Rows()[1].Body))
		})
	}
}

func TestCollector_StoreErrorRecordsStateAndStillEmits(t *testing.T) {
	for _, kind := range []string{
		dshield.KindTopPorts, dshield.KindTopIPs, dshield.KindDailySummary,
	} {
		t.Run(kind, func(t *testing.T) {
			prst := &fakePersister{refused: kind}
			emt, st := &fakeEmitter{}, &recordingState{}
			onePoll, cancel := context.WithCancel(context.Background())
			cancel()

			err := dshield.NewCollector(dshield.CollectorConfig{
				Fetcher:   &fakeFetcher{},
				Persister: prst,
				Emitter:   emt,
				State:     st,
			}).Run(onePoll)

			require.ErrorIs(t, err, context.Canceled)
			require.Len(t, prst.Rows(), 2)
			require.Len(t, emt.Events(), 1)
			require.Zero(t, st.successes)
			require.Equal(t, "refused by the database", st.lastErr)
		})
	}
}
