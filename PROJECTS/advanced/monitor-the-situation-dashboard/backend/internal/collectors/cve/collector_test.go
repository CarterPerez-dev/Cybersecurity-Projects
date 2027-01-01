/*
©AngelaMos | 2026
collector_test.go

Tests for the collector, from the answers of NVD and FIRST to rows and events

NVD and FIRST are stubs, the rows are in a Postgres in a container. Like the
real one, the stub of NVD refuses to answer for more than 120 days.

Tests:
  An event has the score and the KEV flag of the stored row
  Neither a failed poll, a failed write nor a break of months loses a CVE
  A day without a change at NVD is an error
  A CVE that is stored with a date in the future does not stop the feed
  New CVEs, new CVSS scores and a rise to the 95th percentile go out once, but
    no first score below that
  Without scores the CVEs are stored all the same, but the poll has failed
  Recent scores are refreshed, every CVE that rose goes out, and a refresh that
    fails counts until one works

Connects to:
  collector.go - the code under test
  repo_test.go - has store(), addToKEV() and scores()
  testdb.go - starts Postgres
*/

package cve_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const nvdMaxRange = 120 * 24 * time.Hour

type stubNVD struct {
	mu       sync.Mutex
	cves     []cve.NVDVulnRoot
	failures int
}

func (s *stubNVD) Fetch(
	_ context.Context,
	start, end time.Time,
) (cve.NVDResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures > 0 {
		s.failures--
		return cve.NVDResponse{}, errors.New("nvd is down")
	}
	if end.Sub(start) > nvdMaxRange {
		return cve.NVDResponse{}, errors.New("the range is too long")
	}
	var resp cve.NVDResponse
	for _, v := range s.cves {
		modified := v.CVE.LastModified.Time
		if !modified.Before(start) && !modified.After(end) {
			resp.Vulnerabilities = append(resp.Vulnerabilities, v)
		}
	}
	return resp, nil
}

func (s *stubNVD) Publish(
	id string,
	published, modified time.Time,
	score float64,
) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cves = slices.DeleteFunc(s.cves, func(v cve.NVDVulnRoot) bool {
		return v.CVE.ID == id
	})
	v := cve.NVDVulnRoot{CVE: cve.NVDCVE{
		ID:           id,
		Published:    cve.NVDTime{Time: published},
		LastModified: cve.NVDTime{Time: modified},
	}}
	if score > 0 {
		v.CVE.Metrics = &cve.NVDMetrics{CVSSv31: []cve.NVDMetricEntry{{
			CVSSData: cve.NVDCVSSData{
				BaseScore: score, BaseSeverity: "CRITICAL",
			},
		}}}
	}
	s.cves = append([]cve.NVDVulnRoot{v}, s.cves...)
}

type stubEPSS struct {
	failures int

	mu     sync.Mutex
	scores map[string]cve.EPSSScore
	asked  []string
	maxIDs int
}

func (s *stubEPSS) LookupBatch(
	_ context.Context,
	ids []string,
) (map[string]cve.EPSSScore, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(ids) == 0 {
		return nil, nil
	}
	if s.failures > 0 {
		s.failures--
		return nil, errors.New("first.org is down")
	}
	if s.maxIDs > 0 && len(ids) > s.maxIDs {
		return nil, errors.New("first.org refuses long requests")
	}
	s.asked = append(s.asked, ids...)
	return s.scores, nil
}

func (s *stubEPSS) AnswerLongRequests() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxIDs = 0
}

func (s *stubEPSS) Publish(percentiles map[string]float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scores = scores(percentiles)
}

type stubEmitter struct {
	mu     sync.Mutex
	events []events.Event
}

func (e *stubEmitter) Emit(ev events.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, ev)
}

func (e *stubEmitter) Rows(t *testing.T) []cve.Row {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	rows := make([]cve.Row, 0, len(e.events))
	for _, ev := range e.events {
		require.Equal(t, events.TopicCVENew, ev.Topic)
		require.Equal(t, cve.Name, ev.Source)
		require.WithinDuration(t, time.Now(), ev.Timestamp, time.Minute)
		raw, ok := ev.Payload.(json.RawMessage)
		require.True(t, ok)
		var row cve.Row
		require.NoError(t, json.Unmarshal(raw, &row))
		rows = append(rows, row)
	}
	return rows
}

func (e *stubEmitter) IDs(t *testing.T) []string {
	t.Helper()
	return ids(e.Rows(t))
}

func ids(rows []cve.Row) []string {
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.CveID)
	}
	return out
}

type stubState struct {
	mu        sync.Mutex
	successes int
	failures  []string
	outcomes  string
}

func (s *stubState) RecordSuccess(context.Context, string, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.successes++
	s.outcomes += "S"
}

func (s *stubState) RecordError(ctx context.Context, _, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	s.failures = append(s.failures, errMsg)
	s.outcomes += "F"
}

func (s *stubState) HasFailedWith(reason string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.failures, func(failure string) bool {
		return strings.Contains(failure, reason)
	})
}

func (s *stubState) Polls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.successes + len(s.failures)
}

func (s *stubState) Successes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.successes
}

func (s *stubState) Outcomes() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.outcomes
}

func runUntil(t *testing.T, cfg cve.CollectorConfig, done func() bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- cve.NewCollector(cfg).Run(ctx) }()

	require.Eventually(t, done, 10*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
}

func TestCollector_StoresAndEmitsWithScoreAndKEVFlag(t *testing.T) {
	db := testdb.New(t)
	addToKEV(t, db, "CVE-2026-0001")
	now := time.Now().UTC()
	nvd := &stubNVD{}
	nvd.Publish(
		"CVE-2026-0001", now.Add(-time.Hour), now.Add(-time.Minute), 9.8)
	nvd.Publish(
		"CVE-2026-0002", now.Add(-time.Hour), now.Add(-time.Second), 0)
	emitter, state := &stubEmitter{}, &stubState{}

	runUntil(t, cve.CollectorConfig{
		Interval: time.Hour,
		NVD:      nvd,
		EPSS: &stubEPSS{scores: scores(map[string]float64{
			"CVE-2026-0001": 0.99,
		})},
		Repo:    cve.NewRepo(db),
		Emitter: emitter,
		State:   state,
	}, func() bool { return state.Polls() == 1 })

	emitted := emitter.Rows(t)
	require.Len(t, emitted, 2)
	require.Equal(t, "CVE-2026-0001", emitted[0].CveID)
	require.InDelta(t, 9.8, emitted[0].CVSS, 0.0001)
	require.InDelta(t, 0.99/2, *emitted[0].EPSSScore, 0.0001)
	require.InDelta(t, 0.99, *emitted[0].EPSSPercentile, 0.0001)
	require.True(t, emitted[0].InKEV)
	require.Equal(t, "CVE-2026-0002", emitted[1].CveID)
	require.Nil(t, emitted[1].EPSSPercentile)
	require.False(t, emitted[1].InKEV)

	stored, err := cve.NewRepo(db).RecentByLastModified(t.Context(), 5)
	require.NoError(t, err)
	require.Len(t, stored, 2)
	require.InDelta(t, 0.99, *stored[1].EPSSPercentile, 0.0001)
}

func TestCollector_AnOutageLosesNoCVE(t *testing.T) {
	repo := cve.NewRepo(testdb.New(t))
	now := time.Now().UTC()
	nvd := &stubNVD{}
	runUntilStored := func(want ...string) {
		runUntil(t, cve.CollectorConfig{
			Interval: 10 * time.Millisecond,
			NVD:      nvd,
			EPSS:     &stubEPSS{},
			Repo:     repo,
			Emitter:  &stubEmitter{},
			State:    &stubState{},
		}, func() bool {
			rows, err := repo.RecentByLastModified(t.Context(), 10)
			return err == nil && slices.Equal(ids(rows), want)
		})
	}

	published := now.AddDate(-1, 0, 0)
	nvd.Publish("CVE-2026-0001", published, now.Add(-23*time.Hour), 0)
	runUntilStored("CVE-2026-0001")

	nvd.Publish("CVE-2026-0002", published, now.Add(-22*time.Hour), 0)
	nvd.failures = 1
	runUntilStored("CVE-2026-0002", "CVE-2026-0001")
}

func TestCollector_CatchesUpAfterMonths(t *testing.T) {
	repo := cve.NewRepo(testdb.New(t))
	now := time.Now().UTC()
	store(t, repo, "CVE-2025-0001", now.AddDate(0, 0, -300))
	nvd := &stubNVD{}
	for id, days := range map[string]int{
		"CVE-2025-0002": 290, "CVE-2025-0003": 100, "CVE-2026-0001": 0,
	} {
		modified := now.AddDate(0, 0, -days)
		nvd.Publish(id, modified, modified, 0)
	}

	state := &stubState{}
	runUntil(t, cve.CollectorConfig{
		Interval: time.Hour,
		NVD:      nvd,
		EPSS:     &stubEPSS{failures: 1},
		Repo:     repo,
		Emitter:  &stubEmitter{},
		State:    state,
	}, func() bool { return state.Polls() == 1 })

	require.Equal(t, []string{"first.org is down"}, state.failures)
	stored, err := repo.RecentByLastModified(t.Context(), 10)
	require.NoError(t, err)
	require.Equal(t, []string{
		"CVE-2026-0001", "CVE-2025-0003", "CVE-2025-0002", "CVE-2025-0001",
	}, ids(stored))
}

func TestCollector_ADayWithoutAChangeAtNVDIsAnError(t *testing.T) {
	now := time.Now().UTC()
	old := now.Add(-25 * time.Hour)
	for name, tc := range map[string]struct {
		newest  time.Time
		failure string
	}{
		"a change in the last day": {newest: now.Add(-23 * time.Hour)},
		"the same CVE as yesterday": {
			newest:  old,
			failure: "nvd: no change since " + old.Format(time.RFC3339),
		},
		"no CVE at all": {
			failure: "nvd: no change since 0001-01-01T00:00:00Z",
		},
		"only one from the future": {
			newest:  now.AddDate(100, 0, 0),
			failure: "nvd: no change since 0001-01-01T00:00:00Z",
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := cve.NewRepo(testdb.New(t))
			nvd, state := &stubNVD{}, &stubState{}
			if !tc.newest.IsZero() {
				store(t, repo, "CVE-2026-0001", tc.newest)
				nvd.Publish("CVE-2026-0001", tc.newest, tc.newest, 5.0)
			}
			runUntil(t, cve.CollectorConfig{
				Interval: time.Hour,
				NVD:      nvd,
				EPSS:     &stubEPSS{},
				Repo:     repo,
				Emitter:  &stubEmitter{},
				State:    state,
			}, func() bool { return state.Polls() == 1 })

			if tc.failure == "" {
				require.Equal(t, 1, state.successes)
			} else {
				require.Equal(t, []string{tc.failure}, state.failures)
			}
		})
	}
}

func TestCollector_AStoredDateInTheFutureDoesNotStopTheFeed(t *testing.T) {
	repo := cve.NewRepo(testdb.New(t))
	now := time.Now().UTC()
	store(t, repo, "CVE-2026-0001", now.AddDate(100, 0, 0))
	nvd := &stubNVD{}
	nvd.Publish("CVE-2026-0002", now.Add(-time.Hour), now.Add(-time.Hour), 0)
	emitter, state := &stubEmitter{}, &stubState{}

	runUntil(t, cve.CollectorConfig{
		Interval: time.Hour,
		NVD:      nvd,
		EPSS:     &stubEPSS{},
		Repo:     repo,
		Emitter:  emitter,
		State:    state,
	}, func() bool { return state.Polls() == 1 })

	require.Empty(t, state.failures)
	require.Equal(t, []string{"CVE-2026-0002"}, emitter.IDs(t))
	stored, err := repo.RecentByLastModified(t.Context(), 5)
	require.NoError(t, err)
	require.Equal(t, []string{"CVE-2026-0002"}, ids(stored))
}

type failingRepo struct {
	*cve.Repo
	failures map[string]int
}

func (r failingRepo) Upsert(
	ctx context.Context,
	row cve.Row,
) (cve.Row, *cve.Rating, error) {
	if r.failures[row.CveID] > 0 {
		r.failures[row.CveID]--
		return cve.Row{}, nil, errors.New("connection reset")
	}
	return r.Repo.Upsert(ctx, row)
}

func TestCollector_RepeatsTheCVEsItCouldNotStore(t *testing.T) {
	repo := cve.NewRepo(testdb.New(t))
	now := time.Now().UTC()
	nvd := &stubNVD{}
	for i, id := range []string{
		"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003",
	} {
		modified := now.Add(time.Duration(i-10) * time.Hour)
		nvd.Publish(id, modified, modified, 0)
	}
	emitter, state := &stubEmitter{}, &stubState{}

	runUntil(t, cve.CollectorConfig{
		Interval: 10 * time.Millisecond,
		NVD:      nvd,
		EPSS:     &stubEPSS{},
		Repo: failingRepo{
			Repo: repo, failures: map[string]int{"CVE-2026-0002": 1},
		},
		Emitter: emitter,
		State:   state,
	}, func() bool { return len(emitter.Rows(t)) == 3 })

	require.Equal(t, []string{"connection reset"}, state.failures)
	require.Equal(t, []string{
		"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003",
	}, emitter.IDs(t))
}

func TestCollector_EmitsNewCVEsAndNewRatingsOnly(t *testing.T) {
	db := testdb.New(t)
	now := time.Now().UTC()
	yesterday := now.AddDate(0, 0, -1)
	nvd, epss := &stubNVD{}, &stubEPSS{}
	nvd.Publish(
		"CVE-2017-0001", now.AddDate(-9, 0, 0), now.Add(-time.Hour), 9.8)
	nvd.Publish("CVE-2026-0001", yesterday, now.Add(-time.Hour), 0)
	emitter := &stubEmitter{}

	poll := func(want ...string) {
		t.Helper()
		before := len(emitter.Rows(t))
		state := &stubState{}
		runUntil(t, cve.CollectorConfig{
			Interval: 10 * time.Millisecond,
			NVD:      nvd,
			EPSS:     epss,
			Repo:     cve.NewRepo(db),
			Emitter:  emitter,
			State:    state,
		}, func() bool { return state.Polls() >= 3 })
		require.Equal(t, append([]string{}, want...),
			emitter.IDs(t)[before:])
	}

	poll("CVE-2026-0001")

	nvd.Publish("CVE-2026-0001", yesterday, now.Add(-time.Minute), 0)
	poll()

	nvd.Publish("CVE-2026-0001", yesterday, now.Add(-time.Second), 9.1)
	poll("CVE-2026-0001")

	epss.Publish(map[string]float64{"CVE-2026-0001": 0.94})
	poll()

	epss.Publish(map[string]float64{"CVE-2026-0001": 0.96})
	poll("CVE-2026-0001")
}

func TestCollector_AnnouncesARiseOnceIfPollAndRefreshSeeIt(t *testing.T) {
	db := testdb.New(t)
	yesterday := time.Now().UTC().AddDate(0, 0, -1)
	store(t, cve.NewRepo(db), "CVE-2026-0001", yesterday)
	nvd := &stubNVD{}
	nvd.Publish("CVE-2026-0001", yesterday, yesterday, 5.0)
	emitter, state := &stubEmitter{}, &stubState{}

	row, err := db.Beginx()
	require.NoError(t, err)
	_, err = row.Exec(`SELECT FROM cve_events FOR UPDATE`)
	require.NoError(t, err)
	isLocked := true
	isWaiting := func() (waits bool) {
		require.NoError(t, db.Get(&waits, `
			SELECT count(*) > 0 FROM pg_stat_activity
			 WHERE datname = current_database() AND wait_event_type = 'Lock'`))
		return waits
	}

	runUntil(t, cve.CollectorConfig{
		Interval: time.Hour,
		NVD:      nvd,
		EPSS: &stubEPSS{scores: scores(map[string]float64{
			"CVE-2026-0001": 0.96,
		})},
		Repo:    cve.NewRepo(db),
		Emitter: emitter,
		State:   state,
	}, func() bool {
		if isLocked && isWaiting() {
			time.Sleep(100 * time.Millisecond)
			require.NoError(t, row.Commit())
			isLocked = false
		}
		return state.Polls() == 1 && !isWaiting()
	})

	require.Equal(t, []string{"CVE-2026-0001"}, emitter.IDs(t))
}

func TestCollector_RefreshesTheScoresOfRecentCVEs(t *testing.T) {
	repo := cve.NewRepo(testdb.New(t))
	store(t, repo, "CVE-2026-0001", time.Now().AddDate(0, 0, -2))
	store(t, repo, "CVE-2026-0002", time.Now().AddDate(0, 0, -3))
	store(t, repo, "CVE-2026-0003", time.Now().AddDate(0, 0, -29))
	store(t, repo, "CVE-2025-0001", time.Now().AddDate(0, 0, -31))
	emitter := &stubEmitter{}
	epss := &stubEPSS{failures: 1, scores: scores(map[string]float64{
		"CVE-2026-0001": 0.97, "CVE-2026-0002": 0.96, "CVE-2026-0003": 0.4,
	})}

	runUntil(t, cve.CollectorConfig{
		Interval: 10 * time.Millisecond,
		NVD:      &stubNVD{},
		EPSS:     epss,
		Repo:     repo,
		Emitter:  emitter,
		State:    &stubState{},
	}, func() bool { return len(emitter.Rows(t)) > 0 })

	require.ElementsMatch(t,
		[]string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"},
		epss.asked)

	require.Len(t, emitter.Rows(t), 2)
	emitted := map[string]float64{}
	for _, row := range emitter.Rows(t) {
		emitted[row.CveID] = *row.EPSSPercentile
	}
	require.InDeltaMapValues(t, map[string]float64{
		"CVE-2026-0001": 0.97, "CVE-2026-0002": 0.96,
	}, emitted, 0.0001)

	stored, err := repo.RecentByLastModified(t.Context(), 5)
	require.NoError(t, err)
	require.Len(t, stored, 4)
	require.InDelta(t, 0.4, *stored[2].EPSSPercentile, 0.0001)
	require.Nil(t, stored[3].EPSSPercentile)
}

func TestCollector_AFailedRefreshIsAnErrorUntilOneSucceeds(t *testing.T) {
	repo := cve.NewRepo(testdb.New(t))
	now := time.Now().UTC()
	store(t, repo, "CVE-2026-0001", now.AddDate(0, 0, -2))
	store(t, repo, "CVE-2026-0002", now.AddDate(0, 0, -29))
	nvd := &stubNVD{}
	nvd.Publish("CVE-2026-0003", now.Add(-time.Hour), now.Add(-time.Hour), 9.8)
	epss := &stubEPSS{maxIDs: 1, scores: scores(map[string]float64{
		"CVE-2026-0002": 0.4, "CVE-2026-0003": 0.5,
	})}
	state := &stubState{}

	runUntil(t, cve.CollectorConfig{
		Interval: 10 * time.Millisecond,
		NVD:      nvd,
		EPSS:     epss,
		Repo:     repo,
		Emitter:  &stubEmitter{},
		State:    state,
	}, func() bool {
		if strings.Count(state.Outcomes(), "F") >= 4 {
			epss.AnswerLongRequests()
		}
		return strings.Contains(state.Outcomes(), "FS")
	})

	require.Contains(t,
		state.failures, "epss refresh: first.org refuses long requests")
	require.Regexp(t, `^S*F{4,}S+$`, state.outcomes)
	stored, err := repo.RecentByLastModified(t.Context(), 5)
	require.NoError(t, err)
	require.Equal(t, "CVE-2026-0002", stored[2].CveID)
	require.InDelta(t, 0.4, *stored[2].EPSSPercentile, 0.0001)
}

func TestCollector_ReportsThePollAndTheRefreshIfBothFail(t *testing.T) {
	repo := cve.NewRepo(testdb.New(t))
	store(t, repo, "CVE-2026-0001", time.Now().UTC().AddDate(0, 0, -2))
	state := &stubState{}

	runUntil(t, cve.CollectorConfig{
		Interval: 10 * time.Millisecond,
		NVD:      &stubNVD{failures: math.MaxInt},
		EPSS:     &stubEPSS{failures: math.MaxInt},
		Repo:     repo,
		Emitter:  &stubEmitter{},
		State:    state,
	}, func() bool { return state.HasFailedWith("first.org is down") })

	require.Contains(t,
		state.failures, "nvd is down\nepss refresh: first.org is down")
}

func TestCollector_MissingScoresAreAnErrorButHoldUpNoCVE(t *testing.T) {
	now := time.Now().UTC()
	nvd := &stubNVD{}
	nvd.Publish("CVE-2026-0001", now.Add(-time.Hour), now.Add(-time.Hour), 9.8)
	epss := &stubEPSS{failures: 5}
	emitter, state := &stubEmitter{}, &stubState{}

	runUntil(t, cve.CollectorConfig{
		Interval: 10 * time.Millisecond,
		NVD:      nvd,
		EPSS:     epss,
		Repo:     cve.NewRepo(testdb.New(t)),
		Emitter:  emitter,
		State:    state,
	}, func() bool { return state.Successes() > 0 })

	require.Equal(t, []string{"CVE-2026-0001"}, emitter.IDs(t))
	require.True(t, state.HasFailedWith("first.org is down"))
	require.Zero(t, epss.failures)
}

func TestCollector_NVDFetchErrorRecordsState(t *testing.T) {
	repo := cve.NewRepo(testdb.New(t))
	emitter, state := &stubEmitter{}, &stubState{}

	runUntil(t, cve.CollectorConfig{
		Interval: time.Hour,
		NVD:      &stubNVD{failures: 1},
		EPSS:     &stubEPSS{},
		Repo:     repo,
		Emitter:  emitter,
		State:    state,
	}, func() bool { return state.Polls() == 1 })

	require.Equal(t, []string{"nvd is down"}, state.failures)
	require.Empty(t, emitter.Rows(t))
	stored, err := repo.RecentByLastModified(t.Context(), 5)
	require.NoError(t, err)
	require.Empty(t, stored)
}
