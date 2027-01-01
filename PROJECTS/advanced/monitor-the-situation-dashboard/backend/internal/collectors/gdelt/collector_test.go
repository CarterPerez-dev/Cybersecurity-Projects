/*
©AngelaMos | 2026
collector_test.go

Tests for the collector, from the files of GDELT to counts and spikes

project publishes files like GDELT, and world adds a Postgres in a container, or
repoInMemory, which can refuse a count. Each poll of a world has a new
collector, so it only knows what is stored.

Tests:
  A spike needs more articles about a theme and a larger share of all
  Every file is read once, also if it comes late or after a break of hours
  A spike of hours ago is not announced, and no spike twice
  Two themes that spike in two files in a row are four spikes, also if the theme
    before them does not spike
  A missing or broken old file is asked for once, a refused one again
  No file for an hour, a broken new one or a day without an article about any of
    the themes is an error
  A count that cannot be stored is an error, also one of an old file
  A spike that could not be stored is announced later

Connects to:
  collector.go - the code under test
  client_test.go, baseline_test.go - have pack(), terror() and filesPerDay
  testdb.go - starts Postgres
*/

package gdelt_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/gdelt"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const quarterHour = 15 * time.Minute

type project struct {
	mu       sync.Mutex
	newest   time.Time
	files    map[string][]byte
	refused  map[string]bool
	requests []string
}

func (p *project) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	name := strings.TrimPrefix(r.URL.Path, "/gdeltv2/")
	if name == "lastupdate.txt" {
		if p.newest.IsZero() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = fmt.Fprintf(w,
			"1 0 http://data.gdeltproject.org/gdeltv2/%s.gkg.csv.zip\n",
			stamp(p.newest))
		return
	}
	p.requests = append(p.requests, name)
	file, ok := p.files[name]
	switch {
	case p.refused[name]:
		w.WriteHeader(http.StatusForbidden)
	case !ok:
		w.WriteHeader(http.StatusNotFound)
	default:
		_, _ = w.Write(file)
	}
}

func (p *project) publish(t *testing.T, file time.Time, count gdelt.Count) {
	t.Helper()
	article := func(themes string) string {
		return strings.Repeat("\t", 7) + themes +
			strings.Repeat("\t", 19) + "\n"
	}
	terror := count.Themes["TERROR"]
	rows := strings.Repeat(article("ARREST;TERROR;KILL;"), terror) +
		strings.Repeat(article("TERROR_ATTACK;"), count.Articles-terror)
	p.put(file, pack(t, stamp(file)+".gkg.csv", []byte(rows)))
}

func (p *project) put(file time.Time, archive []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.files == nil {
		p.files = map[string][]byte{}
	}
	p.files[stamp(file)+".gkg.csv.zip"] = archive
}

func (p *project) list(newest time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.newest = newest
}

func (p *project) refuse(files ...time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refused = map[string]bool{}
	for _, file := range files {
		p.refused[stamp(file)+".gkg.csv.zip"] = true
	}
}

func stamp(file time.Time) string {
	return file.UTC().Format("20060102150405")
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

func (e *fakeEmitter) Spikes(t *testing.T) []map[string]any {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	spikes := []map[string]any{}
	for _, ev := range e.events {
		require.Equal(t, events.TopicGDELTSpike, ev.Topic)
		require.Equal(t, gdelt.Name, ev.Source)
		require.False(t, ev.Timestamp.After(time.Now()))
		raw, ok := ev.Payload.(json.RawMessage)
		require.True(t, ok)
		var spike map[string]any
		require.NoError(t, json.Unmarshal(raw, &spike))
		require.Equal(t, ev.Timestamp.Format(time.RFC3339), spike["time"])
		spikes = append(spikes, spike)
	}
	return spikes
}

type recordingState struct {
	mu        sync.Mutex
	successes int
	failures  []string
}

func (s *recordingState) RecordSuccess(context.Context, string, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.successes++
}

func (s *recordingState) RecordError(_ context.Context, _, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, msg)
}

func (s *recordingState) polls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.successes + len(s.failures)
}

type world struct {
	db      *sqlx.DB
	repo    gdelt.Repository
	project *project
	url     string
	emitter *fakeEmitter
	newest  time.Time
	themes  []string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	db := testdb.New(t)
	w := worldWith(t, gdelt.NewRepo(db))
	w.db = db
	return w
}

func worldWith(t *testing.T, repo gdelt.Repository) *world {
	t.Helper()
	project := &project{}
	srv := httptest.NewServer(project)
	t.Cleanup(srv.Close)
	return &world{
		repo:    repo,
		project: project,
		url:     srv.URL,
		emitter: &fakeEmitter{},
		newest:  time.Now().UTC().Truncate(time.Second).Add(quarterHour / 2),
		themes:  []string{"TERROR"},
	}
}

type repoInMemory struct {
	counts  gdelt.Counts
	refused time.Time
}

func (r *repoInMemory) Insert(
	context.Context,
	gdelt.SpikeRow,
) (bool, error) {
	return true, nil
}

func (r *repoInMemory) CountsSince(
	context.Context,
	time.Time,
) (gdelt.Counts, error) {
	return maps.Clone(r.counts), nil
}

func (r *repoInMemory) SaveCount(
	_ context.Context,
	file time.Time,
	count gdelt.Count,
) error {
	if file.Equal(r.refused) {
		return errors.New("count refused")
	}
	r.counts[file] = count
	return nil
}

func (w *world) file(filesAgo int) time.Time {
	return w.newest.Add(-time.Duration(filesAgo) * quarterHour)
}

func (w *world) remember(t *testing.T, missing int) {
	t.Helper()
	for i := missing + 1; i <= filesPerDay+12; i++ {
		count := ordinary(i)
		for _, theme := range w.themes {
			count.Themes[theme] = count.Themes["TERROR"]
		}
		require.NoError(t, w.repo.SaveCount(t.Context(), w.file(i), count))
	}
}

func (w *world) requests() []int {
	w.project.mu.Lock()
	defer w.project.mu.Unlock()
	filesAgo := []int{}
	for _, name := range w.project.requests {
		file, _ := time.Parse("20060102150405.gkg.csv.zip", name)
		filesAgo = append(filesAgo, int(w.newest.Sub(file)/quarterHour))
	}
	w.project.requests = nil
	return filesAgo
}

func (w *world) poll(t *testing.T) (failure string) {
	t.Helper()
	state := &recordingState{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan error, 1)
	go func() {
		stopped <- gdelt.NewCollector(gdelt.CollectorConfig{
			Interval: time.Hour,
			Themes:   w.themes,
			Fetcher: gdelt.NewClient(
				gdelt.ClientConfig{BaseURL: w.url}),
			Repo:    w.repo,
			Emitter: w.emitter,
			State:   state,
		}).Run(ctx)
	}()
	require.Eventually(t, func() bool { return state.polls() == 1 },
		30*time.Second, 5*time.Millisecond)
	cancel()
	require.ErrorIs(t, <-stopped, context.Canceled)
	if len(state.failures) > 0 {
		require.Zero(t, state.successes)
		return state.failures[0]
	}
	return ""
}

func (w *world) spikesStored(t *testing.T) (headlines []string) {
	t.Helper()
	require.NoError(t, w.db.Select(&headlines, `
		SELECT headline FROM world_events WHERE source = 'gdelt_spike'`))
	return headlines
}

func ordinary(filesAgo int) gdelt.Count {
	const morning, evening = 32, 70
	count := 40 + filesAgo%7
	if filesAgo >= morning && filesAgo <= evening {
		count = 20 + filesAgo%5
	}
	return terror(count, 20*count)
}

func TestCollector_TellsASpikeFromAnOrdinaryQuarterHour(t *testing.T) {
	for name, tc := range map[string]struct {
		count  gdelt.Count
		spikes int
	}{
		"ordinary":                     {terror(48, 960), 0},
		"three times as many":          {terror(120, 1000), 1},
		"twice as many of everything":  {terror(90, 1800), 0},
		"the same with less around it": {terror(45, 300), 0},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.remember(t, 0)
			w.project.publish(t, w.newest, tc.count)
			w.project.list(w.newest)

			require.Empty(t, w.poll(t))
			spikes := w.emitter.Spikes(t)
			require.Len(t, spikes, tc.spikes)
			require.Len(t, w.spikesStored(t), tc.spikes)
			if tc.spikes == 0 {
				return
			}
			require.Equal(t, "TERROR", spikes[0]["theme"])
			require.InDelta(t,
				tc.count.Themes["TERROR"], spikes[0]["count"], 0)
			require.Greater(t, spikes[0]["zscore"], 3.0)
			require.Equal(t,
				w.newest.Add(-quarterHour).Format(time.RFC3339),
				spikes[0]["time"])
		})
	}
}

func TestCollector_ReportsEveryThemeOfEveryFileByItself(t *testing.T) {
	const files, spikingThemes = 2, 2
	w := newWorld(t)
	w.themes = []string{"WATER_ON_MARS", "TERROR", "KILL"}
	w.remember(t, files-1)
	for i := range files {
		w.project.publish(t, w.file(i), terror(120, 1000))
	}
	w.project.list(w.newest)

	require.Empty(t, w.poll(t))
	reported := map[string]bool{}
	for _, spike := range w.emitter.Spikes(t) {
		reported[fmt.Sprint(spike["theme"], spike["time"])] = true
	}
	require.Len(t, reported, spikingThemes*files)
	require.Len(t, w.spikesStored(t), spikingThemes*files)
}

func TestCollector_ReadsAFileOnceAlsoAcrossRestarts(t *testing.T) {
	const missing = 7
	w := newWorld(t)
	w.remember(t, missing)
	for i := range missing {
		w.project.publish(t, w.file(i), terror(40, 900))
	}
	w.project.list(w.file(1))
	require.Empty(t, w.poll(t))
	require.ElementsMatch(t, []int{1, 2, 3, 4, 5, 6, 7}, w.requests())
	require.Empty(t, w.poll(t))
	require.Empty(t, w.requests())

	w.project.list(w.newest)
	require.Empty(t, w.poll(t))
	require.Equal(t, []int{0}, w.requests())
	counts, err := w.repo.CountsSince(t.Context(), w.file(missing))
	require.NoError(t, err)
	require.Len(t, counts, missing+1)
	require.Equal(t, terror(40, 900), counts[w.newest])
}

func TestCollector_FindsASpikeRightAfterABreakOfHours(t *testing.T) {
	const missing = 16
	w := newWorld(t)
	w.remember(t, missing)
	for i := 1; i <= missing; i++ {
		w.project.publish(t, w.file(i), ordinary(i))
	}
	w.project.publish(t, w.newest, terror(120, 1000))
	w.project.list(w.newest)

	require.Empty(t, w.poll(t))
	require.Equal(t,
		[]int{6, 7, 8, 9, 10, 11, 12, 13, 5, 4, 3, 2, 1, 0}, w.requests())
	require.Len(t, w.emitter.Spikes(t), 1)

	require.Empty(t, w.poll(t))
	require.Equal(t, []int{14, 15, 16}, w.requests())
	require.Empty(t, w.poll(t))
	require.Empty(t, w.requests())
}

func TestCollector_ASpikeOfHoursAgoIsNoNews(t *testing.T) {
	const missing = 11
	w := newWorld(t)
	w.remember(t, missing)
	for i := range missing {
		w.project.publish(t, w.file(i), ordinary(i))
	}
	w.project.publish(t, w.file(missing), terror(120, 1000))
	w.project.list(w.newest)

	require.Empty(t, w.poll(t))
	require.Contains(t, w.requests(), missing)
	require.Empty(t, w.emitter.Spikes(t))
}

func TestCollector_LearnsWhatIsUsualInAFewHours(t *testing.T) {
	const polls, newFiles, oldFiles = 11, 6, 8
	w := newWorld(t)
	for i := 1; i <= filesPerDay+newFiles; i++ {
		w.project.publish(t, w.file(i), ordinary(i))
	}
	w.project.list(w.file(1))
	for poll := range polls {
		require.Empty(t, w.poll(t))
		if poll == 0 {
			require.Len(t, w.requests(), newFiles+oldFiles)
			continue
		}
		require.Len(t, w.requests(), oldFiles)
	}
	w.project.publish(t, w.newest, terror(120, 1000))
	w.project.list(w.newest)
	require.Empty(t, w.poll(t))
	require.Len(t, w.emitter.Spikes(t), 1)
}

func TestCollector_AsksOnceForAnOldFileThatIsMissingOrBroken(t *testing.T) {
	w := newWorld(t)
	w.remember(t, 9)
	for _, i := range []int{0, 1, 2, 3, 4, 5, 9} {
		w.project.publish(t, w.file(i), ordinary(i))
	}
	const missing, broken, tooLarge = 6, 7, 8
	w.project.put(w.file(broken), []byte("<!DOCTYPE html>"))
	w.project.put(w.file(tooLarge), make([]byte, 96<<20+1))
	w.project.list(w.newest)

	require.Empty(t, w.poll(t))
	require.Equal(t,
		[]int{missing, broken, tooLarge, 9, 5, 4, 3, 2, 1, 0}, w.requests())
	require.Empty(t, w.poll(t))
	require.Empty(t, w.requests())
}

func TestCollector_AnOldFileThatIsRefusedHoldsUpNoOther(t *testing.T) {
	const last, refused = 15, 7
	w := newWorld(t)
	w.remember(t, last)
	for i := range last + 1 {
		w.project.publish(t, w.file(i), ordinary(i))
	}
	w.project.list(w.newest)
	w.project.refuse(w.file(refused))
	require.Empty(t, w.poll(t))
	require.Equal(t, []int{
		6, refused, 8, 9, 10, 11, 12, 13, 5, 4, 3, 2, 1, 0,
	}, w.requests())
	require.Empty(t, w.poll(t))
	require.Equal(t, []int{refused, 14, last}, w.requests())

	w.project.refuse()
	require.Empty(t, w.poll(t))
	require.Equal(t, []int{refused}, w.requests())
	require.Empty(t, w.poll(t))
	require.Empty(t, w.requests())
}

func TestCollector_ReadsALateFileWhenItAppears(t *testing.T) {
	for _, late := range []int{0, 5} {
		w := newWorld(t)
		w.remember(t, late)
		for i := range late {
			w.project.publish(t, w.file(i), ordinary(i))
		}
		w.project.list(w.newest)
		require.Empty(t, w.poll(t))
		require.Empty(t, w.emitter.Spikes(t))

		w.project.publish(t, w.file(late), terror(200, 1000))
		require.Empty(t, w.poll(t))
		require.Len(t, w.emitter.Spikes(t), 1, "%d files ago", late)
	}
}

func TestCollector_AFewMissingFilesInARowAreNoFailure(t *testing.T) {
	for missing, isFailure := range map[int]bool{1: false, 4: false, 5: true} {
		w := newWorld(t)
		w.remember(t, missing-1)
		w.project.list(w.newest)
		require.Equal(t, isFailure, w.poll(t) != "", "%d files", missing)
	}
}

func TestCollector_AFeedThatStandsStillIsAnError(t *testing.T) {
	w := newWorld(t)
	require.Contains(t, w.poll(t), "client error 403")

	w.project.list(w.newest)
	require.Contains(t, w.poll(t), "no file since", "no file is there")

	late := newWorld(t)
	late.remember(t, 5)
	late.project.list(late.file(6))
	require.Contains(t, late.poll(t), "no file since "+
		late.file(6).Format(time.RFC3339))
	require.Empty(t, late.requests())
}

func TestCollector_AThemeWithoutAnArticleInAWholeDayIsAFailure(t *testing.T) {
	const failure = "gdelt: no article about TERROR in a day"
	for name, tc := range map[string]struct {
		files, newest, before int
		failure               string
	}{
		"gone":                  {files: filesPerDay, failure: failure},
		"back in the last file": {files: filesPerDay, newest: 1},
		"in one file of a day":  {files: filesPerDay, before: filesPerDay - 1},
		"gone the day before":   {filesPerDay + 1, 0, filesPerDay, failure},
		"after half a day":      {files: filesPerDay / 2},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.themes = []string{"ARREST", "TERROR", "KILL"}
			for i := range tc.files {
				count := terror(0, 900)
				count.Themes["ARREST"], count.Themes["KILL"] = 1, 1
				if i+1 == tc.before {
					count.Themes["TERROR"] = 1
				}
				require.NoError(t,
					w.repo.SaveCount(t.Context(), w.file(i+1), count))
			}
			w.project.publish(t, w.newest, terror(tc.newest, 900))
			w.project.list(w.newest)
			for range 2 {
				require.Equal(t, tc.failure, w.poll(t))
			}
		})
	}
}

func TestCollector_ABrokenFileIsAnErrorAndHoldsUpNoOther(t *testing.T) {
	w := newWorld(t)
	w.remember(t, 1)
	w.project.put(w.file(1), []byte("<!DOCTYPE html>"))
	w.project.publish(t, w.newest, terror(200, 1000))
	w.project.list(w.newest)

	require.Contains(t, w.poll(t), stamp(w.file(1)))
	require.Len(t, w.emitter.Spikes(t), 1)
}

func TestCollector_AnOldCountThatCannotBeStoredIsAnErrorAndHoldsUpNoSpike(
	t *testing.T,
) {
	const old = 8
	repo := &repoInMemory{counts: gdelt.Counts{}}
	w := worldWith(t, repo)
	w.remember(t, 0)
	delete(repo.counts, w.file(old))
	w.project.publish(t, w.file(old), ordinary(old))
	w.project.publish(t, w.newest, terror(200, 1000))
	w.project.list(w.newest)

	repo.refused = w.file(old)
	require.Equal(t, "count refused", w.poll(t))
	require.Equal(t, []int{old, 0}, w.requests())
	require.Len(t, w.emitter.Spikes(t), 1)
	require.Contains(t, repo.counts, w.newest)

	repo.refused = time.Time{}
	require.Empty(t, w.poll(t))
	require.Equal(t, []int{old}, w.requests())
}

func TestCollector_ReportsASpikeOnceItCanBeStored(t *testing.T) {
	w := newWorld(t)
	w.remember(t, 0)
	w.project.publish(t, w.newest, terror(200, 1000))
	w.project.list(w.newest)

	for _, table := range []string{"world_events", "gdelt_counts"} {
		_, err := w.db.Exec(`ALTER TABLE ` + table +
			` ADD CONSTRAINT refused CHECK (false) NOT VALID`)
		require.NoError(t, err)
		require.Contains(t, w.poll(t), "refused")
		_, err = w.db.Exec(`ALTER TABLE ` + table + ` DROP CONSTRAINT refused`)
		require.NoError(t, err)
	}
	require.Empty(t, w.poll(t))
	require.Len(t, w.emitter.Spikes(t), 1)
	require.Len(t, w.spikesStored(t), 1)

	require.NoError(t, w.db.Close())
	require.NotEmpty(t, w.poll(t))
}
