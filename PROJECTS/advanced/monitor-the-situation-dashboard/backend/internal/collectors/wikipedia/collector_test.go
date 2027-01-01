/*
©AngelaMos | 2026
collector_test.go

Tests for the collector, from revisions of the page to rows and events

newsPage runs a collector with a Postgres in a container. publish gives it a
revision, waits for a few polls and returns the headlines that were announced.

Tests:
  The headlines keep the order of the page, and the top one is announced last
  A headline with another text or another link keeps its ID and its time
  An article that comes back is news again if the text is another one
  An article or a text that is on the page twice is listed once
  A revision is stored completely, or not at all and then again
  A page without headlines or without an edit for a week is an error

Connects to:
  collector.go, repo.go - the code under test
  parser_test.go - has readPage()
  testdb.go - starts Postgres
*/

package wikipedia_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/wikipedia"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

type fakeFetcher struct {
	lastEdit time.Duration
	timeErr  error

	mu    sync.Mutex
	resp  wikipedia.Response
	polls int
}

func (f *fakeFetcher) Fetch(context.Context) (wikipedia.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.polls++
	return f.resp, nil
}

func (f *fakeFetcher) FetchEditTime(
	context.Context,
	int64,
) (time.Time, error) {
	return time.Now().Add(-f.lastEdit), f.timeErr
}

func (f *fakeFetcher) Serve(resp wikipedia.Response) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resp = resp
	f.polls = 0
}

func (f *fakeFetcher) Polls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.polls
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

func (e *fakeEmitter) Headlines(t *testing.T) []wikipedia.Headline {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	headlines := make([]wikipedia.Headline, 0, len(e.events))
	for _, ev := range e.events {
		require.Equal(t, events.TopicWikipediaITN, ev.Topic)
		raw, ok := ev.Payload.(json.RawMessage)
		require.True(t, ok)
		var h wikipedia.Headline
		require.NoError(t, json.Unmarshal(raw, &h))
		headlines = append(headlines, h)
	}
	return headlines
}

type recordingState struct {
	mu        sync.Mutex
	successes int
	failures  int
}

func (s *recordingState) RecordSuccess(context.Context, string, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.successes++
}

func (s *recordingState) RecordError(context.Context, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures++
}

func (s *recordingState) Counts() (successes, failures int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.successes, s.failures
}

func start(t *testing.T, cfg wikipedia.CollectorConfig) {
	t.Helper()
	cfg.Interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- wikipedia.NewCollector(cfg).Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.ErrorIs(t, <-stopped, context.Canceled)
	})
}

func eventually(t *testing.T, done func() bool) {
	t.Helper()
	require.Eventually(t, done, 10*time.Second, 5*time.Millisecond)
}

func texts(headlines []wikipedia.Headline) []string {
	out := make([]string, 0, len(headlines))
	for _, h := range headlines {
		out = append(out, h.Text)
	}
	return out
}

func idsAndTimes(headlines []wikipedia.Headline) map[string]time.Time {
	out := make(map[string]time.Time, len(headlines))
	for _, h := range headlines {
		out[h.ID] = h.OccurredAt.UTC()
	}
	return out
}

type newsPage struct {
	db      *sqlx.DB
	repo    *wikipedia.Repo
	fetcher *fakeFetcher
	emitter *fakeEmitter
}

func newNewsPage(t *testing.T) *newsPage {
	t.Helper()
	db := testdb.New(t)
	p := &newsPage{
		db:      db,
		repo:    wikipedia.NewRepo(db),
		fetcher: &fakeFetcher{},
		emitter: &fakeEmitter{},
	}
	start(t, wikipedia.CollectorConfig{
		Fetcher: p.fetcher,
		Repo:    p.repo,
		Emitter: p.emitter,
		State:   &recordingState{},
	})
	return p
}

func (p *newsPage) publish(
	t *testing.T,
	revision wikipedia.Response,
) (announced []string) {
	t.Helper()
	before := len(p.emitter.Headlines(t))
	p.fetcher.Serve(revision)
	eventually(t, func() bool { return p.fetcher.Polls() > 2 })
	return texts(p.emitter.Headlines(t)[before:])
}

func (p *newsPage) listed(t *testing.T) []wikipedia.Headline {
	t.Helper()
	headlines, err := p.repo.Recent(t.Context(), 50)
	require.NoError(t, err)
	return headlines
}

func (p *newsPage) exec(t *testing.T, statement string, args ...any) {
	t.Helper()
	_, err := p.db.Exec(statement, args...)
	require.NoError(t, err)
}

func revision(id int64, items ...string) wikipedia.Response {
	return wikipedia.Response{
		RevID: id,
		HTML: `<div class="mw-parser-output"><ul>` +
			strings.Join(items, "") + "</ul></div>",
	}
}

func item(slug, text string) string {
	return `<li><b><a href="/wiki/` + slug + `">` + text + `</a></b></li>`
}

const (
	quakeKills16 = "An earthquake near the coast kills at least 16 people."
	quakeKills20 = "An earthquake near the coast kills at least 20 people."
	budgetPassed = "Parliament passes the budget after a night of debate."
	voteHeld     = "A referendum on the new constitution is held today."
	raceWon      = "A runner wins the marathon in a world record time."
	raceWonPhoto = "A runner (pictured) wins the marathon in record time."
)

func TestCollector_KeepsTheOrderOfThePage(t *testing.T) {
	page := readPage(t, "itn_december.json")
	onPage := []string{}
	for _, e := range wikipedia.ParseEntries(page.HTML) {
		onPage = append(onPage, e.Text)
	}
	require.Greater(t, len(onPage), 1)

	news := newNewsPage(t)
	require.ElementsMatch(t, onPage, news.publish(t, page))

	listed := news.listed(t)
	require.Equal(t, onPage, texts(listed))
	emitted := news.emitter.Headlines(t)
	require.Equal(t, onPage[0], emitted[len(emitted)-1].Text)
	require.Equal(t, idsAndTimes(listed), idsAndTimes(emitted))
	require.Len(t, idsAndTimes(listed), len(onPage))
}

func TestCollector_AnnouncesWhatIsNewOrReworded(t *testing.T) {
	news := newNewsPage(t)
	require.Equal(t, []string{budgetPassed, quakeKills16},
		news.publish(t, revision(1,
			item("Quake", quakeKills16),
			item("Budget", budgetPassed),
		)))
	require.Equal(t, []string{quakeKills20, voteHeld},
		news.publish(t, revision(2,
			item("Vote", voteHeld),
			item("Quake", quakeKills20),
			item("Budget", budgetPassed),
		)))
	require.Equal(t,
		[]string{voteHeld, quakeKills20, budgetPassed}, texts(news.listed(t)))
}

func TestCollector_ARewordedHeadlineKeepsItsPlace(t *testing.T) {
	news := newNewsPage(t)
	news.publish(t, revision(1,
		item("Vote", voteHeld),
		item("Race", raceWonPhoto),
		item("Quake", quakeKills16),
	))
	before := news.listed(t)

	require.Equal(t, []string{quakeKills20, raceWon},
		news.publish(t, revision(2,
			item("Vote", voteHeld),
			item("Race", raceWon),
			item("Quake", quakeKills20),
		)))
	after := news.listed(t)
	require.Equal(t,
		[]string{voteHeld, raceWon, quakeKills20}, texts(after))
	require.Equal(t, idsAndTimes(before), idsAndTimes(after))

	require.Equal(t, []string{quakeKills16, raceWonPhoto},
		news.publish(t, revision(3,
			item("Vote", voteHeld),
			item("Race", raceWonPhoto),
			item("Quake", quakeKills16),
		)))
	require.Equal(t, before, news.listed(t))
}

func TestCollector_AnArticleThatComesBackIsNewsIfItSaysSomethingElse(
	t *testing.T,
) {
	news := newNewsPage(t)
	news.publish(t, revision(1,
		item("Vote", voteHeld), item("Quake", quakeKills16)))
	before := news.listed(t)

	news.publish(t, revision(2, item("Vote", voteHeld)))
	require.Empty(t, news.publish(t, revision(3,
		item("Vote", voteHeld), item("Quake", quakeKills16))))
	require.Equal(t, before, news.listed(t))

	news.publish(t, revision(4, item("Vote", voteHeld)))
	require.Equal(t, []string{quakeKills20},
		news.publish(t, revision(5,
			item("Quake", quakeKills20), item("Vote", voteHeld))))
	after := news.listed(t)
	require.Equal(t, []string{quakeKills20, voteHeld}, texts(after))
	require.NotEqual(t, before[1].ID, after[0].ID)
}

func TestCollector_IgnoresARevisionOlderThanTheLastOne(t *testing.T) {
	news := newNewsPage(t)
	news.publish(t, revision(1, item("Quake", quakeKills16)))
	news.publish(t, revision(2, item("Quake", quakeKills20)))

	require.Empty(t,
		news.publish(t, revision(1, item("Quake", quakeKills16))))
	require.Equal(t, []string{quakeKills20}, texts(news.listed(t)))
}

func TestCollector_ListsAnArticleOnceWithItsUpperHeadline(t *testing.T) {
	news := newNewsPage(t)
	require.Equal(t, []string{quakeKills20},
		news.publish(t, revision(1,
			item("Quake", quakeKills20), item("Quake", quakeKills16))))
	require.Equal(t, []string{voteHeld},
		news.publish(t, revision(2,
			item("Vote", voteHeld),
			item("Quake", quakeKills20),
			item("Quake", quakeKills16))))
}

func TestCollector_AHeadlineWithAnotherLinkIsTheSameNews(t *testing.T) {
	news := newNewsPage(t)
	news.publish(t, revision(1,
		item("Marathon_Finals", raceWon), item("Quake", quakeKills16)))
	before := news.listed(t)

	require.Empty(t, news.publish(t, revision(2,
		item("Marathon_Final", raceWon), item("Quake", quakeKills16))))
	after := news.listed(t)
	require.Equal(t, []string{raceWon, quakeKills16}, texts(after))
	require.Equal(t, "Marathon_Final", after[0].Slug)
	require.Equal(t, idsAndTimes(before), idsAndTimes(after))

	require.Equal(t, []string{raceWonPhoto},
		news.publish(t, revision(3,
			item("Marathon_Final", raceWonPhoto),
			item("Quake", quakeKills16))))
	require.Equal(t, []string{raceWonPhoto, quakeKills16},
		texts(news.listed(t)))
	emitted := news.emitter.Headlines(t)
	require.Equal(t, before[0].ID, emitted[len(emitted)-1].ID)
}

func TestCollector_ArticlesOnThePageKeepTheirOwnHeadline(t *testing.T) {
	news := newNewsPage(t)
	news.publish(t, revision(1,
		item("Vote", voteHeld), item("Budget", budgetPassed)))

	require.Equal(t, []string{raceWon, budgetPassed},
		news.publish(t, revision(2,
			item("Vote", budgetPassed), item("Budget", raceWon))))
	require.Equal(t, []string{budgetPassed, raceWon}, texts(news.listed(t)))
}

func TestCollector_ListsAHeadlineOnceWithItsUpperLink(t *testing.T) {
	news := newNewsPage(t)
	require.Equal(t, []string{raceWon},
		news.publish(t, revision(1,
			item("Runner", raceWon), item("Marathon", raceWon))))
	require.Equal(t, "Runner", news.listed(t)[0].Slug)
}

func TestCollector_KnowsHeadlinesThatHaveNoRevision(t *testing.T) {
	news := newNewsPage(t)
	news.exec(t, `
		INSERT INTO world_events (id, source, occurred_at, headline, payload)
		VALUES ('a', 'wiki_itn', now() - interval '2 hours', $1,
		        '{"slug": "Quake"}'),
		       ('b', 'wiki_itn', now() - interval '1 hour', $2,
		        '{"slug": "Quake"}')`, quakeKills16, quakeKills20)
	before := news.listed(t)

	require.Empty(t,
		news.publish(t, revision(1, item("Quake", quakeKills20))))
	require.Equal(t, before, news.listed(t))
}

func TestCollector_StoresARevisionCompletelyOrNotAtAll(t *testing.T) {
	news := newNewsPage(t)
	news.publish(t, revision(1, item("Quake", quakeKills16)))
	before := news.listed(t)

	news.exec(t, `
		ALTER TABLE world_events ADD CONSTRAINT no_vote
		CHECK (payload->>'slug' <> 'Vote')`)
	require.Empty(t, news.publish(t, revision(2,
		item("Vote", voteHeld), item("Quake", quakeKills20))))
	require.Equal(t, before, news.listed(t))

	earlier := len(news.emitter.Headlines(t))
	news.exec(t, `ALTER TABLE world_events DROP CONSTRAINT no_vote`)
	eventually(t, func() bool {
		return len(news.emitter.Headlines(t)) > earlier+1
	})
	require.Equal(t, []string{quakeKills20, voteHeld},
		texts(news.emitter.Headlines(t)[earlier:]))
	require.Equal(t, before[0].OccurredAt, news.listed(t)[1].OccurredAt)
}

func TestCollector_RetriesARevisionThatCouldNotBeStored(t *testing.T) {
	db := testdb.New(t)
	_, err := db.Exec(`ALTER TABLE world_events RENAME TO unavailable`)
	require.NoError(t, err)

	emitter, state := &fakeEmitter{}, &recordingState{}
	start(t, wikipedia.CollectorConfig{
		Fetcher: &fakeFetcher{resp: revision(1, item("Vote", voteHeld))},
		Repo:    wikipedia.NewRepo(db),
		Emitter: emitter,
		State:   state,
	})
	eventually(t, func() bool {
		_, failures := state.Counts()
		return failures > 1
	})
	successes, _ := state.Counts()
	require.Zero(t, successes)
	require.Empty(t, emitter.Headlines(t))

	_, err = db.Exec(`ALTER TABLE unavailable RENAME TO world_events`)
	require.NoError(t, err)
	eventually(t, func() bool {
		successes, _ := state.Counts()
		return successes > 1
	})
	require.Len(t, emitter.Headlines(t), 1)
}

func TestCollector_APageThatNobodyEditsIsAnErrorButItsHeadlinesCount(
	t *testing.T,
) {
	const day = 24 * time.Hour
	for name, tc := range map[string]struct {
		lastEdit time.Duration
		timeErr  error
		isError  bool
	}{
		"edited six days ago":   {lastEdit: 6 * day},
		"edited eight days ago": {lastEdit: 8 * day, isError: true},
		"edited nobody knows when": {
			timeErr: errors.New("upstream 503"), isError: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := wikipedia.NewRepo(testdb.New(t))
			emitter, state := &fakeEmitter{}, &recordingState{}
			start(t, wikipedia.CollectorConfig{
				Fetcher: &fakeFetcher{
					lastEdit: tc.lastEdit,
					timeErr:  tc.timeErr,
					resp:     revision(1, item("Vote", voteHeld)),
				},
				Repo:    repo,
				Emitter: emitter,
				State:   state,
			})
			eventually(t, func() bool {
				successes, failures := state.Counts()
				return successes+failures > 1
			})
			successes, failures := state.Counts()
			require.Equal(t, tc.isError, failures > 0)
			require.Equal(t, tc.isError, successes == 0)
			require.Equal(t, []string{voteHeld}, texts(emitter.Headlines(t)))
			listed, err := repo.Recent(t.Context(), 10)
			require.NoError(t, err)
			require.Equal(t, []string{voteHeld}, texts(listed))
		})
	}
}

func TestCollector_APollWithoutHeadlinesIsAnError(t *testing.T) {
	repo := wikipedia.NewRepo(testdb.New(t))
	for name, answer := range map[string]struct {
		status int
		body   string
	}{
		"unavailable": {http.StatusForbidden, "blocked"},
		"error with status 200": {http.StatusOK, `{"error":{
			"code":"missingtitle",
			"info":"The page you specified doesn't exist."}}`},
		"another layout": {http.StatusOK, `{"parse":{"revid":7,"text":{
			"*":"<div class=\"mw-parser-output\"><ol><li>News</li></ol></div>"
			}}}`},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Query().Has("revids") {
						_, _ = fmt.Fprintf(w, `{"query":{"pages":[{
							"revisions":[{"timestamp":%q}]}]}}`,
							time.Now().UTC().Format(time.RFC3339))
						return
					}
					w.WriteHeader(answer.status)
					_, _ = w.Write([]byte(answer.body))
				}))
			t.Cleanup(srv.Close)
			emitter, state := &fakeEmitter{}, &recordingState{}
			start(t, wikipedia.CollectorConfig{
				Fetcher: wikipedia.NewClient(
					wikipedia.ClientConfig{BaseURL: srv.URL}),
				Repo:    repo,
				Emitter: emitter,
				State:   state,
			})
			eventually(t, func() bool {
				_, failures := state.Counts()
				return failures > 1
			})
			successes, _ := state.Counts()
			require.Zero(t, successes)
			require.Empty(t, emitter.Headlines(t))
		})
	}
}
