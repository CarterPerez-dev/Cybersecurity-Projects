/*
©AngelaMos | 2026
collector_test.go

Tests for the outages that the collector finds, against a simulated IODA

observatory answers like the API, with its limits, late signals and mistakes. A
fall is what happens to the 1000 networks of a country, and also to its people
on Google unless it isUnnoticed. The outages are in a Postgres in a container.

Tests:
  When an outage begins, how deep it is and when it is over
  A fall is no outage if it is small, unconfirmed or caused by IODA itself, and
    hides none that comes after it
  An outage is found behind an older entry, and followed when its own is gone
  A signal that is late, stands still or is refused is asked for again
  A country without an answer holds up no other
  Each outage is announced once, the newest last, and again when it is over

Connects to:
  collector.go, signal.go, confirm.go, drops.go, client.go - what is tested
  tracker.go, repo.go (outage) - store and announce the outages
  testdb.go - starts Postgres
*/

package ioda_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ioda"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const (
	step          = 10 * time.Minute
	day           = 24 * time.Hour
	usualNetworks = 1000
	usualRoutes   = 5000
	usualSearches = 2e9
	reference     = "US"
	slowCountry   = "EG"
	unsearched    = "KP"

	pings    = string(ioda.Pings)
	searches = string(ioda.Searches)
	routes   = string(ioda.Routes)
)

var (
	steps = map[string]time.Duration{
		pings: step, searches: 30 * time.Minute, routes: 5 * time.Minute,
	}
	usualLags = map[string]time.Duration{
		pings:    20 * time.Minute,
		searches: 72 * time.Minute,
		routes:   42 * time.Minute,
	}
)

type fall struct {
	country string
	begins  time.Duration
	ends    time.Duration
	lowest  int

	isKeptOpen    bool
	isMissed      bool
	isUnnoticed   bool
	isListedLater bool
}

type dip struct {
	signal  string
	country string
	begins  time.Duration
	ends    time.Duration
	left    float64
}

type observatory struct {
	now        time.Time
	lags       map[string]time.Duration
	falls      []fall
	dips       []dip
	broken     string
	silent     string
	probesFail time.Duration

	mu    sync.Mutex
	asked []string
}

func (o *observatory) ago(d time.Duration) time.Time {
	return o.now.Add(-d).Truncate(step)
}

func (o *observatory) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	from, until := unix(r, "from"), unix(r, "until")
	signal := r.URL.Query().Get("datasource")
	country, isSignal := strings.CutPrefix(
		r.URL.Path, "/v2/signals/raw/country/")
	name, limit := "list of "+until.Sub(from).String(), 28*day-step
	if isSignal {
		name, limit = country+" "+signal, 100*day
		o.mu.Lock()
		defer o.mu.Unlock()
		o.asked = append(o.asked, name)
	}
	switch {
	case until.Sub(from) > limit:
		w.WriteHeader(http.StatusBadRequest)
	case name == o.broken:
		w.WriteHeader(http.StatusNotFound)
	case !isSignal:
		extension := 14 * day
		if r.URL.Query().Has("extendWindow") {
			extension = unix(r, "extendWindow").Sub(time.Unix(0, 0))
		}
		answer(w, o.events(from, until, from.Add(-extension)))
	case name == o.silent, name == unsearched+" "+searches:
		answer(w, [][]any{{}})
	default:
		answer(w, [][]any{{o.signal(signal, country, from, until)}})
	}
}

func unix(r *http.Request, name string) time.Time {
	seconds, _ := strconv.ParseInt(r.URL.Query().Get(name), 10, 64)
	return time.Unix(seconds, 0)
}

func answer(w http.ResponseWriter, data any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"error": nil, "data": data})
}

func (o *observatory) listedAt(f fall) time.Time {
	if f.isListedLater {
		return o.ago(f.begins)
	}
	return o.ago(f.begins).Add(-step)
}

func (o *observatory) isHidden(f fall, oldest time.Time) bool {
	return slices.ContainsFunc(o.falls, func(other fall) bool {
		return other.isKeptOpen && other.country == f.country &&
			other.begins > f.begins && !o.listedAt(other).Before(oldest)
	})
}

func (o *observatory) events(from, until, oldest time.Time) []any {
	listed := []any{}
	for _, f := range o.falls {
		start, end := o.listedAt(f), until
		if f.ends > 0 && !f.isKeptOpen {
			end = o.ago(f.ends)
		}
		if f.isMissed || start.Before(oldest) || end.Before(from) ||
			o.isHidden(f, oldest) {
			continue
		}
		listed = append(listed, map[string]any{
			"entity": map[string]any{"code": f.country, "type": "country"},
			"from":   start.Unix(), "until": end.Unix(),
		})
	}
	return listed
}

func (o *observatory) signal(
	signal, country string,
	from, until time.Time,
) map[string]any {
	from = from.Truncate(steps[signal])
	values := []any{}
	for at := from; !at.After(until); at = at.Add(steps[signal]) {
		value, isKnown := o.value(signal, country, at)
		if !isKnown || at.After(o.now.Add(-o.lags[signal])) {
			values = append(values, nil)
			continue
		}
		values = append(values, value)
	}
	return map[string]any{
		"from":   from.Unix(),
		"step":   int(steps[signal].Seconds()),
		"values": values,
	}
}

func (o *observatory) value(
	signal, country string,
	at time.Time,
) (value float64, isKnown bool) {
	switch signal {
	case pings:
		share, isKnown := o.shareCounted(country, at)
		return share * o.networks(country, at), isKnown
	case routes:
		return usualRoutes * o.left(signal, country, at), true
	default:
		sum, parts := 0.0, 0
		for part := at; part.Before(at.Add(steps[signal])); parts++ {
			sum += o.searches(country, part)
			part = part.Add(step)
		}
		return sum / float64(parts), true
	}
}

func (o *observatory) networks(country string, at time.Time) float64 {
	networks := usualNetworks
	for _, f := range o.falls {
		begins := o.ago(f.begins)
		switch {
		case f.country != country, at.Before(begins.Add(-step)):
		case f.ends > 0 && !at.Before(o.ago(f.ends)):
		case at.Before(begins):
			networks = networks * 79 / 100
		default:
			networks = f.lowest
		}
	}
	return float64(networks)
}

func (o *observatory) searches(country string, at time.Time) float64 {
	hours := o.now.Sub(at).Hours()
	timeOfDay := 1 - math.Cos(2*math.Pi*hours/day.Hours())/2
	share := o.left(searches, country, at)
	for _, f := range o.falls {
		if f.country == country && !f.isUnnoticed &&
			!at.Before(o.ago(f.begins)) &&
			(f.ends == 0 || at.Before(o.ago(f.ends))) {
			share *= float64(f.lowest) / usualNetworks
		}
	}
	return usualSearches * timeOfDay * share
}

func (o *observatory) left(signal, country string, at time.Time) float64 {
	left := 1.0
	for _, d := range o.dips {
		if d.signal == signal && d.country == country &&
			!at.Before(o.ago(d.begins)) && at.Before(o.ago(d.ends)) {
			left *= d.left
		}
	}
	return left
}

func (o *observatory) shareCounted(
	country string,
	at time.Time,
) (share float64, isKnown bool) {
	steps := int(at.Sub(o.ago(o.probesFail)) / step)
	if o.probesFail == 0 || steps < 0 {
		return 1, true
	}
	const failure = 2
	if steps < failure {
		return 0, false
	}
	if country == slowCountry {
		return min(1, 0.06*float64(steps-failure+1)), true
	}
	return min(1, 0.05+0.4*float64(steps-failure)), true
}

func (o *observatory) takeAsked() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	asked := o.asked
	o.asked = nil
	return asked
}

func (o *observatory) countriesAsked() []string {
	countries := []string{}
	for _, asked := range o.takeAsked() {
		if country, isPing := strings.CutSuffix(asked, " "+pings); isPing {
			countries = append(countries, country)
		}
	}
	return countries
}

type state struct {
	lastSuccess time.Time
	polls       int
	afterPoll   func()
	stop        context.CancelFunc

	failures []string
}

func (s *state) LastSuccess(context.Context, string) (time.Time, error) {
	return s.lastSuccess, nil
}

func (s *state) RecordSuccess(context.Context, string, int64) { s.record("") }

func (s *state) RecordError(_ context.Context, _, msg string) { s.record(msg) }

func (s *state) record(failure string) {
	if len(s.failures) == s.polls {
		return
	}
	s.failures = append(s.failures, failure)
	s.afterPoll()
	if len(s.failures) == s.polls {
		s.stop()
	}
}

type emitter struct {
	announced []string
}

func (e *emitter) Emit(ev events.Event) {
	raw, _ := ev.Payload.(json.RawMessage)
	e.announced = append(e.announced, string(raw))
}

type world struct {
	*observatory
	db          *sqlx.DB
	repo        *outage.Repo
	emitter     *emitter
	url         string
	lastSuccess time.Time
}

func newWorld(t *testing.T, falls ...fall) *world {
	t.Helper()
	o := &observatory{
		now: time.Now().UTC(), lags: maps.Clone(usualLags), falls: falls,
	}
	srv := httptest.NewServer(o)
	t.Cleanup(srv.Close)
	db := testdb.New(t)
	return &world{
		observatory: o,
		db:          db,
		repo:        outage.NewRepo(db, ioda.Name),
		emitter:     &emitter{},
		url:         srv.URL,
		lastSuccess: time.Unix(0, 0),
	}
}

func (w *world) polls(
	t *testing.T,
	count int,
	afterPoll func(),
) (failures []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	state := &state{
		lastSuccess: w.lastSuccess,
		polls:       count,
		afterPoll:   afterPoll,
		stop:        cancel,
	}
	err := ioda.NewCollector(ioda.CollectorConfig{
		Interval: 10 * time.Millisecond,
		Fetcher:  ioda.NewClient(ioda.ClientConfig{BaseURL: w.url}),
		Outages: outage.NewTracker(outage.TrackerConfig{
			Source: ioda.Name, Repo: w.repo, Emitter: w.emitter,
		}),
		State: state,
	}).Run(ctx)
	require.ErrorIs(t, err, context.Canceled)
	return state.failures
}

func (w *world) poll(t *testing.T) (failure string) {
	t.Helper()
	return w.polls(t, 1, func() {})[0]
}

func (w *world) outages(t *testing.T) []string {
	t.Helper()
	payloads, err := w.repo.Recent(t.Context(), 100)
	require.NoError(t, err)
	listed := []string{}
	for _, payload := range payloads {
		var o outage.Outage
		require.NoError(t, json.Unmarshal(payload, &o))
		require.NotNil(t, o.ASNs)
		end := ""
		if o.EndDate != nil {
			end = w.ago(0).Sub(*o.EndDate).String()
		}
		listed = append(listed, fmt.Sprintf("%s %s-%s %d%%",
			strings.Join(o.Locations, "+"),
			w.ago(0).Sub(o.StartDate), end, o.NetworksDownPct))
	}
	return listed
}

func between(country string, begins, ends time.Duration, lowest int) fall {
	return fall{country: country, begins: begins, ends: ends, lowest: lowest}
}

func missed(f fall) fall {
	f.isMissed = true
	return f
}

func unnoticed(f fall) fall {
	f.isUnnoticed = true
	return f
}

func listedFromItsFirstReading(f fall) fall {
	f.isListedLater = true
	return f
}

func TestCollector_MeasuresAnOutageAtItsWorstMoment(t *testing.T) {
	w := newWorld(t,
		fall{country: "PY", begins: 5 * time.Hour, lowest: 180},
		between("IQ", 9*time.Hour, 8*time.Hour, 333),
	)
	for range 2 {
		require.Empty(t, w.poll(t))
		require.Equal(t,
			[]string{"PY 5h0m0s- 82%", "IQ 9h0m0s-8h0m0s 67%"}, w.outages(t))
		require.Len(t, w.emitter.announced, 2)
	}
}

func TestCollector_AnOutageLastsFromHalfToFourFifthsOfTheNetworks(
	t *testing.T,
) {
	w := newWorld(t,
		between("PY", 10*time.Hour, 3*time.Hour, 750),
		missed(between("PY", 9*time.Hour, 6*time.Hour, 180)),
		between("IQ", 8*time.Hour, 7*time.Hour, 500),
		between("VI", 10*time.Hour, 2*time.Hour, 800),
		missed(between("VI", 5*time.Hour, 4*time.Hour, 180)),
	)
	require.Empty(t, w.poll(t))
	require.Equal(t, []string{
		"VI 5h0m0s-4h0m0s 82%", "IQ 8h0m0s-7h0m0s 50%", "PY 9h0m0s-3h0m0s 82%",
	}, w.outages(t))
}

func TestCollector_AnOutageIsOverWhenHalfOfTheNetworksAreBackForADay(
	t *testing.T,
) {
	w := newWorld(t,
		fall{country: "PY", begins: 50 * time.Hour, lowest: 600},
		missed(between("PY", 50*time.Hour, 30*time.Hour, 180)),
		fall{country: "VI", begins: 40 * time.Hour, lowest: 600},
		missed(between("VI", 40*time.Hour, 20*time.Hour, 180)),
	)
	require.Empty(t, w.poll(t))
	require.Equal(t,
		[]string{"VI 40h0m0s- 82%", "PY 50h0m0s-30h0m0s 82%"}, w.outages(t))
}

func TestCollector_LeavesOutWhatIsNoOutage(t *testing.T) {
	iraq := between("IQ", 8*time.Hour, 7*time.Hour, 360)
	partial := newWorld(t, iraq,
		between("XA", 9*time.Hour, 6*time.Hour, 510),
		fall{country: "XB", begins: 12 * day, lowest: 600},
		missed(between("XB", 9*time.Hour, 6*time.Hour, 310)),
		listedFromItsFirstReading(
			unnoticed(between("XC", 9*time.Hour, 6*time.Hour, 180))),
	)
	require.Empty(t, partial.poll(t))
	require.Equal(t, []string{"IQ 8h0m0s-7h0m0s 64%"}, partial.outages(t))

	everywhere := newWorld(t, iraq)
	for i := range 20 {
		everywhere.falls = append(everywhere.falls, fall{
			country: fmt.Sprintf("X%c", 'A'+i),
			begins:  7 * time.Hour,
			lowest:  100,
		})
	}
	require.Empty(t, everywhere.poll(t))
	require.Equal(t, []string{"IQ 8h0m0s-7h0m0s 64%"}, everywhere.outages(t))
	require.Equal(t, []string{reference, "IQ"}, everywhere.countriesAsked())
}

func TestCollector_AnOutageNeedsASecondSignalThatFallsWithThePings(
	t *testing.T,
) {
	t.Parallel()
	const began, ended = 9 * time.Hour, 6 * time.Hour
	fewer := func(signal string, begins, ends time.Duration, left float64) dip {
		return dip{signal, "XA", begins, ends, left}
	}
	noneAtNight := []dip{}
	for ago := time.Duration(0); ago < 30*day; ago += day {
		noneAtNight = append(noneAtNight, fewer(
			searches, ago+began+5*time.Hour, ago+began+3*time.Hour, 0))
	}
	for name, tc := range map[string]struct {
		dips     []dip
		isListed bool
	}{
		"nothing else fell": {nil, false},
		"fewer searches":    {[]dip{fewer(searches, began, ended, 0.85)}, true},
		"fewer routes":      {[]dip{fewer(routes, began, ended, 0.85)}, true},
		"hardly fewer searches": {
			[]dip{fewer(searches, began, ended, 0.93)}, false,
		},
		"hardly fewer routes": {
			[]dip{fewer(routes, began, ended, 0.93)}, false,
		},
		"fewer searches half an hour later": {
			[]dip{fewer(searches, began-30*time.Minute, ended, 0.85)}, true,
		},
		"fewer searches much later": {
			[]dip{fewer(searches, began-2*time.Hour, ended, 0.5)}, false,
		},
		"fewer searches long before": {
			[]dip{fewer(searches, began+4*time.Hour, began+time.Hour, 0.5)},
			false,
		},
		"the end of a busy day": {
			[]dip{fewer(searches, 20*time.Hour, began, 1.3)}, false,
		},
		"a quiet day": {[]dip{fewer(searches, 20*time.Hour, 0, 0.7)}, false},
		"fewer searches on a quiet day": {
			[]dip{
				fewer(searches, 20*time.Hour, 0, 0.7),
				fewer(searches, began, ended, 0.85),
			}, true,
		},
		"fewer searches where nobody searches at night": {
			append(noneAtNight, fewer(searches, began, ended, 0.85)), true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, unnoticed(between("XA", began, ended, 180)))
			w.dips = tc.dips
			require.Empty(t, w.poll(t))
			listed := []string{}
			if tc.isListed {
				listed = append(listed, "XA 9h0m0s-6h0m0s 82%")
			}
			require.Equal(t, listed, w.outages(t))
			require.Len(t, w.emitter.announced, len(listed))
		})
	}
}

func TestCollector_WithoutSearchesOnlyTheRoutesConfirm(t *testing.T) {
	w := newWorld(t, between(unsearched, 9*time.Hour, 8*time.Hour, 100))
	require.Empty(t, w.poll(t))
	require.Empty(t, w.outages(t))

	w.dips = []dip{{routes, unsearched, 9 * time.Hour, 8 * time.Hour, 0}}
	require.Empty(t, w.poll(t))
	require.Equal(t, []string{"KP 9h0m0s-8h0m0s 90%"}, w.outages(t))
}

func TestCollector_ListsAnOutageThatComesBackEveryDay(t *testing.T) {
	t.Parallel()
	falls := []fall{}
	for i := range 7 {
		ago := time.Duration(i) * day
		falls = append(falls,
			between("IQ", ago+5*time.Hour, ago+4*time.Hour, 330))
	}
	w := newWorld(t, falls...)
	require.Empty(t, w.poll(t))
	require.Len(t, w.outages(t), len(falls))
}

func TestCollector_ListsASecondOutageHoursAfterTheFirst(t *testing.T) {
	w := newWorld(t,
		between("CU", 11*time.Hour, 390*time.Minute, 400),
		between("CU", 4*time.Hour, 2*time.Hour, 400),
	)
	require.Empty(t, w.poll(t))
	require.Equal(t, []string{
		"CU 4h0m0s-2h0m0s 60%", "CU 11h0m0s-6h30m0s 60%",
	}, w.outages(t))
}

func TestCollector_WaitsForASecondSignalThatComesLate(t *testing.T) {
	t.Parallel()
	w := newWorld(t,
		fall{country: "PY", begins: 100 * time.Minute, lowest: 180},
		between("VI", 110*time.Minute, 90*time.Minute, 180),
	)
	w.lags[searches] = 150 * time.Minute
	announced := []int{}
	failures := w.polls(t, 3, func() {
		announced = append(announced, len(w.emitter.announced))
		w.lags[searches] = usualLags[searches]
	})
	require.Equal(t, []string{"", "", ""}, failures)
	require.Equal(t, []int{0, 2, 2}, announced)
	require.Equal(t,
		[]string{"PY 1h40m0s- 82%", "VI 1h50m0s-1h30m0s 82%"}, w.outages(t))
}

func TestCollector_FindsAnOutageThatWasMissedWhileASignalStoodStill(
	t *testing.T,
) {
	t.Parallel()
	const began, ended = 9 * time.Hour, 8 * time.Hour
	for stopped, tc := range map[string]struct {
		missing string
		listed  []string
	}{
		searches: {"VI", []string{"HT"}}, routes: {"HT", []string{"VI"}},
	} {
		t.Run(stopped, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, between("VI", began, ended, 360),
				unnoticed(between("HT", began-step, ended, 380)))
			w.dips = []dip{{routes, "HT", began, ended, 0.4}}
			w.lags[stopped] = 10 * time.Hour
			listed := [][]string{}
			failures := w.polls(t, 2, func() {
				countries := []string{}
				for _, o := range w.outages(t) {
					countries = append(countries, o[:2])
				}
				listed = append(listed, countries)
				w.lags[stopped] = usualLags[stopped]
			})
			require.Equal(t, "ioda "+stopped+
				" of US: no reading in the last 3h0m0s", failures[0])
			require.Empty(t, failures[1])
			require.Equal(t, [][]string{tc.listed, {"HT", "VI"}}, listed)
			require.Len(t, w.emitter.announced, 2)
		})
	}
}

func TestCollector_AsksForASecondSignalOnlyWhileItCanStillCome(t *testing.T) {
	t.Parallel()
	w := newWorld(t,
		unnoticed(fall{country: "XA", begins: 10 * time.Hour, lowest: 180}),
		unnoticed(between("XB", 2*time.Hour, 90*time.Minute, 180)),
	)
	asked := [][]string{}
	failures := w.polls(t, 2, func() { asked = append(asked, w.takeAsked()) })
	require.Equal(t, []string{"", ""}, failures)
	every := func(country string) []string {
		return []string{
			country + " " + pings,
			country + " " + searches,
			country + " " + routes,
		}
	}
	require.Equal(t, [][]string{
		slices.Concat(every(reference), every("XA"), every("XB")),
		slices.Concat(every(reference), []string{"XA " + pings}, every("XB")),
	}, asked)
	require.Empty(t, w.outages(t))
	require.Empty(t, w.emitter.announced)
}

func TestCollector_ASecondSignalThatIsRefusedIsAnError(t *testing.T) {
	t.Parallel()
	w := newWorld(t,
		between("IQ", 3*time.Hour, 2*time.Hour, 360),
		between("VI", 3*time.Hour, 100*time.Minute, 300),
	)
	w.broken = "IQ " + searches
	announced := []int{}
	failures := w.polls(t, 2, func() {
		announced = append(announced, len(w.emitter.announced))
		w.broken = ""
	})
	require.Contains(t, failures[0], "ioda gtr of IQ")
	require.Empty(t, failures[1])
	require.Equal(t, []int{1, 2}, announced)
	require.ElementsMatch(t,
		[]string{"VI 3h0m0s-1h40m0s 70%", "IQ 3h0m0s-2h0m0s 64%"}, w.outages(t))
}

func TestCollector_AFailureOfTheProbesIsNoOutage(t *testing.T) {
	w := newWorld(t,
		between("KZ", 6*time.Hour, 3*time.Hour, 750),
		between("VI", 6*time.Hour, 3*time.Hour, 480),
		between("GI", 8*time.Hour, 5*time.Hour, 340),
		fall{country: slowCountry, begins: 26 * day, lowest: 750},
	)
	w.probesFail = 5*time.Hour + 10*time.Minute
	require.Empty(t, w.poll(t))
	require.Equal(t, []string{
		"VI 6h0m0s-2h50m0s 52%",
		"GI 8h0m0s-2h50m0s 66%",
	}, w.outages(t))
}

func TestCollector_FindsANewOutageInACountryWithAnOpenEntry(t *testing.T) {
	const blackout = "XA 3h0m0s- 100%"
	for name, tc := range map[string]struct {
		entry   fall
		outages []string
	}{
		"networks back after an hour": {
			fall{begins: 23 * day, ends: 23*day - time.Hour, lowest: 745},
			[]string{blackout},
		},
		"older than the list goes back": {
			fall{begins: 30 * day, ends: 29 * day, lowest: 740},
			[]string{blackout},
		},
		"networks that never come back": {
			fall{begins: 26 * day, lowest: 580}, []string{blackout},
		},
		"almost too old to read": {
			fall{begins: 85*day - time.Hour, ends: 84 * day, lowest: 740},
			[]string{blackout},
		},
		"with an earlier outage": {
			fall{begins: 60 * time.Hour, ends: 5 * time.Hour, lowest: 410},
			[]string{blackout, "XA 60h0m0s-5h0m0s 59%"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			tc.entry.country, tc.entry.isKeptOpen = "XA", true
			w := newWorld(t, tc.entry, missed(
				fall{country: "XA", begins: 3 * time.Hour, lowest: 1}))
			for range 2 {
				require.Empty(t, w.poll(t))
				require.Equal(t, tc.outages, w.outages(t))
				require.Len(t, w.emitter.announced, 1)
			}
		})
	}
}

func TestCollector_FindsADropThatAnOlderEntryHides(t *testing.T) {
	keptOpen := func(country string, begins time.Duration) fall {
		f := between(country, begins, begins-2*time.Hour, 700)
		f.isKeptOpen = true
		return f
	}
	failure := []fall{}
	for i := range 25 {
		failure = append(failure, keptOpen(fmt.Sprintf("X%c", 'A'+i), 5*day))
	}
	for name, older := range map[string][]fall{
		"too old to read":              {keptOpen("XA", 86*day)},
		"open since the probes failed": failure,
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, append(older,
				fall{country: "XA", begins: 3 * time.Hour, lowest: 180})...)
			for range 2 {
				require.Empty(t, w.poll(t))
				require.Equal(t, []string{"XA 3h0m0s- 82%"}, w.outages(t))
				require.Equal(t,
					[]string{reference, "XA"}, w.countriesAsked())
			}
		})
	}
}

func TestCollector_ALongBlackoutDoesNotBecomeWhatIsUsual(t *testing.T) {
	w := newWorld(t,
		between("IR", 7*day, day, 20),
		fall{country: "IR", begins: 3 * time.Hour, lowest: 20},
	)
	require.Empty(t, w.poll(t))
	require.Equal(t,
		[]string{"IR 3h0m0s- 98%", "IR 168h0m0s-24h0m0s 98%"}, w.outages(t))
}

func TestCollector_ADropThatComesBackSoonIsTheSameOutage(t *testing.T) {
	w := newWorld(t,
		between("PY", 4*time.Hour+50*time.Minute, 3*time.Hour, 180),
		between("PY", 10*time.Hour, 6*time.Hour, 450),
		between("VI", 4*time.Hour+40*time.Minute, 3*time.Hour, 180),
		between("VI", 10*time.Hour, 6*time.Hour, 450),
	)
	require.Empty(t, w.poll(t))
	require.ElementsMatch(t, []string{
		"PY 10h0m0s-3h0m0s 82%",
		"VI 10h0m0s-6h0m0s 55%",
		"VI 4h40m0s-3h0m0s 82%",
	}, w.outages(t))
}

func TestCollector_AnOutageWithTwoEntriesIsStillOne(t *testing.T) {
	w := newWorld(t,
		between("VI", 10*time.Hour, 7*time.Hour, 480),
		between("VI", 7*time.Hour, 90*time.Minute, 300),
	)
	for _, lastSuccess := range []time.Duration{30 * day, 10 * time.Minute} {
		w.lastSuccess = w.now.Add(-lastSuccess)
		require.Empty(t, w.poll(t))
		require.Equal(t, []string{"VI 10h0m0s-1h30m0s 70%"}, w.outages(t))
	}
}

func TestCollector_AnOutageIsOverAfterAQuietHourInTheSignal(t *testing.T) {
	w := newWorld(t, fall{country: "PY", begins: 5 * time.Hour, lowest: 180})
	require.Empty(t, w.poll(t))

	w.falls[0].ends = 70 * time.Minute
	require.Empty(t, w.poll(t))
	require.Equal(t, []string{"PY 5h0m0s- 82%"}, w.outages(t))

	w.falls[0].ends = 80 * time.Minute
	require.Empty(t, w.poll(t))
	require.Equal(t, []string{"PY 5h0m0s-1h20m0s 82%"}, w.outages(t))

	require.Len(t, w.emitter.announced, 2)
	require.Contains(t, w.emitter.announced[0], `"endDate":null`)
	require.NotContains(t, w.emitter.announced[1], `"endDate":null`)
}

func TestCollector_FollowsAnOutageThatIODATakesOffItsList(t *testing.T) {
	w := newWorld(t, fall{country: "IR", begins: 20 * day, lowest: 20})
	require.Empty(t, w.poll(t))
	require.Contains(t, w.takeAsked(), "IR "+searches)

	w.lastSuccess = w.now.Add(-10 * time.Minute)
	w.falls[0].isMissed = true
	require.Empty(t, w.poll(t))
	require.Equal(t, []string{"IR 480h0m0s- 98%"}, w.outages(t))
	require.NotContains(t, w.takeAsked(), "IR "+searches)

	w.falls[0].ends = 5 * time.Hour
	require.Empty(t, w.poll(t))
	require.Equal(t, []string{"IR 480h0m0s-5h0m0s 98%"}, w.outages(t))
	require.Len(t, w.emitter.announced, 1)
	require.NotContains(t, w.emitter.announced[0], `"endDate":null`)
}

func (w *world) storeAsActive(
	t *testing.T,
	country string,
	begins time.Duration,
) {
	t.Helper()
	start := w.ago(0).Add(-begins)
	require.NoError(t, w.repo.Upsert(t.Context(), outage.Outage{
		ID:        fmt.Sprintf("ioda-%s-%d", country, start.Unix()),
		StartDate: start,
		Locations: []string{country},
		ASNs:      []int64{},
	}))
}

func TestCollector_AFallAfterAStoredOutageNeedsASecondSignalToo(t *testing.T) {
	w := newWorld(t,
		between("XA", 20*time.Hour, 18*time.Hour, 180),
		unnoticed(between("XA", 12*time.Hour, 11*time.Hour, 180)),
		between("XA", 5*time.Hour, 4*time.Hour, 180),
	)
	w.storeAsActive(t, "XA", 20*time.Hour)
	require.Empty(t, w.poll(t))
	require.Equal(t,
		[]string{"XA 5h0m0s-4h0m0s 82%", "XA 20h0m0s-18h0m0s 82%"},
		w.outages(t))
}

func TestCollector_StopsFollowingWhatIsOlderThanASignal(t *testing.T) {
	w := newWorld(t)
	w.storeAsActive(t, "XA", 84*day)
	w.storeAsActive(t, "XB", 86*day)
	require.Empty(t, w.poll(t))
	require.Equal(t, []string{reference, "XA"}, w.countriesAsked())
}

func TestCollector_EveryActiveOutageEndsAlsoIfIODACorrectsItsNumbers(
	t *testing.T,
) {
	w := newWorld(t)
	w.storeAsActive(t, "XA", 5*time.Hour+3*time.Minute)
	w.storeAsActive(t, "XB", 6*time.Hour+3*time.Minute)
	require.Empty(t, w.poll(t))
	require.Equal(t,
		[]string{"XA 5h3m0s-5h0m0s 0%", "XB 6h3m0s-6h0m0s 0%"}, w.outages(t))
}

func TestCollector_ReadsWhatWentOnSinceTheLastPoll(t *testing.T) {
	t.Parallel()
	w := newWorld(t,
		fall{country: "PY", begins: 50 * time.Hour, lowest: 180},
		between("IQ", 9*time.Hour, 8*time.Hour, 360),
		between("SY", 400*time.Hour, 399*time.Hour, 300),
		between("VI", 2*time.Hour, 110*time.Minute, 300),
		between("MK", 26*day, 25*day, 740),
		fall{country: "MK", begins: 20 * day, lowest: 740},
	)
	for name, tc := range map[string]struct {
		lastSuccess time.Duration
		asked       []string
	}{
		"first start": {
			1e5 * time.Hour, []string{"IQ", "MK", "PY", "SY", "VI"},
		},
		"after half a day off": {
			12 * time.Hour, []string{"IQ", "MK", "PY", "VI"},
		},
		"as usual": {10 * time.Minute, []string{"MK", "PY", "VI"}},
	} {
		w.lastSuccess = w.now.Add(-tc.lastSuccess)
		require.Empty(t, w.poll(t), name)
		require.Equal(t,
			append([]string{reference}, tc.asked...), w.countriesAsked(), name)
	}
	require.Len(t, w.outages(t), 4)
}

func TestCollector_AnnouncesTheNewestOutageLast(t *testing.T) {
	w := newWorld(t,
		fall{country: "AO", begins: 2 * time.Hour, lowest: 20},
		fall{country: "YE", begins: 5 * time.Hour, lowest: 20},
	)
	require.Empty(t, w.poll(t))
	require.Len(t, w.emitter.announced, 2)
	require.Contains(t, w.emitter.announced[1], `"AO"`)
}

func TestCollector_AListThatIsRefusedIsAnError(t *testing.T) {
	for _, window := range []time.Duration{day, 27 * day} {
		w := newWorld(t,
			fall{country: "PY", begins: 5 * time.Hour, lowest: 180})
		w.broken = "list of " + window.String()
		require.Contains(t, w.poll(t), "ioda events: client error 404")
		require.Empty(t, w.outages(t))
	}
}

func TestCollector_ASignalThatStandsStillIsAnError(t *testing.T) {
	w := newWorld(t, fall{country: "PY", begins: 5 * time.Hour, lowest: 180})
	for _, age := range []time.Duration{150 * time.Minute, 100 * time.Hour} {
		w.lags[pings] = age
		require.Equal(t,
			"ioda ping-slash24 of US: no reading in the last 2h0m0s", w.poll(t))
	}
	require.Empty(t, w.outages(t))
	require.Equal(t, []string{reference, reference}, w.countriesAsked())

	w.lags[pings] = 100 * time.Minute
	require.Empty(t, w.poll(t))
	require.Len(t, w.outages(t), 1)

	w.silent = "PY " + pings
	require.Contains(t, w.poll(t), "ioda ping-slash24 of PY: no reading")
}

func TestCollector_ACountryWithoutAnAnswerHoldsUpNoOther(t *testing.T) {
	t.Parallel()
	syria := func(begins, ends time.Duration) fall {
		return between("SY", begins, ends, 300)
	}
	for name, tc := range map[string]struct {
		unread fall
		fails  bool
	}{
		"offline":          {syria(6*time.Hour, 0), true},
		"back for an hour": {syria(6*time.Hour, time.Hour), true},
		"back for 20 days": {syria(21*day, 20*day), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, tc.unread,
				between("IQ", 9*time.Hour, 8*time.Hour, 360),
				between("VI", 9*time.Hour, 8*time.Hour, 360))
			w.broken = "SY " + pings
			asked := [][]string{}
			failures := w.polls(t, 2, func() {
				asked = append(asked, w.countriesAsked())
			})
			for _, failure := range failures {
				require.Equal(t, tc.fails, strings.Contains(failure, "SY"))
				require.Equal(t, tc.fails, failure != "")
			}
			require.Equal(t, [][]string{
				{reference, "IQ", "SY", "VI"}, {reference, "SY"},
			}, asked)
			require.ElementsMatch(t, []string{
				"IQ 9h0m0s-8h0m0s 64%", "VI 9h0m0s-8h0m0s 64%",
			}, w.outages(t))
			require.Len(t, w.emitter.announced, 2)
		})
	}
}

func TestCollector_AnActiveOutageWithoutAnAnswerIsAnError(t *testing.T) {
	w := newWorld(t)
	w.storeAsActive(t, "IR", 20*day)
	w.broken = "IR " + pings
	require.Contains(t, w.poll(t), "ioda ping-slash24 of IR")
}

func TestCollector_ReadsASignalAgainIfItsOutageWasNotStored(t *testing.T) {
	t.Parallel()
	w := newWorld(t, between("IQ", 9*time.Hour, 8*time.Hour, 360))
	_, err := w.db.Exec(`
		ALTER TABLE outage_events ADD CONSTRAINT refused CHECK (false)`)
	require.NoError(t, err)
	failures := w.polls(t, 2, func() {
		_, err = w.db.Exec(`
			ALTER TABLE outage_events DROP CONSTRAINT IF EXISTS refused`)
	})
	require.NoError(t, err)
	require.Contains(t, failures[0], "refused")
	require.Empty(t, failures[1])
	require.Equal(t, []string{"IQ 9h0m0s-8h0m0s 64%"}, w.outages(t))
}
