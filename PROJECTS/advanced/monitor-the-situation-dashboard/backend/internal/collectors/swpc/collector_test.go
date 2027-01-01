/*
©AngelaMos | 2026
collector_test.go

Tests for the collector, with feeds that work, stand still or fail

The collector runs in a synctest bubble, which has a clock of its own, so ten
hours of polls take no time. The feeds are fakes, except for a recorded file
with X-rays.

Tests:
  Every poll sends one event with the last reading of each feed
  The class of a flare comes from the right channel of the X-rays, goes from B to
    X, and is cut off after the first decimal
  A reading that is too old fails the poll and disappears from the event
  A Kp that is missing or too old is asked for again every minute
  A feed that fails, or that has no reading, does not stop the others
  Nothing is sent before there is a first reading

Connects to:
  collector.go - the code under test
  client_test.go - has answering() and recorded()
*/

package swpc_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/swpc"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	flareChannel = "0.1-0.8nm"
	otherChannel = "0.05-0.4nm"
)

var errUpstream = errors.New("upstream 503")

type fakeFetcher struct {
	plasma []swpc.PlasmaTick
	mag    []swpc.MagTick
	kp     []swpc.KpTick
	xray   []swpc.XrayTick
	err    error
	works  time.Duration
}

func (f *fakeFetcher) failure() error {
	if len(f.kp) > 0 && time.Since(f.kp[0].TimeTag) < f.works {
		return nil
	}
	return f.err
}

func (f *fakeFetcher) FetchPlasma(
	_ context.Context,
) ([]swpc.PlasmaTick, error) {
	return f.plasma, f.failure()
}

func (f *fakeFetcher) FetchMag(
	_ context.Context,
) ([]swpc.MagTick, error) {
	return f.mag, f.failure()
}

func (f *fakeFetcher) FetchKp(
	_ context.Context,
) ([]swpc.KpTick, error) {
	return f.kp, f.failure()
}

func (f *fakeFetcher) FetchXray(_ context.Context) ([]swpc.XrayTick, error) {
	return f.xray, f.failure()
}

func everyFeed() *fakeFetcher {
	now := time.Now()
	return &fakeFetcher{
		plasma: []swpc.PlasmaTick{{TimeTag: now, Speed: "450"}},
		mag:    []swpc.MagTick{{TimeTag: now, BzGSM: "-3.2"}},
		kp:     []swpc.KpTick{{TimeTag: now, Kp: 6}},
		xray: []swpc.XrayTick{
			{TimeTag: now, Flux: 1e-7, Energy: flareChannel},
		},
	}
}

type noaa struct{}

func (noaa) FetchPlasma(context.Context) ([]swpc.PlasmaTick, error) {
	return everyFeed().plasma, nil
}

func (noaa) FetchMag(context.Context) ([]swpc.MagTick, error) {
	return everyFeed().mag, nil
}

func (noaa) FetchKp(context.Context) ([]swpc.KpTick, error) {
	return everyFeed().kp, nil
}

func (noaa) FetchXray(context.Context) ([]swpc.XrayTick, error) {
	return everyFeed().xray, nil
}

type withoutXrays struct{ *fakeFetcher }

func (withoutXrays) FetchXray(_ context.Context) ([]swpc.XrayTick, error) {
	return nil, errUpstream
}

type fakeEmitter struct {
	events []events.Event
}

func (e *fakeEmitter) Emit(ev events.Event) {
	e.events = append(e.events, ev)
}

func (e *fakeEmitter) lastPayload(t *testing.T) map[string]any {
	t.Helper()
	require.NotEmpty(t, e.events)
	raw, ok := e.events[len(e.events)-1].Payload.(json.RawMessage)
	require.True(t, ok, "expected payload to be json.RawMessage")
	var payload map[string]any
	require.NoError(t, json.Unmarshal(raw, &payload))
	return payload
}

func (e *fakeEmitter) lastReadings(t *testing.T) []string {
	t.Helper()
	payload := e.lastPayload(t)
	delete(payload, "ts")
	return slices.Sorted(maps.Keys(payload))
}

type recordingState struct {
	successes int
	failures  int
	events    int64
}

func (s *recordingState) RecordSuccess(_ context.Context, _ string, n int64) {
	s.successes++
	s.events += n
}

func (s *recordingState) RecordError(_ context.Context, _, _ string) {
	s.failures++
}

func collect(
	t *testing.T,
	fetcher swpc.Fetcher,
	d time.Duration,
) (*fakeEmitter, *recordingState) {
	t.Helper()
	emt, st := &fakeEmitter{}, &recordingState{}
	ctx, cancel := context.WithTimeout(t.Context(), d)
	defer cancel()
	err := swpc.NewCollector(swpc.CollectorConfig{
		Fetcher: fetcher,
		Emitter: emt,
		State:   st,
	}).Run(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	return emt, st
}

func TestCollector_EmitsOneEventPerPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		emt, st := collect(t, everyFeed(), 10*time.Minute+time.Second)

		const polls = 11
		require.Len(t, emt.events, polls)
		for _, ev := range emt.events {
			require.Equal(t, events.TopicSpaceWeather, ev.Topic)
		}
		require.Equal(t, recordingState{successes: polls, events: polls}, *st)
	})
}

func TestCollector_EmitsRichPayloadWithLatestReadings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now().UTC()
		before := now.Add(-2 * time.Minute)
		emt, _ := collect(t, &fakeFetcher{
			plasma: []swpc.PlasmaTick{
				{TimeTag: before, Density: "1.0", Speed: "300"},
				{TimeTag: now, Density: "5.42", Speed: "487"},
			},
			mag: []swpc.MagTick{
				{TimeTag: before, BzGSM: "1.5"},
				{TimeTag: now, BzGSM: "-3.21"},
			},
			xray: []swpc.XrayTick{
				{TimeTag: before, Flux: 1e-7, Energy: flareChannel},
				{TimeTag: now, Flux: 2.5e-5, Energy: flareChannel},
				{TimeTag: now, Flux: 3e-7, Energy: otherChannel},
			},
			kp: []swpc.KpTick{{TimeTag: now, Kp: 4.0}},
		}, time.Second)

		payload := emt.lastPayload(t)
		delete(payload, "ts")
		require.Equal(t, map[string]any{
			"speed_kms":  487.0,
			"density":    5.42,
			"bz_gsm":     -3.21,
			"xray_flux":  2.5e-5,
			"xray_class": "M2.5",
			"kp":         4.0,
		}, payload)
	})
}

func TestCollector_ClassifiesAFlareInTheFileOfNOAA(t *testing.T) {
	rows, err := answering(t, routeXray, recorded(t, "xray.json")).
		FetchXray(t.Context())
	require.NoError(t, err)
	require.Equal(t, otherChannel, rows[len(rows)-1].Energy)

	synctest.Test(t, func(t *testing.T) {
		age := time.Since(rows[len(rows)-1].TimeTag)
		for i := range rows {
			rows[i].TimeTag = rows[i].TimeTag.Add(age)
		}
		emt, _ := collect(t, &fakeFetcher{xray: rows}, time.Second)

		payload := emt.lastPayload(t)
		require.Equal(t, "B6.0", payload["xray_class"])
		require.InDelta(t, 6.0e-7, payload["xray_flux"], 1e-9)
	})
}

func TestCollector_NamesTheClassOfEveryFlare(t *testing.T) {
	const (
		limitAs32BitFloat = float32(1e-4)
		flareAs32BitFloat = float32(4.2e-5)
		justBelowALimit   = 9.99923940980807e-07
	)
	for flux, class := range map[float64]any{
		1.29e-3: "X12.9", 1.2e-3: "X12.0", 1e-4: "X1.0",
		9.99e-5: "M9.9", 9.9e-5: "M9.9", 4.19e-5: "M4.1", 1e-5: "M1.0",
		9.99e-6: "C9.9", 9.9e-6: "C9.9", 1e-6: "C1.0",
		9.9e-7: "B9.9", 1e-7: "B1.0",
		9.9e-8:                     nil,
		justBelowALimit:            "B9.9",
		float64(limitAs32BitFloat): "X1.0",
		float64(flareAs32BitFloat): "M4.2",
	} {
		synctest.Test(t, func(t *testing.T) {
			emt, _ := collect(t, &fakeFetcher{xray: []swpc.XrayTick{
				{TimeTag: time.Now(), Flux: flux, Energy: flareChannel},
			}}, time.Second)
			payload := emt.lastPayload(t)
			require.Equal(t, class, payload["xray_class"], "%g", flux)
		})
	}
}

func TestCollector_LeavesOutReadingsThatAreTooOldAndReportsThem(t *testing.T) {
	all := []string{
		"bz_gsm", "density", "kp", "speed_kms", "xray_class", "xray_flux",
	}
	without := func(missing ...string) []string {
		return slices.DeleteFunc(slices.Clone(all), func(name string) bool {
			return slices.Contains(missing, name)
		})
	}
	const current, currentKp = 20 * time.Minute, 6*time.Hour + 30*time.Minute
	isOld, isCurrent := recordingState{failures: 1},
		recordingState{successes: 1, events: 1}
	for name, tc := range map[string]struct {
		plasma, mag, xray, kp time.Duration
		want                  []string
		state                 recordingState
	}{
		"nothing": {current, current, current, currentKp, all, isCurrent},
		"solar wind": {
			time.Hour, current, current, currentKp,
			without("speed_kms", "density"), isOld,
		},
		"magnetic field": {
			current, time.Hour, current, currentKp, without("bz_gsm"), isOld,
		},
		"X-rays": {
			current, current, time.Hour, currentKp,
			without("xray_flux", "xray_class"), isOld,
		},
		"Kp": {
			current, current, current, 11 * time.Hour, without("kp"), isOld,
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ago := func(age time.Duration) time.Time {
					return time.Now().UTC().Add(-age)
				}
				emt, st := collect(t, &fakeFetcher{
					plasma: []swpc.PlasmaTick{{
						TimeTag: ago(tc.plasma), Speed: "812", Density: "9",
					}},
					mag: []swpc.MagTick{{
						TimeTag: ago(tc.mag), BzGSM: "-3.2",
					}},
					xray: []swpc.XrayTick{{
						TimeTag: ago(tc.xray),
						Flux:    2.5e-5,
						Energy:  flareChannel,
					}},
					kp: []swpc.KpTick{{TimeTag: ago(tc.kp), Kp: 4}},
				}, time.Second)

				require.Equal(t, tc.want, emt.lastReadings(t))
				require.Equal(t, tc.state, *st)
			})
		})
	}
}

func TestCollector_FeedsThatStandStillFailAndDisappearFromThePage(
	t *testing.T,
) {
	const polls, fastFeeds = 90, 3
	for name, tc := range map[string]struct {
		works     time.Duration
		successes int
	}{
		"the same answer again and again": {24 * time.Hour, 31},
		"no answer any more":              {time.Minute, 1},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				feeds := everyFeed()
				feeds.err, feeds.works = errUpstream, tc.works
				emt, st := collect(t, feeds, polls*time.Minute-time.Second)

				require.Len(t, emt.events, polls)
				require.Equal(t, []string{"kp"}, emt.lastReadings(t))
				require.Equal(t, tc.successes, st.successes)
				require.Equal(t,
					(polls-tc.successes)*fastFeeds, st.failures)
			})
		})
	}
}

type frozenKp struct {
	noaa
	kp       []swpc.KpTick
	frozen   time.Duration
	requests int
}

func (f *frozenKp) FetchKp(ctx context.Context) ([]swpc.KpTick, error) {
	f.requests++
	if time.Since(f.kp[0].TimeTag) < f.frozen {
		return f.kp, nil
	}
	return f.noaa.FetchKp(ctx)
}

func TestCollector_AKpThatStandsStillFailsUntilItMoves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const minutesLate, hours = 5, 10
		feeds := &frozenKp{
			kp:     everyFeed().kp,
			frozen: 9*time.Hour + minutesLate*time.Minute,
		}
		_, st := collect(t, feeds, hours*time.Hour+time.Second)

		require.InDelta(t, minutesLate, st.failures, 1)
		require.Equal(t, hours*60+1-st.failures, st.successes)
		const atStart, afterThreeAndSixHours, whenItMoves = 1, 2, 1
		require.Equal(t,
			atStart+afterThreeAndSixHours+st.failures+whenItMoves,
			feeds.requests)
	})
}

func TestCollector_AFailedFeedLeavesTheOthersRunning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		emt, st := collect(t, withoutXrays{everyFeed()}, time.Second)

		require.Len(t, emt.events, 1)
		require.InDelta(t, 450.0, emt.lastPayload(t)["speed_kms"], 0)
		require.Equal(t, recordingState{failures: 1}, *st)
	})
}

func TestCollector_AnAnswerWithoutAReadingIsAFailure(t *testing.T) {
	for name, remove := range map[string]func(*fakeFetcher){
		"no solar wind":     func(f *fakeFetcher) { f.plasma = nil },
		"no magnetic field": func(f *fakeFetcher) { f.mag = nil },
		"X-rays of the other channel": func(f *fakeFetcher) {
			f.xray[0].Energy = otherChannel
		},
		"X-rays without a flux": func(f *fakeFetcher) { f.xray[0].Flux = 0 },
		"no Kp":                 func(f *fakeFetcher) { f.kp = nil },
		"Kp without a time": func(f *fakeFetcher) {
			f.kp[0].TimeTag = time.Time{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fetcher := everyFeed()
				remove(fetcher)
				emt, st := collect(t, fetcher, time.Second)
				require.NotEmpty(t, emt.events)
				require.Zero(t, st.successes)
				require.Positive(t, st.failures)
			})
		})
	}
}

type kpOutage struct {
	noaa
	failures int
	requests int
}

func (f *kpOutage) FetchKp(ctx context.Context) ([]swpc.KpTick, error) {
	f.requests++
	if f.requests <= f.failures {
		return nil, errUpstream
	}
	return f.noaa.FetchKp(ctx)
}

func TestCollector_AFailedKpFeedIsAskedAgainAndCountsAsAFailure(
	t *testing.T,
) {
	synctest.Test(t, func(t *testing.T) {
		const failures, hours = 5, 5
		feeds := &kpOutage{failures: failures}
		emt, st := collect(t, feeds, hours*time.Hour+time.Second)

		require.InDelta(t, 6.0, emt.lastPayload(t)["kp"], 0)
		require.Equal(t, failures, st.failures)
		require.Equal(t, hours*60+1-failures, st.successes)
		const firstAnswer, threeHoursLater = 1, 1
		require.Equal(t, failures+firstAnswer+threeHoursLater, feeds.requests)
	})
}

func TestCollector_EmitsNothingWhileEveryFeedFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		emt, st := collect(t, &fakeFetcher{err: errUpstream}, time.Second)

		const feeds = 4
		require.Empty(t, emt.events)
		require.Equal(t, recordingState{failures: feeds}, *st)
	})
}
