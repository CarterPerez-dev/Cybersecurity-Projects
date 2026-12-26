// ©AngelaMos | 2026
// collector_test.go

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
}

func (f *fakeFetcher) FetchPlasma(
	_ context.Context,
) ([]swpc.PlasmaTick, error) {
	return f.plasma, f.err
}

func (f *fakeFetcher) FetchMag(
	_ context.Context,
) ([]swpc.MagTick, error) {
	return f.mag, f.err
}

func (f *fakeFetcher) FetchKp(
	_ context.Context,
) ([]swpc.KpTick, error) {
	return f.kp, f.err
}

func (f *fakeFetcher) FetchXray(_ context.Context) ([]swpc.XrayTick, error) {
	return f.xray, f.err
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

// collect has to run in a synctest bubble, where waiting takes no time.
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
		emt, st := collect(t, &fakeFetcher{}, 10*time.Minute+time.Second)

		const fastPolls, slowPolls = 11, 1
		require.Len(t, emt.events, fastPolls+slowPolls)
		for _, ev := range emt.events {
			require.Equal(t, events.TopicSpaceWeather, ev.Topic)
		}
		require.Equal(t,
			recordingState{successes: fastPolls, events: fastPolls}, *st)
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
	srv := newFakeServer(t, "xrays-1-day", "xray.json")
	client := swpc.NewClient(swpc.ClientConfig{BaseURL: srv.URL})
	rows, err := client.FetchXray(t.Context())
	require.NoError(t, err)
	require.Equal(t, otherChannel, rows[len(rows)-1].Energy)

	synctest.Test(t, func(t *testing.T) {
		age := time.Since(rows[len(rows)-1].TimeTag)
		for i := range rows {
			rows[i].TimeTag = rows[i].TimeTag.Add(age)
		}
		emt, _ := collect(t, &fakeFetcher{xray: rows}, time.Second)

		payload := emt.lastPayload(t)
		require.Equal(t, "B9.2", payload["xray_class"])
		require.InDelta(t, 9.19e-7, payload["xray_flux"], 1e-9)
	})
}

func TestCollector_LeavesOutReadingsThatAreTooOld(t *testing.T) {
	all := []string{
		"bz_gsm", "density", "kp", "speed_kms", "xray_class", "xray_flux",
	}
	without := func(missing ...string) []string {
		return slices.DeleteFunc(slices.Clone(all), func(name string) bool {
			return slices.Contains(missing, name)
		})
	}
	const current, currentKp = 20 * time.Minute, 9 * time.Hour
	for name, tc := range map[string]struct {
		plasma, mag, xray, kp time.Duration
		want                  []string
	}{
		"nothing": {current, current, current, currentKp, all},
		"solar wind": {
			time.Hour, current, current, currentKp,
			without("speed_kms", "density"),
		},
		"magnetic field": {
			current, time.Hour, current, currentKp, without("bz_gsm"),
		},
		"X-rays": {
			current, current, time.Hour, currentKp,
			without("xray_flux", "xray_class"),
		},
		"Kp": {current, current, current, 11 * time.Hour, without("kp")},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ago := func(age time.Duration) time.Time {
					return time.Now().UTC().Add(-age)
				}
				emt, _ := collect(t, &fakeFetcher{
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

				payload := emt.lastPayload(t)
				delete(payload, "ts")
				require.Equal(t, tc.want, slices.Sorted(maps.Keys(payload)))
			})
		})
	}
}

func TestCollector_AFailedFeedLeavesTheOthersRunning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		emt, st := collect(t, withoutXrays{&fakeFetcher{
			plasma: []swpc.PlasmaTick{{TimeTag: time.Now(), Speed: "450"}},
		}}, time.Second)

		const fastPolls, slowPolls = 1, 1
		require.Len(t, emt.events, fastPolls+slowPolls)
		require.InDelta(t, 450.0, emt.lastPayload(t)["speed_kms"], 0)
		require.Equal(t, recordingState{failures: 1}, *st)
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
