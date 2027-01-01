/*
©AngelaMos | 2026
stages_test.go

Tests for the order in which the backend stops, and for the time that it has

Those of serveUntilStopped run in a synctest bubble, so the delays of a shutdown
take no time. The one of the pipeline has a SilentRedis that answers a SET. The
one of run has a Postgres and a Redis in containers, and a Slack that answers
late. For the one with two signals, the test starts itself as another process.

Tests:
  What the collectors send at the very end still reaches everybody
  newPipeline brings it to Redis and to somebody who has an alert rule
  run waits for an alert that is on its way longer than for the load balancer
  A second signal ends the process, whatever it is still doing
  An error of a goroutine or of the server stops the rest, and is returned
  A goroutine that does not end holds up the shutdown only until its limit
  Docker waits longer than that limit before it kills the container

Connects to:
  stages.go, main.go - the code under test
  bus.go, persister.go, dispatcher.go - take the events to the others
  main_test.go, feeds_test.go - have startServer(), detour and alertAbout()
  silent_redis.go - shows what the snapshot has written
  compose.yml, config.yaml - have the two times that have to fit together
*/

package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/alerts"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/bus"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/snapshot"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const (
	uptime        = time.Hour
	shutdownLimit = 20 * time.Second
)

type fakeServer struct {
	fails   error
	stopped chan struct{}
}

func (s *fakeServer) Start() error {
	if s.fails != nil {
		time.Sleep(uptime)
		return s.fails
	}
	<-s.stopped
	return nil
}

func (s *fakeServer) Shutdown(_ context.Context, delay time.Duration) error {
	time.Sleep(delay)
	close(s.stopped)
	return nil
}

func untilTold(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

type savedEvents int

func (n *savedEvents) Save(events.Topic, []byte) { *n++ }

func TestServeUntilStopped_LosesNothingThatIsOnItsWay(t *testing.T) {
	const lastPoll = 100
	synctest.Test(t, func(t *testing.T) {
		var saved savedEvents
		eventBus := bus.New(bus.Config{Persister: &saved})
		subscriber, evaluated := eventBus.Subscribe(), 0
		collectors := newStage("collectors")
		distribution := newStage("event bus")
		consumers := newStage("alerts")
		collectors.run(func(ctx context.Context) error {
			<-ctx.Done()
			for range lastPoll {
				eventBus.Emit(events.Event{Topic: events.TopicHeartbeat})
			}
			return ctx.Err()
		})
		distribution.run(eventBus.Run)
		consumers.run(func(context.Context) error {
			for range subscriber {
				evaluated++
			}
			return nil
		})

		signalled, cancel := context.WithTimeout(t.Context(), uptime)
		defer cancel()
		started := time.Now()
		require.NoError(t, serveUntilStopped(signalled,
			&fakeServer{stopped: make(chan struct{})}, shutdownLimit,
			collectors, distribution, consumers))
		require.Equal(t, uptime+drainDelay, time.Since(started))
		require.Equal(t, lastPoll, evaluated)
		require.EqualValues(t, lastPoll, saved)
	})
}

type serverWithoutVisitors struct{ fakeServer }

func (s *serverWithoutVisitors) Shutdown(
	ctx context.Context,
	_ time.Duration,
) error {
	return s.fakeServer.Shutdown(ctx, 0)
}

type inbox struct {
	alerts.Repository
	mu       sync.Mutex
	messages []string
}

func (*inbox) ListAll(context.Context) ([]alerts.Rule, error) {
	return []alerts.Rule{{Topic: string(events.TopicHeartbeat)}}, nil
}

func (*inbox) RecordFire(context.Context, alerts.HistoryRow) error {
	return nil
}

func (*inbox) LoadChannels(
	context.Context,
	string,
) ([]alerts.Channel, error) {
	return []alerts.Channel{{}}, nil
}

func (i *inbox) SendAlert(
	_ context.Context,
	_ alerts.Channel,
	message string,
) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.messages = append(i.messages, message)
	return nil
}

func (i *inbox) received() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return strings.Join(i.messages, "\n")
}

type slowBrowsers struct{}

func (slowBrowsers) Broadcast(string, []byte) { time.Sleep(time.Millisecond) }

func TestPipeline_BringsTheLastEventsToTheSnapshotAndTheAlerts(t *testing.T) {
	const (
		untilTheOthersWouldHaveStopped = 100 * time.Millisecond
		lastPoll                       = 200
	)
	server := testdb.NewSilentRedis(t, map[string]string{"SET": "+OK"})
	redis, err := core.NewRedis(t.Context(),
		config.RedisConfig{URL: server.URL})
	require.NoError(t, err)
	defer redis.Close()
	persister := snapshot.NewPersister(snapshot.NewStore(redis.Client), nil)
	eventBus := bus.New(bus.Config{
		Persister: persister, Broadcaster: slowBrowsers{},
	})
	channel := &inbox{}
	background := newPipeline(eventBus, persister,
		alerts.NewEngine(alerts.EngineConfig{
			Repo: channel, Notifier: channel, Loader: channel,
			Cooldowns: alerts.NewRedisCooldown(redis.Client),
		}))

	sent := 0
	send := func() {
		sent++
		eventBus.Emit(events.Event{
			Topic:   events.TopicHeartbeat,
			Payload: map[string]int{"number": sent},
		})
	}
	background.collectors.run(func(ctx context.Context) error {
		send()
		<-ctx.Done()
		time.Sleep(untilTheOthersWouldHaveStopped)
		for range lastPoll {
			send()
		}
		return ctx.Err()
	})
	require.Eventually(t, func() bool { return channel.received() != "" },
		20*time.Second, 5*time.Millisecond)

	signalled, signal := context.WithCancel(t.Context())
	signal()
	started := time.Now()
	require.NoError(t, serveUntilStopped(signalled,
		&serverWithoutVisitors{fakeServer{stopped: make(chan struct{})}},
		shutdownLimit, background.inOrder()...))
	require.Less(t, time.Since(started), shutdownLimit)
	require.Contains(t, server.Received(), []string{
		"set", "state:heartbeat", fmt.Sprintf(`{"number":%d}`, sent),
	})
	require.Contains(t, channel.received(),
		fmt.Sprintf("\"number\": %d\n", sent))
}

func TestRun_FinishesAnAlertThatTakesLongerThanTheDrainDelay(t *testing.T) {
	databaseURL := setEnvironment(t)
	t.Setenv("NOTIFICATION_ENCRYPTION_KEY",
		base64.StdEncoding.EncodeToString(make([]byte, 32)))
	asked, answer := make(chan struct{}, 1), make(chan struct{})
	slack := httptest.NewServer(http.HandlerFunc(
		func(http.ResponseWriter, *http.Request) {
			select {
			case asked <- struct{}{}:
			default:
			}
			<-answer
		}))
	defer slack.Close()
	answerAll := sync.OnceFunc(func() { close(answer) })
	defer answerAll()
	usual := http.DefaultTransport
	http.DefaultTransport = detour{usual, slack.Listener.Addr().String()}
	defer func() { http.DefaultTransport = usual }()

	var servers errgroup.Group
	alertAbout(t,
		startServer(t, &servers, noCollectors), events.TopicHeartbeat)
	startServer(t, &servers, noCollectors)
	require.Eventually(t, func() bool { return len(asked) > 0 },
		20*time.Second, 20*time.Millisecond)
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	time.AfterFunc(drainDelay+2*time.Second, answerAll)
	require.NoError(t, servers.Wait())

	var delivered int
	require.NoError(t, testdb.Connect(t, databaseURL).Get(&delivered, `
		SELECT count(*) FROM alert_history WHERE cardinality(delivered_to) = 1`))
	require.Positive(t, delivered)
}

func TestUntilSignalled_ASecondSignalEndsTheProcessAtOnce(t *testing.T) {
	const isChild = "TEST_WAITS_FOR_SIGNALS"
	if os.Getenv(isChild) != "" {
		signalled, stop := untilSignalled()
		defer stop()
		fmt.Println("waiting")
		<-signalled.Done()
		fmt.Println("stopping")
		time.Sleep(uptime)
		return
	}

	//nolint:gosec // the test starts itself
	child := exec.CommandContext(t.Context(), os.Args[0],
		"-test.run=^"+t.Name()+"$")
	child.Env = append(os.Environ(), isChild+"=1")
	output, err := child.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, child.Start())
	said := bufio.NewScanner(output)
	for _, line := range []string{"waiting", "stopping"} {
		require.True(t, said.Scan())
		require.Equal(t, line, said.Text())
		require.NoError(t, child.Process.Signal(syscall.SIGTERM))
	}

	ended := make(chan error, 1)
	go func() { ended <- child.Wait() }()
	require.Eventually(t, func() bool {
		_ = child.Process.Signal(syscall.SIGTERM)
		return len(ended) == 1
	}, 20*time.Second, 20*time.Millisecond)
	require.EqualError(t, <-ended, "signal: terminated")
}

func TestServeUntilStopped_EndsWithTheErrorThatStoppedIt(t *testing.T) {
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		server, collector error
		reason            string
	}{
		"the server fails":  {server: broken, reason: "broken"},
		"a collector fails": {collector: broken, reason: "collectors: broken"},
		"a signal comes":    {},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				collectors := newStage("collectors")
				consumers := newStage("snapshot")
				collectors.run(untilTold)
				consumers.run(untilTold)
				if tc.collector != nil {
					collectors.run(func(context.Context) error {
						time.Sleep(uptime)
						return tc.collector
					})
				}
				signalled, cancel := context.WithTimeout(t.Context(), 2*uptime)
				defer cancel()
				err := serveUntilStopped(signalled, &fakeServer{
					fails: tc.server, stopped: make(chan struct{}),
				}, shutdownLimit, collectors, consumers)
				if tc.reason == "" {
					require.NoError(t, err)
					require.Error(t, signalled.Err())
					return
				}
				require.EqualError(t, err, tc.reason)
				require.ErrorIs(t, err, broken)
				require.NoError(t, signalled.Err())
				require.Error(t, consumers.ctx.Err())
			})
		})
	}
}

func TestServeUntilStopped_WaitsForNobodyLongerThanItsLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		stuck, last := newStage("stuck"), newStage("last")
		stuck.run(func(context.Context) error {
			<-release
			return nil
		})
		last.run(untilTold)

		signalled, signal := context.WithCancel(t.Context())
		signal()
		started := time.Now()
		require.NoError(t, serveUntilStopped(signalled,
			&fakeServer{stopped: make(chan struct{})}, shutdownLimit,
			stuck, last))
		require.Equal(t, shutdownLimit, time.Since(started))
		require.Error(t, last.ctx.Err())
	})
}

func TestComposeFile_LetsTheBackendStopBeforeDockerKillsIt(t *testing.T) {
	stack := koanf.New(".")
	require.NoError(t, stack.Load(
		file.Provider("../../../compose.yml"), yaml.Parser()))
	server, err := config.LoadServer("../../config.yaml")
	require.NoError(t, err)
	require.Greater(t,
		stack.Duration("services.backend.stop_grace_period"),
		drainDelay+server.ShutdownTimeout)
}
