/*
©AngelaMos | 2026
service_test.go

Tests for the notification service, with senders that only pretend to send

gatedSender blocks on the alerts of chosen tokens until the test releases them,
as a receiver that hangs would. The tests about time use the fake clock of
testing/synctest.

Tests:
  An alert goes to the sender of its channel and ends as sent or failed
  Notify never waits, not even when both queues are full
  A slow sender is cut off
  A token whose receiver hangs does not stop the alerts of another
  A full queue drops an alert of the token with the most waiting
  An alert that is lost is reported to OnFailure
  Shutdown sends what is queued, and what is left when its time is up fails
  Shutdown ends also if the database hangs

Connects to:
  service.go, queue.go - the code under test
  secrets_test.go - uses sampleInfo() and sampleEvent() as well
*/

package notify_test

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/notify"
)

const sendTimeout = 2 * time.Second

type fakeSender struct {
	channel    string
	calls      atomic.Int32
	returnErr  error
	lastInfo   atomic.Value
	delay      time.Duration
	respectCtx bool
}

func (f *fakeSender) Channel() string { return f.channel }

func (f *fakeSender) Send(
	ctx context.Context,
	info event.NotifyInfo,
	_ *event.Event,
) error {
	f.calls.Add(1)
	f.lastInfo.Store(info)
	if f.delay > 0 {
		if f.respectCtx {
			select {
			case <-time.After(f.delay):
			case <-ctx.Done():
				return ctx.Err()
			}
		} else {
			time.Sleep(f.delay)
		}
	}
	return f.returnErr
}

type fakeStatusWriter struct {
	takes   time.Duration
	mu      sync.Mutex
	updates []statusUpdate
	err     error
}

type statusUpdate struct {
	eventID int64
	status  event.NotifyStatus
	sentAt  *time.Time
}

func (f *fakeStatusWriter) UpdateNotifyStatus(
	ctx context.Context,
	evt *event.Event,
	status event.NotifyStatus,
	sentAt *time.Time,
) error {
	select {
	case <-time.After(f.takes):
	case <-ctx.Done():
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(
		f.updates,
		statusUpdate{eventID: evt.ID, status: status, sentAt: sentAt},
	)
	return f.err
}

func (f *fakeStatusWriter) snapshot() []statusUpdate {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]statusUpdate, len(f.updates))
	copy(out, f.updates)
	return out
}

func (f *fakeStatusWriter) statusOf(id int64) event.NotifyStatus {
	for _, u := range f.snapshot() {
		if u.eventID == id {
			return u.status
		}
	}
	return ""
}

type gatedSender struct {
	blocked map[string]bool
	release chan struct{}
}

func newGatedSender(blockedTokens ...string) *gatedSender {
	s := &gatedSender{
		blocked: make(map[string]bool, len(blockedTokens)),
		release: make(chan struct{}),
	}
	for _, id := range blockedTokens {
		s.blocked[id] = true
	}
	return s
}

func (s *gatedSender) Channel() string { return "webhook" }

func (s *gatedSender) Send(
	_ context.Context,
	info event.NotifyInfo,
	_ *event.Event,
) error {
	if s.blocked[info.TokenID] {
		<-s.release
	}
	return nil
}

func infoFor(tokenID string) event.NotifyInfo {
	info := sampleInfo("webhook")
	info.TokenID = tokenID
	return info
}

const notStored = 0

func sampleEvent(id int64) *event.Event {
	evt := &event.Event{
		ID:          id,
		TokenID:     "tokfoo000001",
		TriggeredAt: time.Now().UTC(),
		SourceIP:    "203.0.113.1",
	}
	if id != notStored {
		evt.HitID = "hit " + strconv.FormatInt(id, 10)
	}
	return evt
}

func sampleInfo(channel string) event.NotifyInfo {
	return event.NotifyInfo{
		TokenID:      "tokfoo000001",
		ViewID:       "abcd",
		Type:         "webbug",
		Memo:         "test",
		AlertChannel: channel,
		TelegramBot:  "bot",
		TelegramChat: "chat",
		WebhookURL:   "https://example.com/h",
	}
}

func newService(
	t *testing.T,
	status notify.StatusWriter,
	senders ...notify.Sender,
) *notify.Service {
	t.Helper()
	svc := notify.NewService(status,
		notify.WithLogger(slog.New(slog.NewTextHandler(testWriter{t}, nil))),
		notify.WithSendTimeout(sendTimeout),
	)
	svc.Register(senders...)
	return svc
}

func newSmallService(
	t *testing.T,
	workers, queueSize int,
	status notify.StatusWriter,
	sender notify.Sender,
) *notify.Service {
	t.Helper()
	svc := notify.NewService(status,
		notify.WithLogger(slog.New(slog.NewTextHandler(testWriter{t}, nil))),
		notify.WithMaxConcurrent(workers),
		notify.WithQueueSize(queueSize),
	)
	svc.Register(sender)
	return svc
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(
	p []byte,
) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}

func TestService_RoutesByChannel(t *testing.T) {
	t.Parallel()
	tg := &fakeSender{channel: "telegram"}
	wh := &fakeSender{channel: "webhook"}
	status := &fakeStatusWriter{}
	svc := newService(t, status, tg, wh)

	svc.Notify(sampleInfo("telegram"), sampleEvent(1))
	svc.Notify(sampleInfo("webhook"), sampleEvent(2))
	svc.Wait()

	require.Equal(t, int32(1), tg.calls.Load())
	require.Equal(t, int32(1), wh.calls.Load())
}

func TestService_MarksSentOnSuccess(t *testing.T) {
	t.Parallel()
	tg := &fakeSender{channel: "telegram"}
	status := &fakeStatusWriter{}
	svc := newService(t, status, tg)

	svc.Notify(sampleInfo("telegram"), sampleEvent(1))
	svc.Wait()

	updates := status.snapshot()
	require.Len(t, updates, 1)
	require.Equal(t, int64(1), updates[0].eventID)
	require.Equal(t, event.NotifySent, updates[0].status)
	require.NotNil(t, updates[0].sentAt)
}

func TestService_MarksFailedOnSenderError(t *testing.T) {
	t.Parallel()
	tg := &fakeSender{channel: "telegram", returnErr: errors.New("api blew up")}
	status := &fakeStatusWriter{}
	svc := newService(t, status, tg)

	svc.Notify(sampleInfo("telegram"), sampleEvent(7))
	svc.Wait()

	updates := status.snapshot()
	require.Len(t, updates, 1)
	require.Equal(t, int64(7), updates[0].eventID)
	require.Equal(t, event.NotifyFailed, updates[0].status)
	require.Nil(t, updates[0].sentAt)
}

func TestService_MarksFailedWhenChannelUnknown(t *testing.T) {
	t.Parallel()
	tg := &fakeSender{channel: "telegram"}
	status := &fakeStatusWriter{}
	svc := newService(t, status, tg)

	svc.Notify(sampleInfo("smoke-signal"), sampleEvent(99))
	svc.Wait()

	require.Equal(t, int32(0), tg.calls.Load())
	updates := status.snapshot()
	require.Len(t, updates, 1)
	require.Equal(t, event.NotifyFailed, updates[0].status)
}

func TestService_CutsOffASlowSender(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		status := &fakeStatusWriter{}
		svc := newService(t, status, &fakeSender{
			channel:    "telegram",
			delay:      time.Hour,
			respectCtx: true,
		})
		start := time.Now()

		svc.Notify(sampleInfo("telegram"), sampleEvent(1))
		svc.Wait()

		require.Equal(t, sendTimeout, time.Since(start))
		require.Equal(t, event.NotifyFailed, status.statusOf(1))
		require.NoError(t, svc.Shutdown(context.Background()))
	})
}

func TestService_NotifyNeverWaits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const (
			reportTakes = time.Second
			writeTakes  = 4 * time.Second
		)
		undelivered := &undeliveredLog{}
		sender := newGatedSender("noisy")
		status := &fakeStatusWriter{takes: writeTakes}
		svc := newSmallService(t, 1, 1, status, sender)
		svc.OnFailure(func(info event.NotifyInfo, evt *event.Event) {
			time.Sleep(reportTakes)
			undelivered.add(info, evt)
		})
		const running, waiting, dropped, droppedToo, forgotten = 1, 2, 3, 4, 5
		start := time.Now()

		for id := range int64(forgotten) {
			svc.Notify(infoFor("noisy"), sampleEvent(id+1))
			synctest.Wait()
		}

		require.Zero(t, time.Since(start))
		time.Sleep(2 * (reportTakes + writeTakes))
		synctest.Wait()
		require.Equal(
			t, []int64{dropped, droppedToo}, undelivered.snapshot(),
		)
		require.Equal(t, event.NotifyFailed, status.statusOf(dropped))
		require.Equal(t, event.NotifyFailed, status.statusOf(droppedToo))
		close(sender.release)
		svc.Wait()
		require.Equal(t, event.NotifySent, status.statusOf(running))
		require.Equal(t, event.NotifySent, status.statusOf(waiting))
		require.Empty(t, status.statusOf(forgotten),
			"with both queues full, the event stays pending")
		require.NoError(t, svc.Shutdown(context.Background()))
	})
}

func TestService_UnstoredEventIsSentWithoutStatus(t *testing.T) {
	t.Parallel()
	tg := &fakeSender{channel: "telegram"}
	status := &fakeStatusWriter{}
	svc := newService(t, status, tg)

	svc.Notify(sampleInfo("telegram"), sampleEvent(notStored))
	svc.Wait()

	require.Equal(t, int32(1), tg.calls.Load())
	require.Empty(t, status.snapshot(), "there is no row to write back to")
}

func TestService_HangingReceiverDoesNotHoldEveryWorker(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const flood = 300
		sender := newGatedSender("noisy")
		status := &fakeStatusWriter{}
		svc := newService(t, status, sender)
		for i := range flood {
			svc.Notify(infoFor("noisy"), sampleEvent(int64(i+1)))
		}

		svc.Notify(infoFor("quiet"), sampleEvent(1000))
		synctest.Wait()

		require.Equal(t, event.NotifySent, status.statusOf(1000),
			"another token's alert must not wait for the hanging receiver")
		close(sender.release)
		require.NoError(t, svc.Shutdown(context.Background()))
	})
}

func TestService_FullQueueDropsFromTheBusiestToken(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const (
			workers   = 4
			queueSize = 8
		)
		sender := newGatedSender("noisy-a", "noisy-b")
		status := &fakeStatusWriter{}
		svc := newSmallService(t, workers, queueSize, status, sender)

		id := int64(0)
		for range (workers + queueSize) / 2 {
			for _, token := range []string{"noisy-a", "noisy-b"} {
				id++
				svc.Notify(infoFor(token), sampleEvent(id))
				synctest.Wait()
			}
		}
		require.Empty(t, status.snapshot(), "the queue is full but not over")

		svc.Notify(infoFor("quiet"), sampleEvent(1000))
		synctest.Wait()

		dropped := status.snapshot()
		require.Len(t, dropped, 1)
		require.Equal(t, event.NotifyFailed, dropped[0].status)
		require.NotEqual(t, int64(1000), dropped[0].eventID,
			"the token with the longest backlog gives way, not the newcomer")
		close(sender.release)
		require.NoError(t, svc.Shutdown(context.Background()))
		require.Equal(t, event.NotifySent, status.statusOf(1000))
	})
}

type undeliveredLog struct {
	mu     sync.Mutex
	events []int64
}

func (l *undeliveredLog) add(_ event.NotifyInfo, evt *event.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, evt.ID)
}

func (l *undeliveredLog) snapshot() []int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.events)
}

func TestService_ReportsAlertsThatWereNotDelivered(t *testing.T) {
	t.Parallel()
	undelivered := &undeliveredLog{}
	svc := newService(
		t,
		&fakeStatusWriter{},
		&fakeSender{channel: "telegram"},
		&fakeSender{channel: "webhook", returnErr: errors.New("api blew up")},
	)
	svc.OnFailure(undelivered.add)

	svc.Notify(sampleInfo("telegram"), sampleEvent(1))
	svc.Notify(sampleInfo("webhook"), sampleEvent(2))
	svc.Notify(sampleInfo("smoke-signal"), sampleEvent(3))
	svc.Notify(sampleInfo("webhook"), sampleEvent(notStored))
	svc.Wait()

	require.ElementsMatch(t, []int64{2, 3, 0}, undelivered.snapshot())
}

func TestService_AnAlertDuringTheShutdownIsMarkedFailed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		sender := newGatedSender("slow")
		status := &fakeStatusWriter{takes: time.Second}
		svc := newService(t, status, sender)
		svc.OnFailure(func(event.NotifyInfo, *event.Event) {
			time.Sleep(time.Second)
		})
		svc.Notify(infoFor("slow"), sampleEvent(1))
		stopped := make(chan error, 1)
		go func() { stopped <- svc.Shutdown(context.Background()) }()
		synctest.Wait()

		svc.Notify(infoFor("late"), sampleEvent(2))
		close(sender.release)

		require.NoError(t, <-stopped)
		require.Equal(t, event.NotifySent, status.statusOf(1))
		require.Equal(t, event.NotifyFailed, status.statusOf(2),
			"the database is closed right after the shutdown")
	})
}

func TestService_AnAlertAfterTheShutdownIsOnlyLogged(t *testing.T) {
	t.Parallel()
	tg := &fakeSender{channel: "telegram"}
	status := &fakeStatusWriter{}
	svc := newService(t, status, tg)
	require.NoError(t, svc.Shutdown(context.Background()))

	require.NotPanics(t, func() {
		svc.Notify(sampleInfo("telegram"), sampleEvent(1))
	})

	svc.Wait()
	require.Equal(t, int32(0), tg.calls.Load())
	require.Empty(t, status.snapshot())
}

func TestService_ShutdownDeliversWhatIsQueued(t *testing.T) {
	t.Parallel()
	const jobs = 20
	tg := &fakeSender{channel: "telegram", delay: 5 * time.Millisecond}
	status := &fakeStatusWriter{}
	svc := newService(t, status, tg)
	for i := range jobs {
		svc.Notify(sampleInfo("telegram"), sampleEvent(int64(i+1)))
	}

	require.NoError(t, svc.Shutdown(context.Background()))

	require.Equal(t, int32(jobs), tg.calls.Load())
	require.Len(t, status.snapshot(), jobs)
}

func TestService_ShutdownFailsWhatItCannotDeliverInTime(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const jobs, patience = 5, time.Second
		undelivered := &undeliveredLog{}
		status := &fakeStatusWriter{}
		svc := newService(t, status, &fakeSender{
			channel:    "telegram",
			delay:      time.Hour,
			respectCtx: true,
		})
		svc.OnFailure(undelivered.add)
		for i := range jobs {
			svc.Notify(sampleInfo("telegram"), sampleEvent(int64(i+1)))
		}
		ctx, cancel := context.WithTimeout(context.Background(), patience)
		defer cancel()
		start := time.Now()

		require.ErrorIs(t, svc.Shutdown(ctx), context.DeadlineExceeded)

		require.Equal(t, patience, time.Since(start))
		require.Len(t, undelivered.snapshot(), jobs)
		for i := range jobs {
			require.Equal(t, event.NotifyFailed, status.statusOf(int64(i+1)),
				"an alert left pending would never be looked at again")
		}
	})
}

func TestService_ShutdownDoesNotWaitForADatabaseThatHangs(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const patience, oneMoreWrite = 15 * time.Second, 5 * time.Second
		svc := newSmallService(
			t, 1, 10,
			&fakeStatusWriter{takes: time.Hour},
			&fakeSender{channel: "webhook"},
		)
		for i := range 20 {
			svc.Notify(infoFor("noisy"), sampleEvent(int64(i+1)))
		}
		ctx, cancel := context.WithTimeout(context.Background(), patience)
		defer cancel()
		start := time.Now()

		require.ErrorIs(t, svc.Shutdown(ctx), context.DeadlineExceeded)

		require.Equal(t, patience+oneMoreWrite, time.Since(start))
		svc.Wait()
	})
}

func TestService_StatusWriterErrorDoesNotPanic(t *testing.T) {
	t.Parallel()
	tg := &fakeSender{channel: "telegram"}
	status := &fakeStatusWriter{err: errors.New("db down")}
	svc := newService(t, status, tg)

	require.NotPanics(t, func() {
		svc.Notify(sampleInfo("telegram"), sampleEvent(1))
		svc.Wait()
	})
}

func TestService_ConcurrentNotifyAllComplete(t *testing.T) {
	t.Parallel()
	tg := &fakeSender{channel: "telegram", delay: 10 * time.Millisecond}
	status := &fakeStatusWriter{}
	svc := newService(t, status, tg)

	const n = 50
	for i := range n {
		svc.Notify(sampleInfo("telegram"), sampleEvent(int64(i+1)))
	}
	svc.Wait()
	require.Equal(t, int32(n), tg.calls.Load())
	require.Len(t, status.snapshot(), n)
}
