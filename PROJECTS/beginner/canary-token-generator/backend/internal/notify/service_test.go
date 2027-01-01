/*
©AngelaMos | 2026
service_test.go

Tests for the notification service, with senders that only pretend to send

gatedSender blocks on the alerts of chosen tokens until the test releases them,
as a receiver that hangs would.

Tests:
  An alert goes to the sender of its channel and ends as sent or failed
  Notify does not wait for the sender, and a slow sender is cut off
  A token whose receiver hangs does not stop the alerts of another
  A full queue drops an alert of the token with the most waiting
  Every alert that is lost is reported to OnFailure
  Shutdown sends what is queued, and what is left when its time is up fails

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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/notify"
)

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
	id int64,
	status event.NotifyStatus,
	sentAt *time.Time,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(
		f.updates,
		statusUpdate{eventID: id, status: status, sentAt: sentAt},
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
	blocked   map[string]bool
	release   chan struct{}
	started   atomic.Int32
	mu        sync.Mutex
	delivered []string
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
	s.started.Add(1)
	if s.blocked[info.TokenID] {
		<-s.release
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delivered = append(s.delivered, info.TokenID)
	return nil
}

func (s *gatedSender) deliveredTo(tokenID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.delivered, tokenID)
}

func infoFor(tokenID string) event.NotifyInfo {
	info := sampleInfo("webhook")
	info.TokenID = tokenID
	return info
}

func sampleEvent(id int64) *event.Event {
	return &event.Event{
		ID:          id,
		TokenID:     "tokfoo000001",
		TriggeredAt: time.Now().UTC(),
		SourceIP:    "203.0.113.1",
	}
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
		notify.WithSendTimeout(2*time.Second),
	)
	svc.Register(senders...)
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

func TestService_NotifyIsAsync(t *testing.T) {
	t.Parallel()
	tg := &fakeSender{channel: "telegram", delay: 100 * time.Millisecond}
	status := &fakeStatusWriter{}
	svc := newService(t, status, tg)

	start := time.Now()
	svc.Notify(sampleInfo("telegram"), sampleEvent(1))
	require.Less(t, time.Since(start), 50*time.Millisecond,
		"Notify should return immediately, not wait for the send")
	svc.Wait()
	require.Equal(t, int32(1), tg.calls.Load())
}

func TestService_DispatchTimeoutBoundsSender(t *testing.T) {
	t.Parallel()
	tg := &fakeSender{
		channel:    "telegram",
		delay:      2 * time.Second,
		respectCtx: true,
	}
	status := &fakeStatusWriter{}
	svc := notify.NewService(status,
		notify.WithSendTimeout(50*time.Millisecond),
	)
	svc.Register(tg)

	svc.Notify(sampleInfo("telegram"), sampleEvent(1))
	svc.Wait()

	updates := status.snapshot()
	require.Len(t, updates, 1)
	require.Equal(t, event.NotifyFailed, updates[0].status,
		"timeout should mark event failed")
}

func TestService_UnstoredEventIsSentWithoutStatus(t *testing.T) {
	t.Parallel()
	tg := &fakeSender{channel: "telegram"}
	status := &fakeStatusWriter{}
	svc := newService(t, status, tg)

	svc.Notify(sampleInfo("telegram"), sampleEvent(0))
	svc.Wait()

	require.Equal(t, int32(1), tg.calls.Load())
	require.Empty(t, status.snapshot(), "there is no row to write back to")
}

func TestService_HangingReceiverDoesNotHoldEveryWorker(t *testing.T) {
	t.Parallel()
	const flood = 300
	sender := newGatedSender("noisy")
	status := &fakeStatusWriter{}
	svc := newService(t, status, sender)

	svc.Notify(infoFor("noisy"), sampleEvent(1))
	require.Eventually(t, func() bool {
		return sender.started.Load() == 1
	}, time.Second, time.Millisecond)
	for i := range flood {
		svc.Notify(infoFor("noisy"), sampleEvent(int64(i+2)))
	}
	svc.Notify(infoFor("quiet"), sampleEvent(1000))

	require.Eventually(t, func() bool {
		return sender.deliveredTo("quiet")
	}, time.Second, time.Millisecond,
		"another token's alert must not wait for the hanging receiver")

	close(sender.release)
	svc.Wait()
	require.Equal(t, event.NotifySent, status.statusOf(1000))
}

func TestService_FullQueueDropsFromTheBusiestToken(t *testing.T) {
	t.Parallel()
	const (
		workers   = 4
		queueSize = 8
	)
	sender := newGatedSender("noisy-a", "noisy-b")
	status := &fakeStatusWriter{}
	svc := notify.NewService(status,
		notify.WithLogger(slog.New(slog.NewTextHandler(testWriter{t}, nil))),
		notify.WithMaxConcurrent(workers),
		notify.WithQueueSize(queueSize),
	)
	svc.Register(sender)

	id := int64(0)
	for range 2 {
		for _, token := range []string{"noisy-a", "noisy-b"} {
			id++
			svc.Notify(infoFor(token), sampleEvent(id))
		}
	}
	require.Eventually(t, func() bool {
		return sender.started.Load() == workers
	}, time.Second, time.Millisecond)
	for range queueSize / 2 {
		for _, token := range []string{"noisy-a", "noisy-b"} {
			id++
			svc.Notify(infoFor(token), sampleEvent(id))
		}
	}
	require.Empty(t, status.snapshot(), "the queue is full but not over")

	svc.Notify(infoFor("quiet"), sampleEvent(1000))

	dropped := status.snapshot()
	require.Len(t, dropped, 1)
	require.Equal(t, event.NotifyFailed, dropped[0].status)
	require.NotEqual(t, int64(1000), dropped[0].eventID,
		"the token with the longest backlog gives way, not the newcomer")

	close(sender.release)
	svc.Wait()
	require.Equal(t, event.NotifySent, status.statusOf(1000))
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
	svc.Notify(sampleInfo("webhook"), sampleEvent(0))
	svc.Wait()

	require.ElementsMatch(t, []int64{2, 3, 0}, undelivered.snapshot())
}

func TestService_ReportsAlertsDroppedFromTheQueue(t *testing.T) {
	t.Parallel()
	undelivered := &undeliveredLog{}
	sender := newGatedSender("noisy")
	svc := notify.NewService(&fakeStatusWriter{},
		notify.WithLogger(slog.New(slog.NewTextHandler(testWriter{t}, nil))),
		notify.WithMaxConcurrent(1),
		notify.WithQueueSize(1),
	)
	svc.Register(sender)
	svc.OnFailure(undelivered.add)

	svc.Notify(infoFor("noisy"), sampleEvent(1))
	require.Eventually(t, func() bool {
		return sender.started.Load() == 1
	}, time.Second, time.Millisecond)
	svc.Notify(infoFor("noisy"), sampleEvent(2))
	svc.Notify(infoFor("noisy"), sampleEvent(3))

	require.Equal(t, []int64{3}, undelivered.snapshot())
	close(sender.release)
	svc.Wait()
}

func TestService_NotifyAfterShutdownIsMarkedFailed(t *testing.T) {
	t.Parallel()
	tg := &fakeSender{channel: "telegram"}
	status := &fakeStatusWriter{}
	svc := newService(t, status, tg)
	require.NoError(t, svc.Shutdown(context.Background()))

	require.NotPanics(t, func() {
		svc.Notify(sampleInfo("telegram"), sampleEvent(1))
	})

	require.Equal(t, int32(0), tg.calls.Load())
	require.Equal(t, event.NotifyFailed, status.statusOf(1))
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
	const jobs = 5
	undelivered := &undeliveredLog{}
	status := &fakeStatusWriter{}
	svc := newService(t, status, &fakeSender{
		channel:    "telegram",
		delay:      time.Minute,
		respectCtx: true,
	})
	svc.OnFailure(undelivered.add)
	for i := range jobs {
		svc.Notify(sampleInfo("telegram"), sampleEvent(int64(i+1)))
	}
	ctx, cancel := context.WithTimeout(
		context.Background(),
		50*time.Millisecond,
	)
	defer cancel()

	start := time.Now()
	require.ErrorIs(t, svc.Shutdown(ctx), context.DeadlineExceeded)

	require.Less(t, time.Since(start), time.Second)
	require.Len(t, undelivered.snapshot(), jobs)
	for i := range jobs {
		require.Equal(t, event.NotifyFailed, status.statusOf(int64(i+1)),
			"an alert left pending would never be looked at again")
	}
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
