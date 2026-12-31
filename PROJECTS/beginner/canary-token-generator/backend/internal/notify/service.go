/*
©AngelaMos | 2026
service.go

Sends alerts in the background and stores how each of them went

Notify queues an alert for the workers and never makes its caller wait, because
that caller is an intruder's request. By default there are eight workers, and
each alert gets 30 seconds. One that fails, has no sender or is dropped by a
full queue is stored as failed and reported to OnFailure. The dropped ones wait
for that in a second queue. If that one is full too, their events stay pending.
Register and OnFailure have to come before the first alert, because the workers
read what they set without a lock. Shutdown sends what is queued, and fails the
rest when its time is up.

Key exports:
  Service, NewService - The queues and the workers
  WithLogger, WithSendTimeout, WithMaxConcurrent, WithQueueSize - Its options

Connects to:
  service.go (event) - calls Notify(), and shortens the window of a lost alert
  queue.go - decides whose alert is next and whose is dropped
  main.go (canary) - registers the two senders, and stores the outcome
*/

package notify

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
)

const (
	defaultSendTimeout = 30 * time.Second
	statusWriteTimeout = 5 * time.Second
	defaultWorkers     = 8
	defaultQueueSize   = 256
)

type Service struct {
	senders     map[string]Sender
	status      StatusWriter
	onFailure   func(info event.NotifyInfo, evt *event.Event)
	logger      *slog.Logger
	sendTimeout time.Duration
	sendCtx     context.Context
	stopSending context.CancelFunc
	workers     int
	queue       *fairQueue
	dropped     *fairQueue
	workerWg    sync.WaitGroup
	droppedWg   sync.WaitGroup
	jobWg       sync.WaitGroup
}

type Option func(*Service)

func WithLogger(l *slog.Logger) Option {
	return func(s *Service) { s.logger = l }
}

func WithSendTimeout(d time.Duration) Option {
	return func(s *Service) { s.sendTimeout = d }
}

func WithMaxConcurrent(n int) Option {
	return func(s *Service) {
		if n > 0 {
			s.workers = n
		}
	}
}

func WithQueueSize(n int) Option {
	return func(s *Service) {
		if n > 0 {
			s.queue = newFairQueue(n)
		}
	}
}

func NewService(status StatusWriter, opts ...Option) *Service {
	s := &Service{
		senders:     make(map[string]Sender),
		status:      status,
		logger:      slog.Default(),
		sendTimeout: defaultSendTimeout,
		workers:     defaultWorkers,
	}
	for _, o := range opts {
		o(s)
	}
	if s.queue == nil {
		s.queue = newFairQueue(defaultQueueSize)
	}
	s.dropped = newFairQueue(s.queue.capacity)
	s.sendCtx, s.stopSending = context.WithCancel(context.Background())
	for range s.workers {
		s.workerWg.Go(func() { s.work(s.queue, s.dispatch) })
	}
	s.droppedWg.Go(func() { s.work(s.dropped, s.markFailed) })
	return s
}

func (s *Service) Register(senders ...Sender) {
	for _, sender := range senders {
		if sender == nil {
			continue
		}
		s.senders[sender.Channel()] = sender
	}
}

func (s *Service) OnFailure(
	report func(info event.NotifyInfo, evt *event.Event),
) {
	s.onFailure = report
}

func (s *Service) Notify(info event.NotifyInfo, evt *event.Event) {
	s.jobWg.Add(1)
	dropped := s.queue.push(dispatchJob{info: info, evt: evt})
	if dropped == nil {
		return
	}
	s.logger.Warn("notify: queue full or closed, dropping",
		"hit_id", dropped.evt.HitID,
		"token_id", dropped.info.TokenID,
		"channel", dropped.info.AlertChannel,
	)
	if forgotten := s.dropped.push(*dropped); forgotten != nil {
		s.logger.Warn("notify: too much was dropped, event stays pending",
			"hit_id", forgotten.evt.HitID,
			"token_id", forgotten.info.TokenID,
		)
		s.jobWg.Done()
	}
}

func (s *Service) Wait() {
	s.jobWg.Wait()
}

func (s *Service) Shutdown(ctx context.Context) error {
	s.queue.close()
	done := make(chan struct{})
	go func() {
		s.workerWg.Wait()
		s.dropped.close()
		s.droppedWg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
	}
	s.stopSending()
	select {
	case <-done:
	case <-time.After(statusWriteTimeout):
	}
	return ctx.Err()
}

func (s *Service) work(
	queue *fairQueue,
	handle func(event.NotifyInfo, *event.Event),
) {
	for {
		job, ok := queue.pop()
		if !ok {
			return
		}
		handle(job.info, job.evt)
		queue.done(job)
		s.jobWg.Done()
	}
}

func (s *Service) dispatch(info event.NotifyInfo, evt *event.Event) {
	ctx, cancel := context.WithTimeout(s.sendCtx, s.sendTimeout)
	defer cancel()

	sender, ok := s.senders[info.AlertChannel]
	if !ok {
		s.logger.WarnContext(ctx, "notify: no sender registered",
			"channel", info.AlertChannel,
			"hit_id", evt.HitID,
			"token_id", info.TokenID,
		)
		s.markFailed(info, evt)
		return
	}

	if err := sender.Send(ctx, info, evt); err != nil {
		s.logger.WarnContext(ctx, "notify: send failed",
			"channel", info.AlertChannel,
			"hit_id", evt.HitID,
			"token_id", info.TokenID,
			"error", withoutSecretsOf(info, err.Error()),
		)
		s.markFailed(info, evt)
		return
	}

	now := time.Now().UTC()
	s.markStatus(evt, event.NotifySent, &now)
}

func (s *Service) markFailed(info event.NotifyInfo, evt *event.Event) {
	if s.onFailure != nil {
		s.onFailure(info, evt)
	}
	s.markStatus(evt, event.NotifyFailed, nil)
}

func (s *Service) markStatus(
	evt *event.Event,
	status event.NotifyStatus,
	sentAt *time.Time,
) {
	if s.status == nil || evt.HitID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(
		context.Background(),
		statusWriteTimeout,
	)
	defer cancel()
	if err := s.status.UpdateNotifyStatus(
		ctx,
		evt,
		status,
		sentAt,
	); err != nil {
		s.logger.WarnContext(ctx, "notify: status writeback failed",
			"hit_id", evt.HitID,
			"status", status,
			"error", err,
		)
	}
}
