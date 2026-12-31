/*
©AngelaMos | 2026
service.go

Sends alerts in the background and stores how each of them went

Notify queues an alert for the workers. By default there are eight, and each
alert gets 30 seconds. One that fails, has no sender or is dropped by a full
queue is stored as failed and reported to OnFailure. Register and OnFailure have
to come before the first alert, because the workers read what they set without a
lock. Shutdown sends what is queued, and fails the rest when its time is up.

Key exports:
  Service, NewService - The queue and the workers
  WithLogger, WithSendTimeout, WithMaxConcurrent, WithQueueSize - Its options

Connects to:
  service.go (event) - calls Notify(), and shortens the window of a lost alert
  queue.go - decides whose alert is next and whose is dropped
  repository.go (event) - UpdateNotifyStatus() stores the outcome
  main.go (canary) - registers the two senders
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
	workerWg    sync.WaitGroup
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
	s.sendCtx, s.stopSending = context.WithCancel(context.Background())
	for range s.workers {
		s.workerWg.Add(1)
		go s.worker()
	}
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
	defer s.jobWg.Done()
	s.logger.Warn("notify: queue full or closed, dropping",
		"event_id", dropped.evt.ID,
		"token_id", dropped.info.TokenID,
		"channel", dropped.info.AlertChannel,
	)
	s.markFailed(dropped.info, dropped.evt)
}

func (s *Service) Wait() {
	s.jobWg.Wait()
}

func (s *Service) Shutdown(ctx context.Context) error {
	s.queue.close()
	done := make(chan struct{})
	go func() {
		s.workerWg.Wait()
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

func (s *Service) worker() {
	defer s.workerWg.Done()
	for {
		job, ok := s.queue.pop()
		if !ok {
			return
		}
		s.dispatch(job.info, job.evt)
		s.queue.done(job)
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
			"event_id", evt.ID,
			"token_id", info.TokenID,
		)
		s.markFailed(info, evt)
		return
	}

	if err := sender.Send(ctx, info, evt); err != nil {
		s.logger.WarnContext(ctx, "notify: send failed",
			"channel", info.AlertChannel,
			"event_id", evt.ID,
			"token_id", info.TokenID,
			"error", withoutSecretsOf(info, err.Error()),
		)
		s.markFailed(info, evt)
		return
	}

	now := time.Now().UTC()
	s.markStatus(evt.ID, event.NotifySent, &now)
}

func (s *Service) markFailed(info event.NotifyInfo, evt *event.Event) {
	if s.onFailure != nil {
		s.onFailure(info, evt)
	}
	s.markStatus(evt.ID, event.NotifyFailed, nil)
}

func (s *Service) markStatus(
	eventID int64,
	status event.NotifyStatus,
	sentAt *time.Time,
) {
	if s.status == nil || eventID == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(
		context.Background(),
		statusWriteTimeout,
	)
	defer cancel()
	if err := s.status.UpdateNotifyStatus(
		ctx,
		eventID,
		status,
		sentAt,
	); err != nil {
		s.logger.WarnContext(ctx, "notify: status writeback failed",
			"event_id", eventID,
			"status", status,
			"error", err,
		)
	}
}
