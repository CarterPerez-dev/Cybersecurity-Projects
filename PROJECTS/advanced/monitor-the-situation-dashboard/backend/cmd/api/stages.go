/*
©AngelaMos | 2026
stages.go

Order in which the goroutines of the backend stop

An event goes from a collector through the bus to the snapshot and the alerts.
If they all stopped at once, what is on its way would be lost. So each belongs
to a stage, and a stage is told to stop when the one before it has ended.
newPipeline starts the bus and what comes after it, and the collectors can be
added then. The first SIGINT or SIGTERM stops everything in this order. After
that the process no longer catches them, so a second one ends it at once. If the
HTTP server or a goroutine fails, everything stops as well. The error then ends
the process, and Docker starts it again.

Connects to:
  main.go - adds the collectors and calls serveUntilStopped()
  server.go - Start() and Shutdown() of the httpServer
  bus.go, persister.go, dispatcher.go - finish what they hold before they end
  engine.go - RefreshLoop() can stop first, because it only loads the rules
*/

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/alerts"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/bus"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/snapshot"
)

type stage struct {
	name  string
	ctx   context.Context
	stop  context.CancelFunc
	group *errgroup.Group
}

func newStage(name string) *stage {
	ctx, stop := context.WithCancel(context.Background())
	group, ctx := errgroup.WithContext(ctx)
	return &stage{name: name, ctx: ctx, stop: stop, group: group}
}

func (s *stage) run(work func(ctx context.Context) error) {
	s.group.Go(func() error { return work(s.ctx) })
}

func (s *stage) end(limit context.Context) error {
	s.stop()
	ended := make(chan struct{})
	go func() {
		_ = s.group.Wait()
		close(ended)
	}()
	select {
	case <-ended:
		return nil
	case <-limit.Done():
		return fmt.Errorf("%s: still running", s.name)
	}
}

type pipeline struct {
	collectors   *stage
	distribution *stage
	consumers    *stage
}

func newPipeline(
	eventBus *bus.Bus,
	persister *snapshot.Persister,
	engine *alerts.Engine,
) pipeline {
	p := pipeline{
		collectors:   newStage("collectors"),
		distribution: newStage("event bus"),
		consumers:    newStage("snapshot and alerts"),
	}
	p.distribution.run(eventBus.Run)
	p.consumers.run(persister.Run)
	if engine != nil {
		p.collectors.run(engine.RefreshLoop)
		p.consumers.run(
			alerts.NewDispatcher(eventBus.Subscribe(), engine).Run)
	}
	return p
}

func (p pipeline) inOrder() []*stage {
	return []*stage{p.collectors, p.distribution, p.consumers}
}

func untilSignalled() (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(
		context.Background(),
		syscall.SIGINT,
		syscall.SIGTERM,
	)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

type httpServer interface {
	Start() error
	Shutdown(ctx context.Context, drainDelay time.Duration) error
}

func serveUntilStopped(
	signalled context.Context,
	srv httpServer,
	limit time.Duration,
	stages ...*stage,
) error {
	failures := make(chan error, 1+len(stages))
	go func() { failures <- srv.Start() }()
	for _, s := range stages {
		context.AfterFunc(s.ctx, func() {
			failures <- fmt.Errorf("%s: %w", s.name, context.Cause(s.ctx))
		})
	}

	var failure error
	select {
	case <-signalled.Done():
		slog.Info("shutdown signal received")
	case failure = <-failures:
		slog.Error("stopping because of an error", "error", failure)
	}

	closing, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	var server sync.WaitGroup
	server.Go(func() {
		if err := srv.Shutdown(closing, drainDelay); err != nil {
			slog.Error("server shutdown error", "error", err)
		}
	})
	for _, s := range stages {
		if err := s.end(closing); err != nil {
			slog.Error("background shutdown error", "error", err)
		}
	}
	server.Wait()
	return failure
}
