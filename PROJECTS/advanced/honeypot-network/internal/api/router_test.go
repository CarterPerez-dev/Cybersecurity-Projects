/*
©AngelaMos | 2026
router_test.go

Tests for where the API listens and how it stops

The server runs on a free port. slowStore holds back the answer to a request
for the overview until the test releases it.

Tests:
  By default the API listens on 127.0.0.1 only
  A stop waits for an answer in progress
  An answer that never ends does not hold up the stop

Connects to:
  router.go - the code under test
  handlers.go - handleStatsOverview waits for slowStore
  repository.go - has the Store interface
  service.go (testkit) - finds the port, and starts and stops the server
*/

package api

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/internal/mitre"
	"github.com/CarterPerez-dev/hive/internal/session"
	"github.com/CarterPerez-dev/hive/internal/store"
	"github.com/CarterPerez-dev/hive/internal/testkit"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

func startAPI(
	t *testing.T, db store.Store,
) (port int, stop func()) {
	t.Helper()

	cfg := config.Default()
	cfg.API.Port = testkit.FreePort(t)
	logger := zerolog.Nop()
	stop = testkit.Start(t, New(
		db, event.NewBus(), mitre.NewIndex(),
		session.NewTracker(), cfg, &logger,
	))
	addr := fmt.Sprintf("127.0.0.1:%d", cfg.API.Port)
	require.NoError(t, testkit.Dial(t, addr).Close())
	return cfg.API.Port, stop
}

func TestOnlyThisMachineReachesTheAPI(t *testing.T) {
	port, _ := startAPI(t, nil)
	_, err := net.Dial("tcp", fmt.Sprintf("127.0.0.2:%d", port))
	assert.Error(t, err)
}

type slowStore struct {
	store.Store
	asked   chan struct{}
	release chan struct{}
}

func (s *slowStore) TotalCount(context.Context) (int64, error) {
	close(s.asked)
	<-s.release
	return 7, nil
}

func (*slowStore) CountByService(
	context.Context, time.Time,
) (map[types.ServiceType]int64, error) {
	return nil, nil
}

func stopWhileAnswering(
	t *testing.T,
) (db *slowStore, stopped chan struct{}, answer chan string) {
	t.Helper()

	db = &slowStore{
		asked: make(chan struct{}), release: make(chan struct{}),
	}
	port, stop := startAPI(t, db)
	answer = make(chan string, 1)
	go func() {
		resp, err := http.Get(fmt.Sprintf(
			"http://127.0.0.1:%d/api/stats/overview", port,
		))
		if err != nil {
			answer <- err.Error()
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		answer <- string(body)
	}()
	<-db.asked

	stopped = make(chan struct{})
	go func() {
		stop()
		close(stopped)
	}()
	return db, stopped, answer
}

func TestStopWaitsForAnswersInProgress(t *testing.T) {
	db, stopped, answer := stopWhileAnswering(t)
	select {
	case <-stopped:
		t.Error("the service stopped while it still owed an answer")
	case <-time.After(15 * testkit.Tick):
	}

	close(db.release)
	assert.Contains(t, <-answer, `"total_events":7`)
	<-stopped
}

func TestEndlessAnswerDoesNotHoldUpTheStop(t *testing.T) {
	db, stopped, _ := stopWhileAnswering(t)
	defer close(db.release)

	select {
	case <-stopped:
	case <-time.After(testkit.Timeout / 2):
		t.Error("the service waits without a limit")
	}
}
