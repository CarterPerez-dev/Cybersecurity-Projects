/*
©AngelaMos | 2026
queue.go

Queue for alerts in which the tokens take turns

pop takes the next alert of the token that has waited longest for its turn, and
passes over a token that already has two alerts under way. When the queue is
over its capacity, push drops the newest alert of the token with the most
waiting. That way one receiver that hangs does not hold up the other tokens.

Connects to:
  service.go - Notify() fills the queue, and the workers empty it
*/

package notify

import (
	"sync"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
)

const workersPerToken = 2

type dispatchJob struct {
	info event.NotifyInfo
	evt  *event.Event
}

type tokenLane struct {
	waiting  []dispatchJob
	running  int
	lastTurn uint64
}

type fairQueue struct {
	mu       sync.Mutex
	changed  *sync.Cond
	lanes    map[string]*tokenLane
	capacity int
	queued   int
	turn     uint64
	closed   bool
}

func newFairQueue(capacity int) *fairQueue {
	q := &fairQueue{
		lanes:    make(map[string]*tokenLane),
		capacity: capacity,
	}
	q.changed = sync.NewCond(&q.mu)
	return q
}

func (q *fairQueue) push(job dispatchJob) (dropped *dispatchJob) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return &job
	}
	lane, ok := q.lanes[job.info.TokenID]
	if !ok {
		lane = &tokenLane{lastTurn: q.nextTurn()}
		q.lanes[job.info.TokenID] = lane
	}
	lane.waiting = append(lane.waiting, job)
	q.queued++
	if q.queued > q.capacity {
		dropped = q.dropFromBusiest(lane)
	}
	q.changed.Signal()
	return dropped
}

func (q *fairQueue) pop() (job dispatchJob, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for {
		if lane := q.nextLane(); lane != nil {
			job = lane.waiting[0]
			lane.waiting = lane.waiting[1:]
			lane.running++
			lane.lastTurn = q.nextTurn()
			q.queued--
			return job, true
		}
		if q.closed && q.queued == 0 {
			return dispatchJob{}, false
		}
		q.changed.Wait()
	}
}

func (q *fairQueue) done(job dispatchJob) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.lanes[job.info.TokenID].running--
	q.removeIfIdle(job.info.TokenID)
	q.changed.Broadcast()
}

func (q *fairQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	q.changed.Broadcast()
}

func (q *fairQueue) nextTurn() uint64 {
	q.turn++
	return q.turn
}

func (q *fairQueue) nextLane() *tokenLane {
	var next *tokenLane
	for _, lane := range q.lanes {
		if len(lane.waiting) == 0 || lane.running >= workersPerToken {
			continue
		}
		if next == nil || lane.lastTurn < next.lastTurn {
			next = lane
		}
	}
	return next
}

func (q *fairQueue) dropFromBusiest(busiest *tokenLane) *dispatchJob {
	for _, lane := range q.lanes {
		if len(lane.waiting) > len(busiest.waiting) {
			busiest = lane
		}
	}
	newest := len(busiest.waiting) - 1
	job := busiest.waiting[newest]
	busiest.waiting = busiest.waiting[:newest]
	q.queued--
	q.removeIfIdle(job.info.TokenID)
	return &job
}

func (q *fairQueue) removeIfIdle(tokenID string) {
	lane := q.lanes[tokenID]
	if lane.running == 0 && len(lane.waiting) == 0 {
		delete(q.lanes, tokenID)
	}
}
