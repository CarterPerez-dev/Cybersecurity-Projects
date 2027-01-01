/*
©AngelaMos | 2026
queue.go

Runs the jobs of each user in order, and independent of all other users

A user with waiting jobs has a goroutine of their own, which ends with the last
job. submit never waits for a job. When 256 of a user are waiting, it refuses
the next one.

Connects to:
  engine.go - submits the rules of a user as a job for every event
  outbox.go - has the same limit for waiting alerts
*/

package alerts

import "sync"

const maxQueuedPerUser = 256

type userQueue struct {
	mu      sync.Mutex
	pending map[string][]func()
	workers sync.WaitGroup
}

func newUserQueue() *userQueue {
	return &userQueue{pending: make(map[string][]func())}
}

func (q *userQueue) submit(userID string, job func()) bool {
	q.mu.Lock()
	defer q.mu.Unlock()

	jobs, working := q.pending[userID]
	if len(jobs) >= maxQueuedPerUser {
		return false
	}
	q.pending[userID] = append(jobs, job)
	if !working {
		q.workers.Go(func() { q.work(userID) })
	}
	return true
}

func (q *userQueue) work(userID string) {
	for job := q.next(userID); job != nil; job = q.next(userID) {
		job()
	}
}

func (q *userQueue) next(userID string) func() {
	q.mu.Lock()
	defer q.mu.Unlock()

	jobs := q.pending[userID]
	if len(jobs) == 0 {
		delete(q.pending, userID)
		return nil
	}
	job := jobs[0]
	jobs[0] = nil
	q.pending[userID] = jobs[1:]
	return job
}

func (q *userQueue) wait() {
	q.workers.Wait()
}
