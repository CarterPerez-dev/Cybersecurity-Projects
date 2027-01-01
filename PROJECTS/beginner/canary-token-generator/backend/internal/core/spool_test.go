/*
©AngelaMos | 2026
spool_test.go

Tests for the writes that wait until Postgres takes them

postgres stands for the database. While it is away, a write waits for its
context and fails, as it does with a server that hangs. The tests run on the
fake clock of testing/synctest, except for two about things that happen at the
same moment.

Tests:
  A write that works is done once, and one that is refused is not repeated
  In an outage a write is kept, and done once when the outage is over
  A write that builds on an earlier one of the same visit comes after it
  A new hit never waits for others, so a flood cannot keep the spool full
  A visit whose writes fail does not hold up the others
  A write is done once, also if it comes in the moment the spool runs empty
  No more than 512 writes wait, and the log has those that got lost
  A flood takes no place from a hit on another token, or from another visitor,
    and does not push out what came before it
  A write that is under way is not dropped, and none ends in two ways or in none
  Shutdown waits for the rest, but not longer than it may
  A write is stored, or in the log as lost, also if it comes at the last moment

Connects to:
  spool.go - the code under test
  redis_test.go - has sharedLog
*/

package core_test

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
)

const (
	capacity      = 512
	oneTry        = 5 * time.Second
	timeToRecover = 20 * time.Second
	everybody     = "everybody"
)

type postgres struct {
	mu        sync.Mutex
	hangsFor  string
	taken     []string
	attempted int
	log       sharedLog
	spool     *core.Spool
}

func newPostgres() *postgres {
	p := &postgres{}
	p.spool = core.NewSpool(slog.New(slog.NewTextHandler(&p.log, nil)))
	return p
}

func (p *postgres) hang(visitor string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hangsFor = visitor
}

func (p *postgres) recover() { p.hang("") }

func (p *postgres) takes(visitor, what string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.attempted++
	if p.hangsFor == everybody || p.hangsFor == visitor {
		return false
	}
	p.taken = append(p.taken, what)
	return true
}

func (p *postgres) stored() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.taken)
}

func (p *postgres) tries() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.attempted
}

func (p *postgres) lost() []string {
	p.log.mu.Lock()
	defer p.log.mu.Unlock()
	lost := []string{}
	for _, line := range regexp.MustCompile(`level=ERROR.* what=(\S+) `).
		FindAllStringSubmatch(p.log.text.String(), -1) {
		lost = append(lost, line[1])
	}
	return lost
}

func (p *postgres) write(visitor, what string) core.Write {
	return p.writeFor("token", visitor, what)
}

func (p *postgres) writeFor(tokenID, visitor, what string) core.Write {
	return core.Write{TokenID: tokenID, SourceIP: visitor, What: what, Do: func(
		ctx context.Context,
	) error {
		if p.takes(visitor, what) {
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	}}
}

func (p *postgres) send(t *testing.T, w core.Write) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), oneTry)
	defer cancel()
	require.NoError(t, p.spool.Write(ctx, w))
	synctest.Wait()
}

func inTurn(w core.Write) core.Write {
	w.InTurn = true
	return w
}

func saysWhenDone(w core.Write) (core.Write, <-chan struct{}) {
	done := make(chan struct{}, 1)
	store := w.Do
	w.Do = func(ctx context.Context) error {
		defer func() { done <- struct{}{} }()
		return store(ctx)
	}
	return w, done
}

func TestSpool_DoesAWriteThatWorksAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPostgres()

		p.send(t, p.write("a", "hit"))
		p.send(t, inTurn(p.write("a", "outcome")))

		require.Equal(t, []string{"hit", "outcome"}, p.stored())
		time.Sleep(time.Hour)
		require.Equal(t, 2, p.tries())
		require.Zero(t, p.log.count("\n"))
	})
}

func TestSpool_DoesNotRepeatARefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		refusal := &pgconn.PgError{Code: "22021"}
		p := newPostgres()
		refused := core.Write{What: "hit", Do: func(context.Context) error {
			p.takes("a", "refused")
			return refusal
		}}

		require.ErrorIs(t, p.spool.Write(t.Context(), refused), refusal)
		require.Equal(t, 1, p.tries())

		p.spool.Keep(refused)
		time.Sleep(time.Hour)
		require.Equal(t, 2, p.tries())
		require.Equal(t, 1, p.log.count("22021"))
	})
}

func TestSpool_StoresOnceWhatCameDuringAnOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPostgres()
		p.hang(everybody)
		visitors := []string{"a", "b", "c"}
		start := time.Now()
		for _, visitor := range visitors {
			p.send(t, p.write(visitor, visitor))
		}
		require.Equal(t, 3*oneTry, time.Since(start),
			"nobody waits longer than the limit that comes along")
		require.Equal(t, 3, p.log.count("deadline exceeded"))
		time.Sleep(time.Hour)
		require.Empty(t, p.stored())

		p.recover()
		time.Sleep(timeToRecover)

		require.ElementsMatch(t, visitors, p.stored())
		tries := p.tries()
		time.Sleep(time.Hour)
		require.Equal(t, tries, p.tries())
	})
}

func TestSpool_KeepsWhatBuildsOnAnEarlierWriteBehindIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPostgres()
		p.hang(everybody)
		p.send(t, p.write("a", "event"))
		p.send(t, p.write("b", "another event"))
		p.recover()
		start := time.Now()

		p.send(t, inTurn(p.write("a", "its outcome")))

		require.Zero(t, time.Since(start))
		time.Sleep(timeToRecover)
		stored := p.stored()
		require.ElementsMatch(
			t, []string{"event", "another event", "its outcome"}, stored,
		)
		require.Less(
			t,
			slices.Index(stored, "event"),
			slices.Index(stored, "its outcome"),
			"an outcome that comes before its event has nothing to change",
		)
	})
}

func TestSpool_ANewHitDoesNotWaitForOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPostgres()
		p.hang(everybody)
		p.send(t, p.write("a", "during the outage"))
		p.recover()
		start := time.Now()

		p.send(t, p.write("a", "afterwards"))

		require.Equal(t, []string{"afterwards"}, p.stored(),
			"with a flood behind the first one, the spool would stay full")
		require.Zero(t, time.Since(start))
		time.Sleep(timeToRecover)
		require.Len(t, p.stored(), 2)
	})
}

func TestSpool_AVisitThatFailsDoesNotHoldUpTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const others = 10
		p := newPostgres()
		p.hang(everybody)
		p.send(t, p.write("stuck", "first"))
		p.send(t, p.write("stuck", "second"))
		for i := range others {
			p.send(t, p.write(strconv.Itoa(i), "other"))
		}

		p.hang("stuck")
		time.Sleep(timeToRecover)

		require.Equal(t, slices.Repeat([]string{"other"}, others), p.stored())
		p.recover()
		time.Sleep(timeToRecover)
		require.Equal(t, []string{"first", "second"}, p.stored()[others:])
	})
}

func TestSpool_DoesOnceWhatComesInTheMomentItRunsEmpty(t *testing.T) {
	const visitors, hits = 4, 5000
	p := newPostgres()
	var wg sync.WaitGroup
	for visitor := range visitors {
		wg.Go(func() {
			w, done := saysWhenDone(p.write(strconv.Itoa(visitor), "hit"))
			for range hits {
				p.spool.Keep(w)
				select {
				case <-done:
				case <-time.After(timeToRecover):
					t.Error("a write was thrown away")
					return
				}
			}
		})
	}
	wg.Wait()

	p.spool.Shutdown(t.Context())

	require.Equal(t, visitors*hits, p.tries())
	require.Zero(t, p.log.count("\n"))
}

func TestSpool_AFloodLeavesRoomForAHitFromElsewhere(t *testing.T) {
	const flooder = "198.51.100.7"
	for name, visit := range map[string]func(i int) (tokenID, visitor string){
		"one token, one visitor": func(int) (string, string) {
			return "flooded", flooder
		},
		"one token, many visitors": func(i int) (string, string) {
			return "flooded", fmt.Sprintf("198.51.%d.%d", i>>8, i&0xff)
		},
		"many IDs, one visitor": func(i int) (string, string) {
			return fmt.Sprintf("guess-%d", i), flooder
		},
		"many IDs, one host with many addresses": func(i int) (string, string) {
			return fmt.Sprintf("guess-%d", i), fmt.Sprintf("2001:db8::%x", i)
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newPostgres()
				p.hang(everybody)
				for i := range capacity {
					tokenID, visitor := visit(i)
					p.spool.Keep(p.writeFor(tokenID, visitor, strconv.Itoa(i)))
				}
				require.Empty(t, p.lost())

				p.spool.Keep(p.writeFor("another", "203.0.113.9", "hit"))

				require.Equal(t, []string{strconv.Itoa(capacity - 1)}, p.lost(),
					"the first ones say the most about where it came from")
				p.recover()
				time.Sleep(timeToRecover)
				require.Len(t, p.stored(), capacity)
				require.Contains(t, p.stored(), "hit")
			})
		})
	}
}

func TestSpool_AFloodDoesNotHideOtherHitsOfTheSameVisitor(t *testing.T) {
	const flooder = "198.51.100.7"
	for name, flood := range map[string]func(i int) (tokenID string){
		"that repeats a token": func(int) string { return "flooded" },
		"that guesses IDs":     strconv.Itoa,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newPostgres()
				p.hang(everybody)
				p.spool.Keep(p.writeFor("popular", "203.0.113.9", "other"))
				p.spool.Keep(p.writeFor("popular", flooder, "before"))

				for i := range 2 * capacity {
					p.spool.Keep(p.writeFor(flood(i), flooder, "flood"))
				}

				require.Equal(
					t, []string{"flood"}, slices.Compact(p.lost()),
				)
				p.recover()
				time.Sleep(timeToRecover)
				require.Contains(t, p.stored(), "before")
				require.Contains(t, p.stored(), "other")
			})
		})
	}
}

func TestSpool_AHitAfterAFloodOnAnotherTokenIsKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const flooder = "198.51.100.7"
		p := newPostgres()
		p.hang(everybody)
		for range capacity {
			p.spool.Keep(p.writeFor("flooded", flooder, "flood"))
		}

		p.spool.Keep(p.writeFor("another", flooder, "hit"))

		require.Equal(t, []string{"flood"}, p.lost())
		p.recover()
		time.Sleep(timeToRecover)
		require.Contains(t, p.stored(), "hit")
	})
}

func TestSpool_NeverDropsTheWriteThatIsUnderWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPostgres()
		p.hang(everybody)
		for i := range capacity - 1 {
			one := strconv.Itoa(i)
			p.spool.Keep(p.writeFor("flooded", one, one))
		}
		started, finish := make(chan struct{}), make(chan struct{})
		newest := p.writeFor("flooded", "newest", "newest")
		newest.Do = func(context.Context) error {
			close(started)
			<-finish
			return nil
		}
		p.spool.Keep(newest)
		<-started

		p.spool.Keep(p.writeFor("another", "203.0.113.9", "hit"))
		close(finish)

		require.Equal(t, []string{strconv.Itoa(capacity - 2)}, p.lost())
		p.recover()
		time.Sleep(timeToRecover)
		require.Len(t, p.stored(), capacity-1)
	})
}

func TestSpool_LogsWhatItHasNoRoomFor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPostgres()
		p.hang(everybody)
		for i := range capacity {
			one := strconv.Itoa(i)
			p.spool.Keep(p.writeFor(one, one, one))
		}

		p.spool.Keep(p.writeFor("another", "203.0.113.9", "hit"))

		require.Equal(t, []string{"hit"}, p.lost())
		require.Equal(t, 1, p.log.count("token_id=another"))
		require.Equal(t, 1, p.log.count("source_ip=203.0.113.9"))
		p.recover()
		time.Sleep(timeToRecover)
		require.Len(t, p.stored(), capacity)
	})
}

func TestSpool_EveryWriteIsStoredOnceOrLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const writes, tokens, visitors = 4000, 5, 41
		const perOutage, untilItEnds = 1000, 750
		p := newPostgres()
		for i := range writes {
			switch i % perOutage {
			case 0:
				p.hang(everybody)
			case untilItEnds:
				p.recover()
			}
			p.spool.Keep(p.writeFor(
				strconv.Itoa(i*i%tokens),
				strconv.Itoa(i*7%visitors),
				strconv.Itoa(i),
			))
			if i%4 == 0 {
				time.Sleep(time.Duration(i*37%5000) * time.Millisecond)
			}
		}

		p.spool.Shutdown(t.Context())

		require.NotEmpty(t, p.lost(), "the spool was never full")
		ended := append(p.stored(), p.lost()...)
		require.Len(t, ended, writes)
		slices.Sort(ended)
		require.Len(t, slices.Compact(ended), writes)
	})
}

func TestSpool_ShutdownWaitsForTheRest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		newPostgres().spool.Shutdown(t.Context())

		p := newPostgres()
		p.hang(everybody)
		p.send(t, p.write("a", "hit"))
		time.AfterFunc(timeToRecover, p.recover)

		p.spool.Shutdown(t.Context())

		require.Equal(t, []string{"hit"}, p.stored())
		require.Zero(t, p.log.count("level=ERROR"))
	})
}

func TestSpool_ShutdownWaitsForAWriteThatIsUnderWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPostgres()
		p.spool.Keep(core.Write{What: "hit", Do: func(context.Context) error {
			time.Sleep(oneTry)
			p.takes("a", "hit")
			return nil
		}})
		ctx, cancel := context.WithTimeout(t.Context(), oneTry/2)
		defer cancel()

		p.spool.Shutdown(ctx)

		require.Equal(t, []string{"hit"}, p.stored())
		require.Zero(t, p.log.count("level=ERROR"),
			"nobody should look for a hit that is stored")
	})
}

func TestSpool_WhatComesDuringTheShutdownIsStoredOrLost(t *testing.T) {
	const shutdowns = 5000
	for range shutdowns {
		p := newPostgres()
		w, done := saysWhenDone(p.write("a", "hit"))
		p.spool.Keep(w)
		var wg sync.WaitGroup
		wg.Go(func() {
			<-done
			p.spool.Keep(w)
		})

		p.spool.Shutdown(t.Context())
		wg.Wait()

		require.Equal(t, 2, len(p.stored())+p.log.count("level=ERROR"))
	}
}

func TestSpool_ShutdownGivesUpInTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const patience = 7 * time.Second
		p := newPostgres()
		p.hang(everybody)
		p.send(t, p.write("203.0.113.9", "hit"))
		ctx, cancel := context.WithTimeout(t.Context(), patience)
		defer cancel()
		start := time.Now()

		p.spool.Shutdown(ctx)

		require.Equal(t, patience, time.Since(start))
		require.Equal(t, 1, p.log.count("level=ERROR"))
		p.spool.Keep(p.write("198.51.100.7", "hit"))
		require.Equal(t, 2, p.log.count("level=ERROR"),
			"nobody is there any more to store it")
		tries := p.tries()
		time.Sleep(time.Hour)
		require.Equal(t, tries, p.tries())
	})
}
