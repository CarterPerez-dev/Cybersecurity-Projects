//go:build integration

/*
©AngelaMos | 2026
repository_test.go

Tests for the queries, each on a Postgres container of its own

Tests:
  Insert reads the ID back, and stores long names and every AS number
  The same hit is stored and counted once, also if it comes twice at a time
  A hit that is stored late keeps its time, and one on a token that is gone is
    refused for good
  Events are listed newest first and in pages, and deleted with their token
  Their time makes the order, also if they were stored in another one
  A page begins in the right place although the event before it has been pruned
  A fingerprint is merged into a recent hit, but changes no recorded key
  Of several visits it finds its own, in whatever order they were stored
  Only an object counts as a fingerprint, and an event stops growing
  The outcome of an alert is stored with its time
  Pruning keeps the newest events, and the first ones if the limit allows it

Connects to:
  repository.go - the code under test
  repository.go (token) - stores the tokens that the events belong to
  postgres.go - NewTestDB() starts the container
*/

package event_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/core"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/testutil"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
)

const fingerprintWindow = 30 * time.Second

func newRepos(t *testing.T) (*token.Repository, *event.Repository) {
	t.Helper()
	db := sqlx.NewDb(testutil.NewTestDB(t), "pgx")
	return token.NewRepository(db), event.NewRepository(db)
}

func seedToken(t *testing.T, repo *token.Repository, id string) *token.Token {
	t.Helper()
	tok := &token.Token{
		ID:           id,
		ManageID:     uuid.New().String(),
		Type:         token.TypeWebbug,
		Memo:         "event-test",
		AlertChannel: token.ChannelWebhook,
		WebhookURL:   testutil.Ptr("https://example.com/hook"),
		CreatedIP:    "203.0.113.1",
		CreatedFP:    "abcdef0123456789",
		Metadata:     json.RawMessage(`{}`),
		Enabled:      true,
	}
	require.NoError(t, repo.Insert(context.Background(), tok))
	return tok
}

func TestRepository_InsertAndCount(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()

	tok := seedToken(t, tokRepo, "evtinsert001")

	for range 3 {
		e := &event.Event{
			TokenID:  tok.ID,
			SourceIP: "203.0.113.45",
		}
		require.NoError(t, evtRepo.Insert(ctx, e))
		require.NotZero(t, e.ID)
		require.False(t, e.TriggeredAt.IsZero())
		require.Equal(t, event.NotifyPending, e.NotifyStatus)
	}

	count, err := evtRepo.CountByToken(ctx, tok.ID)
	require.NoError(t, err)
	require.Equal(t, int64(3), count)
}

func TestRepository_InsertTwiceIsOneHit(t *testing.T) {
	t.Parallel()
	const atTheSameTime = 10
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()
	tok := seedToken(t, tokRepo, "evttwice0001")
	hit := event.Event{
		HitID: uuid.NewString(), TokenID: tok.ID, SourceIP: "203.0.113.45",
	}

	results := make(chan error, atTheSameTime)
	for range atTheSameTime {
		go func() {
			again := hit
			results <- evtRepo.Insert(ctx, &again)
		}()
	}
	for range atTheSameTime {
		require.NoError(t, <-results)
	}
	require.NoError(t, evtRepo.Insert(ctx, &hit))

	count, err := evtRepo.CountByToken(ctx, tok.ID)
	require.NoError(t, err)
	require.Equal(t, int64(1), count)
	got, err := tokRepo.GetByID(ctx, tok.ID)
	require.NoError(t, err)
	require.Equal(t, int64(1), got.TriggerCount)
}

func TestRepository_InsertKeepsTheTimeOfTheHit(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()
	tok := seedToken(t, tokRepo, "evttime00001")
	now := time.Now().UTC().Truncate(time.Microsecond)
	anHourAgo := now.Add(-time.Hour)

	for _, at := range []time.Time{now, anHourAgo} {
		hit := &event.Event{
			TokenID: tok.ID, SourceIP: "203.0.113.45", TriggeredAt: at,
		}
		require.NoError(t, evtRepo.Insert(ctx, hit))
		stored, err := evtRepo.GetByID(ctx, hit.ID)
		require.NoError(t, err)
		require.True(t, at.Equal(stored.TriggeredAt), stored.TriggeredAt)
	}

	got, err := tokRepo.GetByID(ctx, tok.ID)
	require.NoError(t, err)
	require.Equal(t, int64(2), got.TriggerCount)
	require.True(t, now.Equal(*got.LastTriggered),
		"a hit that is stored late is not the last one")
}

func TestRepository_InsertRefusesAHitOnADeletedToken(t *testing.T) {
	t.Parallel()
	_, evtRepo := newRepos(t)

	err := evtRepo.Insert(context.Background(), &event.Event{
		TokenID: "evtdeleted01", SourceIP: "203.0.113.45",
	})

	require.Error(t, err)
	require.False(t, core.CanWorkLater(err), err)
}

func TestRepository_InsertStoresLongGeoNames(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()
	tok := seedToken(t, tokRepo, "evtlonggeo01")

	long := strings.Repeat("n", 200)
	e := &event.Event{
		TokenID:   tok.ID,
		SourceIP:  "203.0.113.45",
		GeoRegion: &long,
		GeoCity:   &long,
		GeoASNOrg: &long,
	}
	require.NoError(t, evtRepo.Insert(ctx, e))

	got, err := evtRepo.GetByID(ctx, e.ID)
	require.NoError(t, err)
	require.Equal(t, long, *got.GeoRegion)
	require.Equal(t, long, *got.GeoCity)
	require.Equal(t, long, *got.GeoASNOrg)
}

func TestRepository_InsertStoresTheHighestASN(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()
	tok := seedToken(t, tokRepo, "evthighasn01")
	highest := math.MaxUint32
	e := &event.Event{
		TokenID: tok.ID, SourceIP: "203.0.113.45", GeoASN: &highest,
	}

	require.NoError(t, evtRepo.Insert(ctx, e))

	got, err := evtRepo.GetByID(ctx, e.ID)
	require.NoError(t, err)
	require.Equal(t, highest, *got.GeoASN)
}

func TestRepository_ListByToken_CursorPagination(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()

	tok := seedToken(t, tokRepo, "evtcursor001")

	for i := range 5 {
		e := &event.Event{
			TokenID:   tok.ID,
			SourceIP:  "203.0.113.45",
			UserAgent: testutil.Ptr(string(rune('A' + i))),
		}
		require.NoError(t, evtRepo.Insert(ctx, e))
	}

	page1, err := evtRepo.ListByToken(ctx, tok.ID, event.ListOptions{Limit: 2})
	require.NoError(t, err)
	require.Len(t, page1.Events, 2)
	require.True(t, page1.HasMore)
	require.NotZero(t, page1.NextCursor)
	require.Equal(t, "E", *page1.Events[0].UserAgent, "newest first")

	page2, err := evtRepo.ListByToken(ctx, tok.ID, event.ListOptions{
		Cursor: page1.NextCursor, Limit: 2,
	})
	require.NoError(t, err)
	require.Len(t, page2.Events, 2)
	require.True(t, page2.HasMore)

	page3, err := evtRepo.ListByToken(ctx, tok.ID, event.ListOptions{
		Cursor: page2.NextCursor, Limit: 2,
	})
	require.NoError(t, err)
	require.Len(t, page3.Events, 1)
	require.False(t, page3.HasMore)
	require.Zero(t, page3.NextCursor)
}

func TestRepository_ListByToken_SortsByTimeAcrossPages(t *testing.T) {
	t.Parallel()
	const newest = "newest"
	noon := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	storedInThisOrder := []struct {
		name  string
		since time.Duration
	}{
		{"second", time.Second},
		{newest, 5 * time.Second},
		{"first, stored after an outage", 0},
		{
			"third, a microsecond before the next",
			2*time.Second - time.Microsecond,
		},
		{"fourth, stored first", 2 * time.Second},
		{"fifth, at the same moment", 2 * time.Second},
	}
	sortedByTime := []string{
		newest, "fifth, at the same moment", "fourth, stored first",
		"third, a microsecond before the next", "second",
		"first, stored after an outage",
	}
	for name, perPage := range map[string]int{
		"one per page": 1, "two per page": 2, "all on one": len(sortedByTime),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tokRepo, evtRepo := newRepos(t)
			ctx := context.Background()
			tok := seedToken(t, tokRepo, "evtsorted001")
			other := seedToken(t, tokRepo, "evtsorted002")
			for _, hit := range storedInThisOrder {
				for _, tokenID := range []string{tok.ID, other.ID} {
					require.NoError(t, evtRepo.Insert(ctx, &event.Event{
						TokenID: tokenID, SourceIP: "203.0.113.45",
						UserAgent:   testutil.Ptr(hit.name),
						TriggeredAt: noon.Add(hit.since),
					}))
				}
			}

			var listed []string
			opts := event.ListOptions{Limit: perPage}
			for more := true; more; {
				page, err := evtRepo.ListByToken(ctx, tok.ID, opts)
				require.NoError(t, err)
				require.NotEmpty(t, page.Events)
				for _, evt := range page.Events {
					require.Equal(t, tok.ID, evt.TokenID)
					listed = append(listed, *evt.UserAgent)
				}
				opts.Cursor, more = page.NextCursor, page.HasMore
			}

			require.Equal(t, sortedByTime, listed)
		})
	}
}

func TestRepository_ListByToken_GoesOnBehindAnEventThatIsGone(t *testing.T) {
	t.Parallel()
	const stored, kept, perPage = 40, 20, 15
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()
	tok := seedToken(t, tokRepo, "evtpruned001")
	for range stored {
		require.NoError(t, evtRepo.Insert(ctx, &event.Event{
			TokenID: tok.ID, SourceIP: "203.0.113.45",
		}))
	}
	firstPages, err := evtRepo.ListByToken(
		ctx, tok.ID, event.ListOptions{Limit: 2 * perPage},
	)
	require.NoError(t, err)

	_, err = evtRepo.PruneToLimit(ctx, kept)
	require.NoError(t, err)
	_, err = evtRepo.GetByID(ctx, firstPages.NextCursor.ID)
	require.ErrorIs(t, err, event.ErrNotFound)
	next, err := evtRepo.ListByToken(ctx, tok.ID, event.ListOptions{
		Cursor: firstPages.NextCursor, Limit: perPage,
	})

	require.NoError(t, err)
	require.Len(t, next.Events, kept/10, "the first contacts are still there")
	require.False(t, next.HasMore)
}

func TestRepository_ListByToken_TakesEveryCursorThatCanBeSent(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()
	tok := seedToken(t, tokRepo, "evthighcur01")
	require.NoError(t, evtRepo.Insert(ctx, &event.Event{
		TokenID: tok.ID, SourceIP: "203.0.113.45",
	}))
	for text, events := range map[string]int{
		"0-1": 0,
		"9223372036854775807-9223372036854775807": 1,
	} {
		cursor, err := event.ParseCursor(text)
		require.NoError(t, err)

		page, err := evtRepo.ListByToken(
			ctx, tok.ID, event.ListOptions{Cursor: cursor},
		)

		require.NoError(t, err, text)
		require.Len(t, page.Events, events, text)
	}
}

func TestRepository_FKCascade(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()

	tok := seedToken(t, tokRepo, "evtcascade01")

	for range 3 {
		e := &event.Event{TokenID: tok.ID, SourceIP: "203.0.113.45"}
		require.NoError(t, evtRepo.Insert(ctx, e))
	}

	require.NoError(t, tokRepo.DeleteByManageID(ctx, tok.ManageID))

	count, err := evtRepo.CountByToken(ctx, tok.ID)
	require.NoError(t, err)
	require.Equal(t, int64(0), count, "cascade delete should remove all events")
}

func TestRepository_CountAll(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()

	tok := seedToken(t, tokRepo, "evtcntallall")

	base, err := evtRepo.CountAll(ctx)
	require.NoError(t, err)

	for range 4 {
		require.NoError(t, evtRepo.Insert(ctx, &event.Event{
			TokenID:  tok.ID,
			SourceIP: "203.0.113.99",
		}))
	}

	got, err := evtRepo.CountAll(ctx)
	require.NoError(t, err)
	require.Equal(t, base+4, got)
}

func TestRepository_AttachFingerprint(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()

	tok := seedToken(t, tokRepo, "evtfprint001")

	e := &event.Event{
		TokenID:  tok.ID,
		SourceIP: "203.0.113.45",
		Extra:    json.RawMessage(`{"initial":"value"}`),
	}
	require.NoError(t, evtRepo.Insert(ctx, e))

	fp := json.RawMessage(`{"screen":"1920x1080","tz":"America/Los_Angeles"}`)
	require.NoError(
		t,
		evtRepo.AttachFingerprint(
			ctx,
			tok.ID,
			"203.0.113.45",
			fp,
			time.Now(),
			fingerprintWindow,
		),
	)

	got, err := evtRepo.GetByID(ctx, e.ID)
	require.NoError(t, err)

	var merged map[string]any
	require.NoError(t, json.Unmarshal(got.Extra, &merged))
	require.Equal(t, "value", merged["initial"])
	require.Equal(t, "1920x1080", merged["screen"])
	require.Equal(t, "America/Los_Angeles", merged["tz"])
}

func TestRepository_AttachFingerprint_IgnoresNonObjects(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()
	tok := seedToken(t, tokRepo, "evtfpobject1")

	for _, body := range []string{`[]`, `1`, `null`, `"x"`} {
		t.Run(body, func(t *testing.T) {
			e := &event.Event{
				TokenID:  tok.ID,
				SourceIP: "203.0.113.45",
				Extra:    json.RawMessage(`{"initial":"value"}`),
			}
			require.NoError(t, evtRepo.Insert(ctx, e))

			err := evtRepo.AttachFingerprint(
				ctx,
				tok.ID,
				"203.0.113.45",
				json.RawMessage(body),
				time.Now(),
				fingerprintWindow,
			)
			require.ErrorIs(t, err, event.ErrNotFound)

			got, err := evtRepo.GetByID(ctx, e.ID)
			require.NoError(t, err)
			require.JSONEq(t, `{"initial":"value"}`, string(got.Extra))
		})
	}
}

func TestRepository_AttachFingerprint_KeepsRecordedKeys(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()
	tok := seedToken(t, tokRepo, "evtfpkeepkey")

	e := &event.Event{
		TokenID:  tok.ID,
		SourceIP: "203.0.113.45",
		Extra:    json.RawMessage(`{"kubectl_path":"/api/v1/secrets"}`),
	}
	require.NoError(t, evtRepo.Insert(ctx, e))
	require.NoError(t, evtRepo.AttachFingerprint(
		ctx,
		tok.ID,
		"203.0.113.45",
		json.RawMessage(`{"kubectl_path":"/healthz","tz":"UTC"}`),
		time.Now(),
		fingerprintWindow,
	))

	got, err := evtRepo.GetByID(ctx, e.ID)
	require.NoError(t, err)
	require.JSONEq(
		t,
		`{"kubectl_path":"/api/v1/secrets","tz":"UTC"}`,
		string(got.Extra),
		"a visitor must not be able to rewrite what the server recorded",
	)
}

func TestRepository_AttachFingerprint_BoundsOneEvent(t *testing.T) {
	const (
		posts     = 20
		postBytes = 60_000
	)
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()
	tok := seedToken(t, tokRepo, "evtfpbounded")

	e := &event.Event{TokenID: tok.ID, SourceIP: "203.0.113.45"}
	require.NoError(t, evtRepo.Insert(ctx, e))
	attached := 0
	for i := range posts {
		body := fmt.Sprintf(
			`{"k%d":%q}`, i, strings.Repeat("a", postBytes),
		)
		if err := evtRepo.AttachFingerprint(
			ctx,
			tok.ID,
			"203.0.113.45",
			json.RawMessage(body),
			time.Now(),
			fingerprintWindow,
		); err == nil {
			attached++
		}
	}

	require.Equal(t, 1, attached)
	got, err := evtRepo.GetByID(ctx, e.ID)
	require.NoError(t, err)
	require.Less(t, len(got.Extra), 2*postBytes)
}

func TestRepository_AttachFingerprint_NoMatch(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()

	tok := seedToken(t, tokRepo, "evtfpnomtch1")

	fp := json.RawMessage(`{"screen":"1024x768"}`)
	err := evtRepo.AttachFingerprint(
		ctx,
		tok.ID,
		"203.0.113.45",
		fp,
		time.Now(),
		fingerprintWindow,
	)
	require.ErrorIs(t, err, event.ErrNotFound)
}

func TestRepository_AttachFingerprint_FindsTheVisitItCameFrom(t *testing.T) {
	t.Parallel()
	const toSecondVisit = 10 * time.Second
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()
	tok := seedToken(t, tokRepo, "evtfpvisits1")
	firstVisit := time.Now().Add(-time.Hour)
	store := func(at time.Time) (eventID int64) {
		e := &event.Event{
			TokenID: tok.ID, SourceIP: "203.0.113.45", TriggeredAt: at,
		}
		require.NoError(t, evtRepo.Insert(ctx, e))
		return e.ID
	}
	secondID := store(firstVisit.Add(toSecondVisit))
	firstIDStoredLate := store(firstVisit)
	attach := func(sentAfter time.Duration, fingerprint string) error {
		return evtRepo.AttachFingerprint(
			ctx,
			tok.ID,
			"203.0.113.45",
			json.RawMessage(fingerprint),
			firstVisit.Add(sentAfter),
			fingerprintWindow,
		)
	}

	require.NoError(t, attach(time.Second, `{"visit":1}`))
	require.NoError(t, attach(toSecondVisit+time.Second, `{"visit":2}`))
	require.ErrorIs(t, attach(-time.Second, `{"a":1}`), event.ErrNotFound)
	tooLate := toSecondVisit + fingerprintWindow + time.Second
	require.ErrorIs(t, attach(tooLate, `{"a":1}`), event.ErrNotFound)

	for id, fingerprint := range map[int64]string{
		firstIDStoredLate: `{"visit":1}`,
		secondID:          `{"visit":2}`,
	} {
		got, err := evtRepo.GetByID(ctx, id)
		require.NoError(t, err)
		require.JSONEq(t, fingerprint, string(got.Extra))
	}
}

func TestRepository_UpdateNotifyStatus(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()

	tok := seedToken(t, tokRepo, "evtnotify001")

	e := &event.Event{TokenID: tok.ID, SourceIP: "203.0.113.45"}
	require.NoError(t, evtRepo.Insert(ctx, e))
	require.Equal(t, event.NotifyPending, e.NotifyStatus)

	now := time.Now()
	require.NoError(
		t,
		evtRepo.UpdateNotifyStatus(ctx, e, event.NotifySent, &now),
	)

	got, err := evtRepo.GetByID(ctx, e.ID)
	require.NoError(t, err)
	require.Equal(t, event.NotifySent, got.NotifyStatus)
	require.NotNil(t, got.NotifiedAt)
}

func TestRepository_PruneToLimit(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()

	tokA := seedToken(t, tokRepo, "evtpruneaaa1")
	tokB := seedToken(t, tokRepo, "evtprunebbb1")

	for range 5 {
		require.NoError(
			t,
			evtRepo.Insert(
				ctx,
				&event.Event{TokenID: tokA.ID, SourceIP: "203.0.113.10"},
			),
		)
	}
	for range 7 {
		require.NoError(
			t,
			evtRepo.Insert(
				ctx,
				&event.Event{TokenID: tokB.ID, SourceIP: "203.0.113.20"},
			),
		)
	}

	deleted, err := evtRepo.PruneToLimit(ctx, 3)
	require.NoError(t, err)
	require.Equal(
		t,
		int64((5-3)+(7-3)),
		deleted,
		"should delete 2 from A and 4 from B",
	)

	cntA, err := evtRepo.CountByToken(ctx, tokA.ID)
	require.NoError(t, err)
	require.Equal(t, int64(3), cntA)

	cntB, err := evtRepo.CountByToken(ctx, tokB.ID)
	require.NoError(t, err)
	require.Equal(t, int64(3), cntB)
}

func TestRepository_PruneToLimit_KeepsNewest(t *testing.T) {
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()

	tok := seedToken(t, tokRepo, "evtprunekeep")

	var ids []int64
	for i := range 5 {
		e := &event.Event{
			TokenID:   tok.ID,
			SourceIP:  "203.0.113.45",
			UserAgent: testutil.Ptr(string(rune('A' + i))),
		}
		require.NoError(t, evtRepo.Insert(ctx, e))
		ids = append(ids, e.ID)
		time.Sleep(2 * time.Millisecond)
	}

	_, err := evtRepo.PruneToLimit(ctx, 2)
	require.NoError(t, err)

	cnt, err := evtRepo.CountByToken(ctx, tok.ID)
	require.NoError(t, err)
	require.Equal(t, int64(2), cnt)

	_, err = evtRepo.GetByID(ctx, ids[4])
	require.NoError(t, err, "newest should be kept")
	_, err = evtRepo.GetByID(ctx, ids[3])
	require.NoError(t, err, "second-newest should be kept")
	_, err = evtRepo.GetByID(ctx, ids[0])
	require.ErrorIs(t, err, event.ErrNotFound, "oldest should be deleted")
}

func TestRepository_PruneToLimit_KeepsFirstContact(t *testing.T) {
	const limit = 20
	t.Parallel()
	tokRepo, evtRepo := newRepos(t)
	ctx := context.Background()
	tok := seedToken(t, tokRepo, "evtprunefrst")

	first := &event.Event{TokenID: tok.ID, SourceIP: "198.51.100.7"}
	require.NoError(t, evtRepo.Insert(ctx, first))
	var newest *event.Event
	for range 3 * limit {
		newest = &event.Event{TokenID: tok.ID, SourceIP: "203.0.113.45"}
		require.NoError(t, evtRepo.Insert(ctx, newest))
	}

	_, err := evtRepo.PruneToLimit(ctx, limit)
	require.NoError(t, err)

	count, err := evtRepo.CountByToken(ctx, tok.ID)
	require.NoError(t, err)
	require.Equal(t, int64(limit), count)
	_, err = evtRepo.GetByID(ctx, first.ID)
	require.NoError(t, err, "a later flood must not erase the first intruder")
	_, err = evtRepo.GetByID(ctx, newest.ID)
	require.NoError(t, err, "the newest event must survive as well")

	deleted, err := evtRepo.PruneToLimit(ctx, limit)
	require.NoError(t, err)
	require.Zero(t, deleted, "a second sweep has nothing left to delete")
}

func TestRepository_PruneToLimit_RejectsZero(t *testing.T) {
	t.Parallel()
	_, evtRepo := newRepos(t)

	_, err := evtRepo.PruneToLimit(context.Background(), 0)
	require.Error(t, err)
}
