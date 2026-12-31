/*
©AngelaMos | 2026
alerts_test.go

Tests for which stories watch sends to the webhook, and how often

Every test runs whole watch cycles against feeds and a webhook of its own. The
webhook can refuse requests, and passHours makes the stored news older.

Tests:
  A refused alert and a story beyond the cap wait for a later cycle
  A waiting alert expires together with its story, and the log says so once
  A story is sent once, and once more when CISA lists one of its CVEs
  What was fetched since watch first ran with a webhook is new, however old it is
  Without a webhook, stories are only counted
  watch --once fails if an alert was not delivered or every feed failed
  The log names what failed, but never the address of the webhook

Connects to:
  watch.go (cmd) - the code under test
  harness_test.go - has the feeds, the webhook, and passHours
*/

package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

const alertEverything = "\n  notify_min_score: 0\n"

func alertLab(t *testing.T, watchConfig string, outlets ...string) (*lab, *webhook) {
	t.Helper()
	l := newLab(t, outlets...)
	hook := newWebhook(t)
	l.configure("watch:\n  webhook_url: " + hook.url + watchConfig)
	return l, hook
}

func TestRefusedAlertIsSentInTheNextCycle(t *testing.T) {
	l, hook := alertLab(t, alertEverything, "alpha")
	set(t, &watchNoEnrich, true)
	set(t, &watchOnce, true)
	hook.refuse = 1
	l.publish("alpha", story{"Critical story", "https://alpha.example/1", "", hoursAgo(1)})

	if out, err := l.run(runWatch); err == nil {
		t.Errorf("the only alert was refused and watch --once reported success\n%s", out)
	}
	for range 2 {
		l.passHours(1)
		l.watchCycle()
	}
	if got := hook.titles(); !slices.Equal(got, []string{"Critical story"}) {
		t.Errorf("delivered %q after one refusal and two healthy cycles, want the story once", got)
	}
}

func TestStoryStoredByAManualScrapeStillAlerts(t *testing.T) {
	l, hook := alertLab(t, alertEverything, "alpha")
	set(t, &watchNoEnrich, true)
	set(t, &scrapeNoEnrich, true)
	l.watchCycle()
	l.passHours(1)

	l.publish("alpha", story{"Critical story", "https://alpha.example/1", "", hoursAgo(1)})
	l.mustRun(runScrape)
	l.passHours(1)

	l.watchCycle()
	if got := hook.titles(); !slices.Equal(got, []string{"Critical story"}) {
		t.Errorf("delivered %q, want the story that the scrape stored first", got)
	}
}

func TestWatchWithoutAWebhookLeavesAlertsToTheDaemonThatHasOne(t *testing.T) {
	l, hook := alertLab(t, alertEverything, "alpha")
	set(t, &watchNoEnrich, true)
	l.watchCycle()
	l.passHours(1)

	l.publish("alpha", story{"Critical story", "https://alpha.example/1", "", hoursAgo(1)})
	l.configure("watch:" + alertEverything)
	if out := l.watchCycle(); !strings.Contains(out, "1 notable") {
		t.Errorf("the story is not counted as notable:\n%s", out)
	}
	l.passHours(1)

	l.configure("watch:\n  webhook_url: " + hook.url + alertEverything)
	l.watchCycle()
	if got := hook.titles(); !slices.Equal(got, []string{"Critical story"}) {
		t.Errorf("delivered %q, want the story that a cycle without a webhook saw first", got)
	}
}

func TestFirstWatchDoesNotAlertStoriesStoredBefore(t *testing.T) {
	l, hook := alertLab(t, alertEverything, "alpha")
	set(t, &watchNoEnrich, true)
	set(t, &scrapeNoEnrich, true)
	old := story{"Read last week", "https://alpha.example/1", "", hoursAgo(2)}
	l.publish("alpha", old)
	l.mustRun(runScrape)
	l.passHours(1)

	l.watchCycle()
	l.passHours(1)
	l.publish("alpha", old, story{"Breaking now", "https://alpha.example/2", "", hoursAgo(0)})
	l.watchCycle()
	if got := hook.titles(); !slices.Equal(got, []string{"Breaking now"}) {
		t.Errorf("delivered %q, want only the story that arrived while watch was running", got)
	}
}

func TestStoriesBeyondTheCapWaitForTheNextCycle(t *testing.T) {
	l, hook := alertLab(t, "\n  notify_min_score: 0.37\n  notify_max_items: 2\n", "alpha")
	set(t, &watchNoEnrich, true)
	var stories []story
	for i := range 5 {
		stories = append(stories, story{fmt.Sprintf("Story %d", i), fmt.Sprintf("https://alpha.example/%d", i), "", hoursAgo(1)})
	}
	l.publish("alpha", stories...)

	first := l.watchCycle()
	if len(hook.titles()) != 2 {
		t.Fatalf("delivered %q in the first cycle, want the cap of 2", hook.titles())
	}
	if !strings.Contains(first, "3 more") {
		t.Errorf("the log does not mention the 3 stories that have to wait:\n%s", first)
	}
	for range 3 {
		l.passHours(6)
		l.watchCycle()
	}
	got := hook.titles()
	slices.Sort(got)
	want := []string{"Story 0", "Story 1", "Story 2", "Story 3", "Story 4"}
	if !slices.Equal(got, want) {
		t.Errorf("delivered %q, want each of the five once, although their scores fell while they waited", got)
	}
}

func (l *lab) refusedCycle() string {
	l.t.Helper()
	set(l.t, &watchOnce, true)
	out, err := l.run(runWatch)
	if err == nil {
		l.t.Fatalf("the webhook refused the alert and watch --once reported success\n%s", out)
	}
	return out
}

func TestAlertsThatWaitPastTheLookbackAreReportedOnce(t *testing.T) {
	for _, tc := range []struct {
		name    string
		between func(l *lab)
	}{
		{"watch sees the story leave", func(*lab) {}},
		{"a manual scrape sees it leave first", func(l *lab) { l.mustRun(runScrape) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, hook := alertLab(t, "\n  notify_min_score: 0\n  notify_max_items: 1\n", "alpha")
			set(t, &watchNoEnrich, true)
			set(t, &scrapeNoEnrich, true)
			l.publish("alpha",
				story{"Router flaw patched", "https://alpha.example/1", "", hoursAgo(1)},
				story{"Bank breach disclosed", "https://alpha.example/2", "", hoursAgo(1)},
				story{"Botnet taken down", "https://alpha.example/3", "", hoursAgo(1)},
			)
			hook.refuse = 1
			l.refusedCycle()
			l.passHours(100)
			if out := l.watchCycle(); strings.Contains(out, "expired") || !strings.Contains(out, "2 more notable stories wait") {
				t.Errorf("two stories are still within the lookback:\n%s", out)
			}

			l.passHours(69)
			tc.between(l)
			if out := l.watchCycle(); !strings.Contains(out, "2 waiting alerts expired") {
				t.Errorf("two alerts can no longer be sent and the log does not say so:\n%s", out)
			}
			if out := l.watchCycle(); strings.Contains(out, "expired") {
				t.Errorf("the same alerts expired twice:\n%s", out)
			}
			if got := hook.titles(); len(got) != 1 {
				t.Errorf("delivered %q, want only the one that was sent in time", got)
			}
		})
	}
}

func TestAnAlertLivesAsLongAsTheNewestArticleOfItsStory(t *testing.T) {
	l, hook := alertLab(t, "", "alpha", "bravo")
	l.intel.set(&l.intel.kev, kevCatalog(routerCVE))
	hook.refuse = 3
	l.publish("alpha", story{"Router zero-day", "https://alpha.example/1", routerCVE, hoursAgo(1)})
	l.refusedCycle()

	l.passHours(60)
	l.publish("bravo", story{"Router bug still exploited", "https://bravo.example/1", routerCVE, hoursAgo(1)})
	l.refusedCycle()

	l.passHours(120)
	if out := l.refusedCycle(); strings.Contains(out, "expired") {
		t.Errorf("only the first article is older than the lookback:\n%s", out)
	}
	l.watchCycle()
	if got := hook.titles(); !slices.Equal(got, []string{"Router bug still exploited"}) {
		t.Errorf("delivered %q, want the story once", got)
	}

	l.passHours(169)
	if out := l.watchCycle(); strings.Contains(out, "expired") {
		t.Errorf("the alert was sent and cannot expire:\n%s", out)
	}
}

func TestStoryAlertsOnceWhenMoreOutletsPickItUp(t *testing.T) {
	outlets := []string{"alpha", "bravo", "charlie", "delta"}
	l, hook := alertLab(t, "", outlets...)
	l.intel.set(&l.intel.kev, kevCatalog(routerCVE))
	for _, outlet := range outlets {
		l.publish(outlet, story{"Router zero-day, reported by " + outlet, "https://" + outlet + ".example/1", routerCVE, hoursAgo(1)})
		l.watchCycle()
		l.passHours(1)
	}
	if got := hook.titles(); len(got) != 1 {
		t.Errorf("one story carried by four outlets sent %d alerts: %q", len(got), got)
	}
}

func TestStoryStaysAlertedAfterItsFirstArticleAgesOut(t *testing.T) {
	l, hook := alertLab(t, "", "alpha", "bravo")
	l.intel.set(&l.intel.kev, kevCatalog(routerCVE))
	l.publish("alpha", story{"Router zero-day", "https://alpha.example/1", routerCVE, hoursAgo(1)})
	l.watchCycle()

	l.passHours(60)
	l.publish("bravo", story{"Router bug still exploited", "https://bravo.example/1", routerCVE, hoursAgo(1)})
	l.watchCycle()

	l.passHours(120)
	l.watchCycle()
	if got := hook.titles(); len(got) != 1 {
		t.Errorf("sent %d alerts: %q, want none after the first article left the clustering window", len(got), got)
	}
}

func TestKEVListingOfAKnownCVERaisesAnAlert(t *testing.T) {
	cases := []struct {
		name      string
		published time.Time
		cvss      float64
		before    int
	}{
		{"story was below the alert threshold", hoursAgo(60), 6.5, 0},
		{"story was alerted without KEV", hoursAgo(1), 9.8, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, hook := alertLab(t, "\n  notify_min_score: 0.4\n", "alpha", "cisa")
			l.intel.set(&l.intel.record, cveRecord(tc.cvss, "a flaw"))
			l.publish("alpha", story{"Acme patches router flaw", "https://alpha.example/1", routerCVE, tc.published})
			first := l.watchCycle()
			if len(hook.titles()) != tc.before {
				t.Fatalf("delivered %q in the first cycle, want %d\n%s", hook.titles(), tc.before, first)
			}

			l.passHours(1)
			l.intel.set(&l.intel.kev, kevCatalog(routerCVE))
			second := l.watchCycle()
			if len(hook.alerts) != tc.before+1 || !hook.alerts[len(hook.alerts)-1].IsKEV {
				t.Fatalf("alerts = %+v, want one more with is_kev set\n%s", hook.alerts, second)
			}

			l.passHours(1)
			l.publish("cisa", story{"CISA Adds One Known Exploited Vulnerability to Catalog", "https://cisa.example/1", routerCVE, hoursAgo(0)})
			l.watchCycle()
			if len(hook.alerts) != tc.before+1 {
				t.Errorf("alerts = %+v, want the KEV listing reported once", hook.alerts)
			}
		})
	}
}

func TestKEVAlertDoesNotNeedTheCVERecord(t *testing.T) {
	l, hook := alertLab(t, "", "alpha")
	l.intel.set(&l.intel.record, answer{status: http.StatusForbidden})
	l.intel.set(&l.intel.kev, kevCatalog(routerCVE))
	l.publish("alpha", story{"Acme router flaw", "https://alpha.example/1", routerCVE, hoursAgo(30)})

	out := l.watchCycle()
	if len(hook.alerts) != 1 || !hook.alerts[0].IsKEV {
		t.Errorf("alerts = %+v, want one with is_kev: only the CVE record was unavailable\n%s", hook.alerts, out)
	}
	if !strings.Contains(out, "status 403") {
		t.Errorf("the log does not say why enrichment failed:\n%s", out)
	}
}

func TestItemPublishedBeforeTheLookbackAlertsWhenFirstFetched(t *testing.T) {
	for _, days := range []int{6, 8, 30} {
		t.Run(fmt.Sprintf("published %d days ago", days), func(t *testing.T) {
			l, hook := alertLab(t, alertEverything, "alpha")
			set(t, &watchNoEnrich, true)
			l.publish("alpha", story{"Backfilled advisory", "https://alpha.example/1", "", hoursAgo(days * 24)})
			l.watchCycle()
			if len(hook.titles()) != 1 {
				t.Errorf("delivered %q, want the advisory", hook.titles())
			}
			if digest := l.mustRun(runDigest); !strings.Contains(digest, "Backfilled advisory") {
				t.Errorf("the digest does not have the advisory:\n%s", digest)
			}
		})
	}
}

func TestFollowUpByTheSameOutletIsNotNotable(t *testing.T) {
	l, hook := alertLab(t, "", "solo", "alpha", "bravo", "charlie")
	set(t, &watchNoEnrich, true)
	l.publish("solo",
		story{"Acme flaw disclosed", "https://solo.example/1", routerCVE, hoursAgo(3)},
		story{"Vendor answers questions", "https://solo.example/2", routerCVE, hoursAgo(1)},
	)
	for i, outlet := range []string{"alpha", "bravo", "charlie"} {
		l.publish(outlet, story{"Bank breach exposes customer records", "https://" + outlet + ".example/1", "", hoursAgo(1 + 12*i)})
	}
	l.watchCycle()
	if got := hook.titles(); len(got) != 0 {
		t.Errorf("delivered %q, although no story has cross-outlet momentum", got)
	}
	digest := l.mustRun(runDigest)
	if !strings.Contains(digest, "## 1. Bank breach") {
		t.Errorf("a story carried by three outlets does not lead the digest:\n%s", digest)
	}
}

func TestWatchWithoutAWebhookOnlyCounts(t *testing.T) {
	l := newLab(t, "alpha")
	set(t, &watchNoEnrich, true)
	l.configure("watch:\n  notify_max_items: 1" + alertEverything)
	l.publish("alpha",
		story{"Router flaw patched", "https://alpha.example/1", "", hoursAgo(1)},
		story{"Bank breach disclosed", "https://alpha.example/2", "", hoursAgo(1)},
	)
	out := l.watchCycle()
	if !strings.Contains(out, "watch.webhook_url is not set") {
		t.Errorf("no webhook is configured and the log does not say so:\n%s", out)
	}
	if !strings.Contains(out, "2 notable") || strings.Contains(out, "next cycle") {
		t.Errorf("the log should count both stories and not promise a delivery:\n%s", out)
	}
}

func TestAddingAWebhookDoesNotSendStoriesAlreadyLogged(t *testing.T) {
	l := newLab(t, "alpha")
	set(t, &watchNoEnrich, true)
	l.configure("watch:" + alertEverything)
	old := story{"Logged yesterday", "https://alpha.example/1", "", hoursAgo(1)}
	l.publish("alpha", old)
	if out := l.watchCycle(); !strings.Contains(out, "1 notable") {
		t.Fatalf("the story is not counted as notable:\n%s", out)
	}

	hook := newWebhook(t)
	l.configure("watch:\n  webhook_url: " + hook.url + alertEverything)
	l.passHours(24)
	l.publish("alpha", old, story{"Breaking now", "https://alpha.example/2", "", hoursAgo(0)})
	l.watchCycle()
	if got := hook.titles(); !slices.Equal(got, []string{"Breaking now"}) {
		t.Errorf("delivered %q, want only the story found after the webhook was added", got)
	}
}

func TestWatchReportsWhatItCouldNotStore(t *testing.T) {
	l := newLab(t, "alpha", "broken")
	set(t, &watchNoEnrich, true)
	l.publish("alpha",
		story{"No link here", "", "", hoursAgo(1)},
		story{"Good one", "https://alpha.example/1", "", hoursAgo(1)},
	)
	l.publishRaw("broken", "<!doctype html><html><body>maintenance</body></html>")
	out := l.watchCycle()
	if !strings.Contains(out, "skipped 1 item") {
		t.Errorf("one item could not be stored and the log does not say so:\n%s", out)
	}
	if !strings.Contains(out, "broken: parse:") {
		t.Errorf("one source failed and the log does not say why:\n%s", out)
	}
}

func TestWatchOnceFailsWhenEverySourceFailsButStillSendsWhatIsWaiting(t *testing.T) {
	l, hook := alertLab(t, alertEverything, "alpha", "broken")
	set(t, &watchNoEnrich, true)
	set(t, &watchOnce, true)
	l.publishRaw("broken", "maintenance")
	l.watchCycle()

	hook.refuse = 1
	l.publish("alpha", story{"Critical story", "https://alpha.example/1", "", hoursAgo(1)})
	if out, err := l.run(runWatch); err == nil {
		t.Fatalf("the webhook refused the alert and watch --once reported success\n%s", out)
	}

	l.publishRaw("alpha", "maintenance")
	if out, err := l.run(runWatch); err == nil {
		t.Errorf("no source could be read and watch --once reported success\n%s", out)
	}
	if got := hook.titles(); !slices.Equal(got, []string{"Critical story"}) {
		t.Errorf("delivered %q, want the alert that was waiting", got)
	}
}

func TestWebhookURLStaysOutOfTheLog(t *testing.T) {
	const token = "SECRETTOKEN"
	for _, tc := range []struct{ name, url, reason string }{
		{"nobody listens", "http://127.0.0.1:1/services/" + token, "connection refused"},
		{"no scheme", "hooks.slack.example/services/" + token, "http"},
		{"no host", "https:///services/" + token, "host"},
		{"control character", "https://hooks.slack.example/services/" + token + "\x7f", "invalid control character"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t, "alpha")
			set(t, &watchNoEnrich, true)
			set(t, &watchOnce, true)
			l.configure(fmt.Sprintf("watch:\n  webhook_url: %q%s", tc.url, alertEverything))
			l.publish("alpha", story{"Critical story", "https://alpha.example/1", "", hoursAgo(1)})
			out, err := l.run(runWatch)
			if err == nil {
				t.Fatalf("%s: no error", tc.name)
			}
			printed := out + err.Error()
			if strings.Contains(printed, token) {
				t.Errorf("the webhook's credential was printed:\n%s", printed)
			}
			if !strings.Contains(printed, tc.reason) {
				t.Errorf("the output does not say why it failed, want %q:\n%s", tc.reason, printed)
			}
		})
	}
}

func TestRedirectedWebhookIsNotADelivery(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			l := newLab(t, "alpha")
			set(t, &watchNoEnrich, true)
			set(t, &watchOnce, true)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/hook" {
					http.Redirect(w, r, "/moved", status)
					return
				}
				_, _ = io.WriteString(w, `{"name":"alerts"}`)
			}))
			defer srv.Close()
			l.configure("watch:\n  webhook_url: " + srv.URL + "/hook" + alertEverything)
			l.publish("alpha", story{"Critical story", "https://alpha.example/1", "", hoursAgo(1)})
			out, err := l.run(runWatch)
			if err == nil || strings.Contains(out, "notified") {
				t.Errorf("err = %v, the webhook never received the alert\n%s", err, out)
			}
		})
	}
}
