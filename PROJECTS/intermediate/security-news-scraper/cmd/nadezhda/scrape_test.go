/*
©AngelaMos | 2026
scrape_test.go

Tests for scrape, and for the commands that show or refresh what it stored

Tests:
  scrape fails if it is interrupted or every feed failed, but not for one feed
  An interrupted scrape keeps the last clusters and says how far it came
  scrape, enrich, and watch say which lookups failed, why, and what still waits
  A story that two outlets carry is one cluster
  A bulletin that names several CVEs keeps the stories about them apart
  A feed is cut to its newest 1,000 items, and undated items go by fetch time
  A KEV listing and an EPSS score do not wait for a new CVE record
  Every request for feeds and CVEs has the configured User-Agent
  Control characters from outside never reach the terminal

Connects to:
  scrape.go, enrich.go (cmd), cve.go, list.go (cmd), digest.go - under test
  harness_test.go, ideate_test.go - have the lab and the model
*/

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/cve"
	"github.com/CarterPerez-dev/nadezhda/internal/fetch"
	"github.com/CarterPerez-dev/nadezhda/internal/source"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

func TestScrapeFailsOnlyWhenEverySourceFails(t *testing.T) {
	l := newLab(t, "alpha", "broken")
	set(t, &scrapeNoEnrich, true)
	l.publish("alpha", story{"Router flaw", "https://alpha.example/1", "", hoursAgo(1)})
	l.publishRaw("broken", "maintenance")
	l.mustRun(runScrape)

	l.publishRaw("alpha", "maintenance")
	out, err := l.run(runScrape)
	if err == nil {
		t.Error("no source could be read and scrape reported success")
	}
	for _, want := range []string{"alpha: parse:", "broken: parse:"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not have %q:\n%s", want, out)
		}
	}
}

func TestSourceThatAnswersWithAnErrorMessageFails(t *testing.T) {
	l := newLab(t, "alpha", "quiet")
	set(t, &scrapeNoEnrich, true)
	l.publishRaw("alpha", errorMessage)
	out := l.mustRun(runScrape)
	for _, want := range []string{"alpha: parse:", "(1 failed)"} {
		if !strings.Contains(out, want) {
			t.Errorf("alpha sent an error message and quiet an empty feed, and the output does not have %q:\n%s", want, out)
		}
	}

	l.publishRaw("quiet", errorMessage)
	if out, err := l.run(runScrape); err == nil {
		t.Errorf("no source sent a feed and scrape reported success:\n%s", out)
	}
}

func TestStoryInSeveralOutletsIsOneClusterAndLeadsTheDigest(t *testing.T) {
	l := newLab(t, "alpha", "bravo", "charlie")
	set(t, &scrapeNoEnrich, true)
	l.publish("alpha",
		story{"Voya Financial Discloses Data Breach Impacting Thousands", "https://alpha.example/1", "", hoursAgo(2)},
		story{"Singapore healthcare data breach impacts 1.1 million people", "https://alpha.example/2", "", hoursAgo(1)},
	)
	l.publish("bravo", story{"Financial services giant Voya discloses data breach affecting advisors", "https://bravo.example/1", "", hoursAgo(1)})
	l.publish("charlie", story{"KFC Japan warns of data breach affecting up to 17.45 million customers", "https://charlie.example/1", "", hoursAgo(1)})

	if out, want := l.mustRun(runScrape), "3 clusters (1 multi-source, largest 2)"; !strings.Contains(out, want) {
		t.Errorf("scrape does not print %q:\n%s", want, out)
	}
	if digest := l.mustRun(runDigest); !strings.Contains(digest, "## 1. Financial services giant Voya") || !strings.Contains(digest, "2 outlet(s): alpha, bravo") {
		t.Errorf("the story of two outlets does not lead the digest:\n%s", digest)
	}

	l.configure("cluster:\n  title_match_threshold: 100\n")
	if out, want := l.mustRun(runScrape), "4 clusters (0 multi-source, largest 1)"; !strings.Contains(out, want) {
		t.Errorf("scrape with a threshold that no pair reaches does not print %q:\n%s", want, out)
	}
}

func TestInterruptedScrapeIsAnError(t *testing.T) {
	for name, request := range map[string]string{
		"while it reads the feeds": "http://127.0.0.1:",
		"while it looks up CVEs":   cve.KEVEndpoint,
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, "alpha")
			l.publish("alpha", story{"Router flaw", "https://alpha.example/1", routerCVE, hoursAgo(1)})
			if out, err := l.interruptAt(request, runScrape); !errors.Is(err, context.Canceled) {
				t.Errorf("err = %v, want context canceled\n%s", err, out)
			}
		})
	}
}

func TestInterruptedScrapeKeepsTheLastClusters(t *testing.T) {
	l := newLab(t, "alpha")
	set(t, &scrapeNoEnrich, true)
	l.publish("alpha", story{"Router flaw", "https://alpha.example/1", "", hoursAgo(1)})
	l.mustRun(runScrape)
	l.passHours(24 * 8)
	if out, err := l.interruptAt("http://127.0.0.1:", runScrape); err == nil {
		t.Fatalf("the interrupted scrape reported success\n%s", out)
	}
	if out := l.mustRun(runDigest); !strings.Contains(out, "Router flaw") {
		t.Errorf("the interrupted scrape replaced the clusters:\n%s", out)
	}
}

func TestOversizedFeedIsCutToItsNewestItems(t *testing.T) {
	const limit, excess = 1000, 5
	l := newLab(t, "alpha")
	set(t, &scrapeNoEnrich, true)
	set(t, &watchNoEnrich, true)
	oldestFirst := make([]story, limit+excess)
	for i := range oldestFirst {
		oldestFirst[i] = story{fmt.Sprintf("Story %d", i), fmt.Sprintf("https://alpha.example/%d", i), "", hoursAgo(len(oldestFirst) - i)}
	}
	l.publish("alpha", oldestFirst...)
	for name, out := range map[string]string{"scrape": l.mustRun(runScrape), "watch": l.watchCycle()} {
		if want := fmt.Sprintf("alpha: read only the newest %d of %d items", limit, limit+excess); !strings.Contains(out, want) {
			t.Errorf("%s does not print %q:\n%s", name, want, out)
		}
	}

	set(t, &listLimit, 0)
	out := l.mustRun(runList)
	for title, want := range map[string]bool{
		fmt.Sprintf(" Story %d\n", limit+excess-1): true,
		fmt.Sprintf(" Story %d\n", excess):         true,
		fmt.Sprintf(" Story %d\n", excess-1):       false,
	} {
		if strings.Contains(out, title) != want {
			t.Errorf("%q in the list = %v, want %v", title, !want, want)
		}
	}
}

func TestCommandsReportFailedLookups(t *testing.T) {
	const (
		noRecord = "1 CVE record waits for the next run, 1 lookup failed, last: cve: "
		noScore  = "1 EPSS score waits for the next run, 1 request failed, last: cve: "
	)
	cases := []struct {
		name  string
		fail  func(l *lab)
		wants []string
	}{
		{"CVE record", func(l *lab) { l.intel.set(&l.intel.record, answer{status: http.StatusForbidden}) }, []string{noRecord, "status 403"}},
		{"CVE List that asks for a break", func(l *lab) {
			l.intel.set(&l.intel.record, answer{status: http.StatusTooManyRequests, retryAfter: "3600"})
		}, []string{noRecord, "status 429, retry after 1h0m0s"}},
		{"error message for a CVE record", func(l *lab) { l.intel.set(&l.intel.record, ok(errorMessage)) }, []string{noRecord, "not the record of " + routerCVE}},
		{"EPSS", func(l *lab) { l.intel.set(&l.intel.epss, answer{status: http.StatusServiceUnavailable}) }, []string{noScore, "status 503"}},
		{"error message for EPSS", func(l *lab) { l.intel.set(&l.intel.epss, ok(errorMessage)) }, []string{noScore, "no list of scores"}},
		{"error status in an EPSS answer", func(l *lab) {
			l.intel.set(&l.intel.epss, ok(`{"status":"error","status-code":403,"message":"an API key is required","data":[]}`))
		}, []string{noScore, "status 403", "an API key is required"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t, "alpha")
			tc.fail(l)
			l.publish("alpha", story{"Router flaw", "https://alpha.example/1", routerCVE, hoursAgo(1)})
			for name, out := range map[string]string{
				"scrape": l.mustRun(runScrape),
				"enrich": l.mustRun(runEnrich),
				"watch":  l.watchCycle(),
			} {
				for _, want := range tc.wants {
					if !strings.Contains(out, want) {
						t.Errorf("%s does not print %q:\n%s", name, want, out)
					}
				}
			}
		})
	}
}

const sixCVEs = "CVE-2026-1001 CVE-2026-1002 CVE-2026-1003 CVE-2026-1004 CVE-2026-1005 CVE-2026-1006"

func TestCommandsSayWhatWaitsForEachSourceAndWhy(t *testing.T) {
	l := newLab(t, "alpha")
	l.intel.set(&l.intel.record, answer{status: http.StatusForbidden})
	l.intel.set(&l.intel.epss, answer{status: http.StatusServiceUnavailable})
	l.publish("alpha", story{"Router flaws", "https://alpha.example/1", sixCVEs, hoursAgo(1)})
	const (
		records = "6 CVE records wait for the next run, 3 lookups failed, last: cve: GET " + cve.CVEListEndpoint
		scores  = "6 EPSS scores wait for the next run"
	)
	scrape := l.mustRun(runScrape)
	if want := scores + ", 1 request failed, last: cve: GET " + cve.EPSSEndpoint; !strings.Contains(scrape, want) {
		t.Errorf("scrape does not print %q:\n%s", want, scrape)
	}
	for name, out := range map[string]string{"scrape": scrape, "enrich": l.mustRun(runEnrich), "watch": l.watchCycle()} {
		for waiting, reason := range map[string]string{records: "status 403", scores: "status 503"} {
			_, line, _ := strings.Cut(out, waiting)
			line, _, _ = strings.Cut(line, "\n")
			if !strings.HasSuffix(line, reason) {
				t.Errorf("%s does not print %q with the reason %q:\n%s", name, waiting, reason, out)
			}
		}
	}
}

func TestScrapeSaysHowLongToWaitWhateverFailedBefore(t *testing.T) {
	l := newLab(t, "alpha")
	l.intel.records = map[string]answer{"CVE-2026-1006": {status: http.StatusForbidden}}
	l.intel.set(&l.intel.record, answer{status: http.StatusTooManyRequests, retryAfter: "3600"})
	l.publish("alpha", story{"Router flaws", "https://alpha.example/1", sixCVEs, hoursAgo(1)})
	want := "6 CVE records wait for the next run, 2 lookups failed, last: cve: GET " +
		cve.CVEListEndpoint + "/2026/1xxx/CVE-2026-1005.json: status 429, retry after 1h0m0s\n"
	if out := l.mustRun(runScrape); !strings.Contains(out, want) {
		t.Errorf("scrape does not print %q:\n%s", want, out)
	}
}

func TestInterruptedScrapeSaysHowFarItCame(t *testing.T) {
	record := func(id string) string { return cve.CVEListEndpoint + "/2026/1xxx/" + id + ".json" }
	for name, tc := range map[string]struct{ url, want string }{
		"at the KEV catalog":   {cve.KEVEndpoint, "enrich stopped: cve: GET " + cve.KEVEndpoint + ": context canceled (news is unaffected)"},
		"at the EPSS scores":   {cve.EPSSEndpoint, "enrich stopped: context canceled (news is unaffected)"},
		"at the first record":  {record("CVE-2026-1006"), "enriched 0/6 CVEs (0 KEV, 0 not found) before stopping: context canceled"},
		"at the fourth record": {record("CVE-2026-1003"), "enriched 1/6 CVEs (1 KEV, 2 not found) before stopping: context canceled"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, "alpha")
			l.intel.set(&l.intel.kev, kevCatalog("CVE-2026-1006", "CVE-2026-1005"))
			l.intel.records = map[string]answer{
				"CVE-2026-1006": cveRecordFor("CVE-2026-1006", 9.8, "a flaw"),
				"CVE-2026-1005": {status: http.StatusNotFound},
				"CVE-2026-1004": {status: http.StatusNotFound},
			}
			l.publish("alpha", story{"Router flaws", "https://alpha.example/1", sixCVEs, hoursAgo(1)})
			out, err := l.interruptAt(tc.url, runScrape)
			if !errors.Is(err, context.Canceled) || !strings.Contains(out, tc.want+"\n") {
				t.Errorf("err = %v, want context canceled and the line %q:\n%s", err, tc.want, out)
			}
			if strings.Contains(out, "failed, last") {
				t.Errorf("the lookup that was interrupted is reported as failed:\n%s", out)
			}
		})
	}
}

func TestStoreThatRefusesWritesIsNotBlamedOnASource(t *testing.T) {
	for column, record := range map[string]answer{
		"epss_at":          cveRecord(6.5, "a flaw"),
		"enriched_at":      cveRecord(6.5, "a flaw"),
		"lookup_failed_at": {status: http.StatusForbidden},
	} {
		t.Run(column, func(t *testing.T) {
			l := newLab(t, "alpha")
			set(t, &scrapeNoEnrich, true)
			l.publish("alpha", story{"Router flaw", "https://alpha.example/1", routerCVE, hoursAgo(1)})
			l.mustRun(runScrape)
			l.intel.set(&l.intel.record, record)
			l.inStore([]string{`CREATE TRIGGER disk_full BEFORE UPDATE OF ` + column + ` ON cves BEGIN SELECT RAISE(ABORT, 'disk full'); END`})

			if out, err := l.run(runEnrich); err == nil || !strings.Contains(err.Error(), "disk full") {
				t.Errorf("enrich: err = %v, want the refusal of the store\n%s", err, out)
			}
			set(t, &scrapeNoEnrich, false)
			for name, out := range map[string]string{"scrape": l.mustRun(runScrape), "watch": l.watchCycle()} {
				if !strings.Contains(out, "disk full") {
					t.Errorf("%s does not say why nothing was stored:\n%s", name, out)
				}
				if refused := record.status != http.StatusOK; strings.Contains(out, "failed, last") != refused {
					t.Errorf("%s: a source refused = %v, and the output does not say the same:\n%s", name, refused, out)
				}
			}
		})
	}
}

func TestEveryRequestCarriesTheConfiguredUserAgent(t *testing.T) {
	const reader = "reader/1.0"
	l := newLab(t, "alpha")
	l.configure("  user_agent: " + reader + "\n")
	l.publish("alpha", story{"Router flaw", "https://alpha.example/1", routerCVE, hoursAgo(1)})
	var mu sync.Mutex
	agents := map[string]string{}
	set(t, &l.intel.notice, func(req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		agents[req.URL.Scheme+"://"+req.URL.Hostname()] = req.UserAgent()
	})
	l.mustRun(runScrape)
	want := map[string]string{
		"http://127.0.0.1":                  reader,
		"https://raw.githubusercontent.com": reader,
		"https://www.cisa.gov":              reader,
		"https://api.first.org":             reader,
	}
	if !maps.Equal(agents, want) {
		t.Errorf("User-Agent by host = %q, want %q", agents, want)
	}
}

func TestEnrichAppliesAKEVListingToAFreshRecord(t *testing.T) {
	l := newLab(t, "alpha")
	l.publish("alpha", story{"Router flaw", "https://alpha.example/1", routerCVE, hoursAgo(1)})
	l.mustRun(runScrape)
	if out := l.mustRun(runCVE, routerCVE); !strings.Contains(out, "KEV:  no") {
		t.Fatalf("the CVE should start without a KEV listing:\n%s", out)
	}
	l.intel.set(&l.intel.kev, kevCatalog(routerCVE))
	l.mustRun(runEnrich)
	if out := l.mustRun(runCVE, routerCVE); !strings.Contains(out, "KEV:  yes") {
		t.Errorf("CISA lists the CVE and enrich did not pick it up:\n%s", out)
	}
}

func TestCVEShowsKEVAndEPSSWithoutItsRecord(t *testing.T) {
	l := newLab(t, "alpha")
	l.intel.set(&l.intel.record, answer{status: http.StatusForbidden})
	l.intel.set(&l.intel.kev, kevCatalog(routerCVE))
	l.intel.set(&l.intel.epss, epssScore(routerCVE, "0.42"))
	l.publish("alpha", story{"Router flaw", "https://alpha.example/1", routerCVE, hoursAgo(1)})
	l.mustRun(runScrape)
	out := l.mustRun(runCVE, routerCVE)
	for _, want := range []string{"KEV:  yes", "EPSS: 0.42"} {
		if !strings.Contains(out, want) {
			t.Errorf("cve does not print %q:\n%s", want, out)
		}
	}
}

func TestBulletinNamingSeveralCVEsKeepsStoriesApart(t *testing.T) {
	headlines := []string{"Cisco zero-day hits edge routers", "WinRAR flaw used by spies", "Langflow servers taken over"}
	outlets := []string{"alpha", "bravo", "charlie"}
	for n := 2; n <= len(headlines); n++ {
		t.Run(fmt.Sprintf("%d CVEs", n), func(t *testing.T) {
			l := newLab(t, "alpha", "bravo", "charlie", "cisa")
			set(t, &scrapeNoEnrich, true)
			var ids []string
			for i := range n {
				id := fmt.Sprintf("CVE-2026-100%d", i)
				ids = append(ids, id)
				l.publish(outlets[i], story{headlines[i], "https://" + outlets[i] + ".example/1", id, hoursAgo(20 - 5*i)})
			}
			l.publish("cisa", story{"CISA Adds Known Exploited Vulnerabilities to Catalog", "https://cisa.example/1", strings.Join(ids, ", "), hoursAgo(0)})
			l.mustRun(runScrape)
			digest := l.mustRun(runDigest)
			for _, headline := range headlines[:n] {
				if !strings.Contains(digest, headline) {
					t.Errorf("%q is missing from the digest:\n%s", headline, digest)
				}
			}
		})
	}
}

func TestCapturedKrebsFeedReachesTheDigestInFull(t *testing.T) {
	feed, err := os.ReadFile("../../testdata/feeds/krebs.xml")
	if err != nil {
		t.Fatal(err)
	}
	l := newLab(t, "krebs")
	l.publishRaw("krebs", string(feed))
	srcs, err := source.Load(l.dir + "/sources.yaml")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(l.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fc := fetch.New(fetch.Options{PerHostRate: 1000, PerHostBurst: 1, Timeout: 5 * time.Second})
	captured := time.Date(2026, time.July, 5, 16, 0, 0, 0, time.UTC)
	summary, _, err := ingestAndCluster(t.Context(), fc, st, config.Default(), srcs, captured)
	if err != nil {
		t.Fatal(err)
	}
	stored, _, _ := summary.Totals()
	clusters, err := st.DigestClusters(0)
	if err != nil {
		t.Fatal(err)
	}
	if stored != 3 || len(clusters) != stored {
		t.Errorf("stored %d articles and %d stories, want all 3 articles of the feed as stories", stored, len(clusters))
	}
}

func TestListSinceFindsItemsWithoutADate(t *testing.T) {
	l := newLab(t, "alpha")
	set(t, &scrapeNoEnrich, true)
	l.publish("alpha",
		story{title: "Undated advisory", link: "https://alpha.example/1"},
		story{"Dated last month", "https://alpha.example/2", "", hoursAgo(24 * 30)},
	)
	l.mustRun(runScrape)

	set(t, &listSince, "24h")
	out := l.mustRun(runList)
	if !strings.Contains(out, "Undated advisory") || strings.Contains(out, "Dated last month") {
		t.Errorf("list --since 24h must have the item fetched just now and not the old one:\n%s", out)
	}

	set(t, &listSince, "")
	set(t, &listLimit, 1)
	if out := l.mustRun(runList); !strings.Contains(out, "Undated advisory") {
		t.Errorf("list --limit 1 must start with the item fetched just now:\n%s", out)
	}
}

func TestRemoteTextCannotControlTheTerminal(t *testing.T) {
	l := newLab(t, "alpha")
	l.intel.set(&l.intel.record, cveRecord(6.5, "described "+clipboardEscape+"here"))
	feed, err := json.Marshal(map[string]any{
		"version": "https://jsonfeed.org/version/1.1",
		"title":   "feed",
		"items": []map[string]any{{
			"id": "1", "url": "https://alpha.example/1?;\u009b2J", "title": "Patch now " + clipboardEscape + "today",
			"content_text": routerCVE, "date_published": hoursAgo(1).UTC().Format(time.RFC3339),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	l.publishRaw("alpha", string(feed))
	l.configure(newModel(t, "summary "+clipboardEscape+"done").asQwen())

	outputs := map[string]string{
		"scrape": l.mustRun(runScrape),
		"list":   l.mustRun(runList),
		"digest": l.mustRun(runDigest),
		"cve":    l.mustRun(runCVE, routerCVE),
		"ideate": l.mustRun(runIdeate),
	}
	for name, out := range outputs {
		for _, r := range out {
			if r != '\n' && (r < ' ' || (r >= 0x7f && r <= 0x9f)) {
				t.Errorf("%s prints the control character %U:\n%q", name, r, out)
				break
			}
		}
	}
	if !strings.Contains(outputs["list"], "Patch now") || !strings.Contains(outputs["cve"], "described") || !strings.Contains(outputs["ideate"], "summary") {
		t.Errorf("the text itself is missing: %q", outputs)
	}
}

func TestDigestUsesFetchTimeForUndatedHeadlines(t *testing.T) {
	l := newLab(t, "alpha", "bravo")
	set(t, &scrapeNoEnrich, true)
	l.publish("alpha", story{"Voya Financial Discloses Data Breach Impacting Thousands", "https://alpha.example/1", "", hoursAgo(2)})
	l.publish("bravo", story{title: "Financial services giant Voya discloses data breach affecting advisors", link: "https://bravo.example/1"})
	l.mustRun(runScrape)

	digest := l.mustRun(runDigest)
	for _, want := range []string{"2 outlet(s)", "## 1. Financial services giant Voya", "https://bravo.example/1"} {
		if !strings.Contains(digest, want) {
			t.Errorf("digest missing %q:\n%s", want, digest)
		}
	}
}
