// ©AngelaMos | 2026
// scrape_test.go

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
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
	cases := []struct {
		name  string
		fail  func(l *lab)
		wants []string
	}{
		{"CVE record", func(l *lab) { l.intel.set(&l.intel.record, answer{status: http.StatusForbidden}) }, []string{"errors: 1", "status 403"}},
		{"EPSS", func(l *lab) { l.intel.set(&l.intel.epss, answer{status: http.StatusServiceUnavailable}) }, []string{"errors: 1", "status 503"}},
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
