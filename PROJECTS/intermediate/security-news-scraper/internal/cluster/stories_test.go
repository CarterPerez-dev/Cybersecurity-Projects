/*
©AngelaMos | 2026
stories_test.go

Measures the clustering with 216 real headlines of December 2026

Each headline in december-2026.yaml was filed by hand under the story it tells.
wantPairs and wantStories are what the rule finds today, so raise them when it
finds more. go test -v -run TwoWeeks ./internal/cluster lists what it misses.

Tests:
  No unrelated headlines share a cluster, except within one running topic
  The rule finds at least 21 of 28 stories and 40 of 55 pairs of headlines
  More headlines never split a cluster

Connects to:
  headline.go, vocabulary.go, cluster.go - the code under test
  december-2026.yaml - the headlines
  cluster_test.go - has compute and the threshold
*/

package cluster

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
)

const recordedHeadlines = "../../testdata/headlines/december-2026.yaml"

type recorded struct {
	At     time.Time `yaml:"at"`
	Source string    `yaml:"source"`
	Title  string    `yaml:"title"`
	CVEs   []string  `yaml:"cves"`
	Story  string    `yaml:"-"`
}

func (r recorded) partOfTheSameTopicAs(other recorded) bool {
	topic, _, running := strings.Cut(r.Story, "/")
	return running && strings.HasPrefix(other.Story, topic+"/")
}

func readRecorded(t *testing.T) []recorded {
	t.Helper()
	raw, err := os.ReadFile(recordedHeadlines)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Stories map[string][]recorded `yaml:"stories"`
		Others  []recorded            `yaml:"others"`
	}
	if err := yaml.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	all := file.Others
	for story, told := range file.Stories {
		for _, r := range told {
			r.Story = story
			all = append(all, r)
		}
	}
	slices.SortStableFunc(all, func(a, b recorded) int { return a.At.Compare(b.At) })
	return all
}

func groupRecorded(t *testing.T, all []recorded) []string {
	t.Helper()
	sources := make(map[string]int64)
	items := make([]Item, len(all))
	for i, r := range all {
		if _, known := sources[r.Source]; !known {
			sources[r.Source] = int64(len(sources))
		}
		items[i] = Item{ID: int64(i), SourceID: sources[r.Source], Title: r.Title, CVEs: r.CVEs, Time: r.At.Unix()}
	}
	window := time.Duration(config.Default().Cluster.WindowHours) * time.Hour
	groups := make([]string, len(all))
	for _, c := range compute(t, items, titleThreshold, int64(window.Seconds())) {
		for _, id := range c.Members {
			groups[id] = c.Key
		}
	}
	return groups
}

func TestTwoWeeksOfHeadlinesAreGroupedLikeAReaderWould(t *testing.T) {
	const wantPairs, wantStories = 40, 21
	all := readRecorded(t)
	groups := groupRecorded(t, all)

	pairs, foundPairs, sameTopic := 0, 0, 0
	found := make(map[string]bool)
	for i, a := range all {
		for j, b := range all[:i] {
			grouped := groups[i] == groups[j]
			switch {
			case a.Story != "" && a.Story == b.Story:
				if a.Source == b.Source {
					continue
				}
				pairs++
				found[a.Story] = found[a.Story] || grouped
				if grouped {
					foundPairs++
				} else {
					t.Logf("not recognized:\n%s: %s\n%s: %s", b.Source, b.Title, a.Source, a.Title)
				}
			case grouped && a.partOfTheSameTopicAs(b):
				sameTopic++
			case grouped:
				t.Errorf("unrelated headlines share a group:\n%s: %s\n%s: %s", b.Source, b.Title, a.Source, a.Title)
			}
		}
	}
	foundStories := 0
	for _, ok := range found {
		if ok {
			foundStories++
		}
	}
	t.Logf("%d headlines: found %d of %d stories that ran in several outlets, and %d of %d pairs of headlines about them",
		len(all), foundStories, len(found), foundPairs, pairs)
	t.Logf("%d pairs in one group are about different stories of the same running topic", sameTopic)
	if foundPairs < wantPairs || foundStories < wantStories {
		t.Errorf("found %d stories and %d pairs, want at least %d and %d", foundStories, foundPairs, wantStories, wantPairs)
	}
}

func TestMoreHeadlinesNeverSplitAGroup(t *testing.T) {
	const step = 12
	all := readRecorded(t)
	var before []string
	for n := step; n <= len(all); n += step {
		groups := groupRecorded(t, all[:n])
		for i := range before {
			for j := range before[:i] {
				if before[i] == before[j] && groups[i] != groups[j] {
					t.Errorf("%d headlines more split a group:\n%s\n%s", step, all[j].Title, all[i].Title)
				}
			}
		}
		before = groups
	}
}
