/*
©AngelaMos | 2026
report.go

What one cycle of watch brings: numbers for the log, stories for the webhook

The webhook gets a NotableItem as JSON, and other programs read the names of its
fields. Err belongs to a cycle that ran to its end although every feed failed.

Key exports:
  Report - The numbers, the stories, and the alerts that wait or expired
  NotableItem - A story that deserves an alert, with the IDs of its articles

Connects to:
  watch.go (cmd) - fills in the report, and tracks alerts by ArticleIDs
  watch.go (watch) - logs the numbers
  notify.go - posts the stories
*/

package watch

import "time"

type NotableItem struct {
	Title      string   `json:"title"`
	URL        string   `json:"url"`
	Score      float64  `json:"score"`
	MaxCVSS    float64  `json:"max_cvss"`
	IsKEV      bool     `json:"is_kev"`
	CVEs       []string `json:"cves,omitempty"`
	Sources    int      `json:"sources"`
	ArticleIDs []int64  `json:"-"`
}

type Report struct {
	Start         time.Time
	Duration      time.Duration
	NewArticles   int
	Duplicates    int
	SkippedItems  int
	Clusters      int
	Enriched      int
	KEVHits       int
	Failed        int
	Notable       []NotableItem
	WaitingAlerts int
	ExpiredAlerts int
	Err           error
}
