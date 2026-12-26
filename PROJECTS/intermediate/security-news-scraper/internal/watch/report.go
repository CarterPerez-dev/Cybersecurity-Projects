// ©AngelaMos | 2026
// report.go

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
