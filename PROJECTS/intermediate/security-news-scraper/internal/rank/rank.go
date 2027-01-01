/*
©AngelaMos | 2026
rank.go

Scores the stories and puts the most important first

A score is the sum of seven signals between 0 and 1, each times its weight.
ClusterAgeHours is the time from the first to the latest article, in spite of
its name, and velocity divides the outlets by it. A term of the watchlist
matches only where a word starts, so sap does not find WhatsApp.

Key exports:
  Rank, Scored - Sorts the stories, and a story with its score
  Score, Signals - The formula, and what goes into it

Connects to:
  digest.go, ideate.go, tui.go, watch.go (cmd) - call Rank
  store.go - has the stories with their articles and CVEs
  config.go - has the weights, the half-life, and the velocity norm
*/

package rank

import (
	"math"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

const (
	cvssMax                = 10.0
	minVelocityWindowHours = 1.0
	secondsPerHour         = 3600.0
)

type Signals struct {
	AgeHours        float64
	MaxCVSS         float64
	KEV             bool
	MaxEPSS         float64
	Outlets         int
	ClusterAgeHours float64
	SourceWeight    float64
	KeywordMatch    bool
}

func Score(s Signals, cfg config.Rank) float64 {
	w := cfg.Weights
	return w.Recency*recency(s.AgeHours, cfg.HalfLifeHours) +
		w.CVSS*clamp01(s.MaxCVSS/cvssMax) +
		w.KEV*boolScore(s.KEV) +
		w.EPSS*clamp01(s.MaxEPSS) +
		w.Velocity*velocity(s.Outlets, s.ClusterAgeHours, cfg.VelocityNorm) +
		w.Source*clamp01(s.SourceWeight) +
		w.Keyword*boolScore(s.KeywordMatch)
}

func recency(ageHours float64, halfLifeHours int) float64 {
	if ageHours < 0 {
		ageHours = 0
	}
	if halfLifeHours < 1 {
		halfLifeHours = 1
	}
	return math.Exp(-math.Ln2 * ageHours / float64(halfLifeHours))
}

func velocity(outlets int, ageHours, norm float64) float64 {
	if outlets <= 1 || norm <= 0 {
		return 0
	}
	if ageHours < minVelocityWindowHours {
		ageHours = minVelocityWindowHours
	}
	return clamp01((float64(outlets) / ageHours) / norm)
}

func boolScore(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

type Scored struct {
	Cluster store.DigestCluster
	Score   float64
}

func Rank(clusters []store.DigestCluster, cfg config.Rank, watchlist []string, now time.Time) []Scored {
	out := make([]Scored, len(clusters))
	for i, c := range clusters {
		out[i] = Scored{Cluster: c, Score: Score(signalsFor(c, watchlist, now), cfg)}
	}
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].Score != out[b].Score {
			return out[a].Score > out[b].Score
		}
		return out[a].Cluster.LastSeen > out[b].Cluster.LastSeen
	})
	return out
}

func signalsFor(c store.DigestCluster, watchlist []string, now time.Time) Signals {
	s := Signals{
		AgeHours:        hoursSince(c.LastSeen, now),
		Outlets:         c.OutletCount(),
		ClusterAgeHours: float64(c.LastSeen-c.FirstSeen) / secondsPerHour,
		SourceWeight:    maxSourceWeight(c.Articles),
		KeywordMatch:    matchesWatchlist(c, watchlist),
	}
	for _, v := range c.CVEs {
		if v.CVSSScore != nil && *v.CVSSScore > s.MaxCVSS {
			s.MaxCVSS = *v.CVSSScore
		}
		if v.EPSS != nil && *v.EPSS > s.MaxEPSS {
			s.MaxEPSS = *v.EPSS
		}
		if v.IsKEV {
			s.KEV = true
		}
	}
	return s
}

func hoursSince(unix int64, now time.Time) float64 {
	return float64(now.Unix()-unix) / secondsPerHour
}

func maxSourceWeight(articles []store.DigestArticle) float64 {
	var max float64
	for _, a := range articles {
		if a.SourceWeight > max {
			max = a.SourceWeight
		}
	}
	return max
}

func matchesWatchlist(c store.DigestCluster, watchlist []string) bool {
	texts := make([]string, 0, len(c.Articles)+len(c.CVEs))
	for _, a := range c.Articles {
		texts = append(texts, strings.ToLower(a.Title))
	}
	for _, v := range c.CVEs {
		texts = append(texts, strings.ToLower(v.ID))
	}
	for _, entry := range watchlist {
		term := strings.ToLower(strings.TrimSpace(entry))
		if term != "" && slices.ContainsFunc(texts, func(text string) bool { return mentions(text, term) }) {
			return true
		}
	}
	return false
}

func mentions(text, term string) bool {
	first, _ := utf8.DecodeRuneInString(term)
	last, _ := utf8.DecodeLastRuneInString(term)
	for from := 0; ; {
		at := strings.Index(text[from:], term)
		if at < 0 {
			return false
		}
		start := from + at
		before, _ := utf8.DecodeLastRuneInString(text[:start])
		after, _ := utf8.DecodeRuneInString(text[start+len(term):])
		insideWord := inSpacedWord(before) && inSpacedWord(first)
		insideNumber := unicode.IsDigit(last) && unicode.IsDigit(after)
		if !insideWord && !insideNumber {
			return true
		}
		from = start + 1
	}
}

func inSpacedWord(r rune) bool {
	return unicode.IsDigit(r) || unicode.In(r, unicode.Latin, unicode.Greek, unicode.Cyrillic)
}
