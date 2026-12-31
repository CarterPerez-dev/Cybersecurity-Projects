/*
©AngelaMos | 2026
finding.go

Core types for security findings produced by all analyzers

Finding is the central data type flowing through the entire pipeline.
Severity is an ordered enum (Info through Critical). Collection provides
filtering and aggregation over a slice of findings and is the return
type of every Analyze() call.

A finding's ID is a hash of its rule, title, target, and location. One
rule can report several things on one target, so a title has to name
what it found, and has to be the same on every scan.

The names in a title come from the scanned files, and a hostile file can
have one name in thousands of titles. New therefore cuts a title that is
longer than maxTitleLength.

Key exports:
  Finding - single security issue with rule ID, severity, target, and
location
  Collection - slice of findings with BySeverity, AtOrAbove, Split,
WorstFirst, CountBySeverity
  Severity - ordered enum Info < Low < Medium < High < Critical
  Target, Location, CISControl - embedded context types
  ShortID - the first digits of a container or image ID, as docker ps and
docker images print them

Connects to:
  config.go - severity parsing and filter logic
  rules/*.go - severity constants for capability/path classification
  analyzer/*.go - findings created and returned as Collection
  report/*.go - findings consumed by all four reporters
  benchmark/controls.go - CISControl linked to findings via WithCISControl
*/

package finding

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	shortIDLength  = 12
	maxTitleLength = 1000
)

type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityToString = map[Severity]string{
	SeverityInfo:     "INFO",
	SeverityLow:      "LOW",
	SeverityMedium:   "MEDIUM",
	SeverityHigh:     "HIGH",
	SeverityCritical: "CRITICAL",
}

var stringToSeverity = func() map[string]Severity {
	m := make(map[string]Severity, len(severityToString))
	for sev, str := range severityToString {
		m[str] = sev
	}
	return m
}()

func (s Severity) String() string {
	if str, ok := severityToString[s]; ok {
		return str
	}
	return "UNKNOWN"
}

func ParseSeverity(s string) (Severity, bool) {
	sev, ok := stringToSeverity[strings.ToUpper(strings.TrimSpace(s))]
	return sev, ok
}

func SeverityNames() []string {
	names := make([]string, 0, len(severityToString))
	for sev := SeverityInfo; sev <= SeverityCritical; sev++ {
		names = append(names, strings.ToLower(sev.String()))
	}
	return names
}

type TargetType string

const (
	TargetContainer  TargetType = "container"
	TargetImage      TargetType = "image"
	TargetDockerfile TargetType = "dockerfile"
	TargetCompose    TargetType = "compose"
	TargetDaemon     TargetType = "daemon"
)

type Target struct {
	Type TargetType
	Name string
	ID   string
}

func (t Target) String() string {
	if t.ID != "" {
		return fmt.Sprintf("%s:%s (%s)", t.Type, t.Name, ShortID(t.ID))
	}
	return fmt.Sprintf("%s:%s", t.Type, t.Name)
}

func ShortID(id string) string {
	if _, digest, hasAlgorithm := strings.Cut(id, ":"); hasAlgorithm {
		id = digest
	}
	return id[:min(len(id), shortIDLength)]
}

type Location struct {
	Path string
	Line int
}

func (l Location) String() string {
	if l.Line > 0 {
		return fmt.Sprintf("%s:%d", l.Path, l.Line)
	}
	return l.Path
}

type CISControl struct {
	ID          string
	Section     string
	Title       string
	Description string
	Scored      bool
	Level       int
}

type Finding struct {
	ID          string
	RuleID      string
	Title       string
	Description string
	Severity    Severity
	Category    string
	Target      Target
	Location    *Location
	Remediation string
	References  []string
	CISControl  *CISControl
	Timestamp   time.Time
}

func New(
	ruleID string,
	title string,
	severity Severity,
	target Target,
) *Finding {
	f := &Finding{
		RuleID:    ruleID,
		Title:     shorten(title),
		Severity:  severity,
		Target:    target,
		Timestamp: time.Now(),
	}
	f.ID = f.generateID()
	return f
}

func shorten(title string) string {
	if len(title) <= maxTitleLength {
		return title
	}
	return strings.ToValidUTF8(title[:maxTitleLength], "") + "..."
}

func (f *Finding) generateID() string {
	data := fmt.Sprintf(
		"%s|%s|%s|%s|%s",
		f.RuleID,
		f.Title,
		f.Target.Type,
		f.Target.Name,
		f.Target.ID,
	)
	if f.Location != nil {
		data += fmt.Sprintf("|%s:%d", f.Location.Path, f.Location.Line)
	}
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:8])
}

func (f *Finding) WithDescription(desc string) *Finding {
	f.Description = desc
	return f
}

func (f *Finding) WithCategory(cat string) *Finding {
	f.Category = cat
	return f
}

func (f *Finding) WithLocation(loc *Location) *Finding {
	f.Location = loc
	f.ID = f.generateID()
	return f
}

func (f *Finding) WithRemediation(rem string) *Finding {
	f.Remediation = rem
	return f
}

func (f *Finding) WithReferences(refs ...string) *Finding {
	f.References = refs
	return f
}

func (f *Finding) WithCISControl(control *CISControl) *Finding {
	f.CISControl = control
	return f
}

type Collection []*Finding

func (c Collection) BySeverity(sev Severity) Collection {
	result := make(Collection, 0, len(c))
	for _, f := range c {
		if f.Severity == sev {
			result = append(result, f)
		}
	}
	return result
}

func (c Collection) AtOrAbove(sev Severity) Collection {
	result := make(Collection, 0, len(c))
	for _, f := range c {
		if f.Severity >= sev {
			result = append(result, f)
		}
	}
	return result
}

func (c Collection) Split(
	isWanted func(f *Finding) bool,
) (wanted, others Collection) {
	for _, f := range c {
		if isWanted(f) {
			wanted = append(wanted, f)
		} else {
			others = append(others, f)
		}
	}
	return wanted, others
}

func (c Collection) WorstFirst() Collection {
	sorted := slices.Clone(c)
	slices.SortStableFunc(sorted, func(a, b *Finding) int {
		return cmp.Compare(b.Severity, a.Severity)
	})
	return sorted
}

func (c Collection) CountBySeverity() map[Severity]int {
	counts := make(map[Severity]int, len(severityToString))
	for _, f := range c {
		counts[f.Severity]++
	}
	return counts
}

func (c Collection) HasSeverityAtOrAbove(sev Severity) bool {
	for _, f := range c {
		if f.Severity >= sev {
			return true
		}
	}
	return false
}

func (c Collection) Total() int {
	return len(c)
}
