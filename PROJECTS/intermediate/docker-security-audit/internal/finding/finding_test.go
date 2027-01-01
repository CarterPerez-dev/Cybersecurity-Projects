/*
©AngelaMos | 2026
finding_test.go

Tests: finding IDs, titles, and target names

Tests:
  TestFinding_ID - the same issue keeps its ID, and two issues that differ
in any part do not share one
  TestCollection_Split - every finding is on one side, in the same order
  TestCollection_WorstFirst - equally severe findings stay in their order,
and the collection itself is left alone
  TestNew_LongTitle - cut at the limit, but not within a character
  TestTarget_String - IDs as short as docker ps and docker images show them

Connects to:
  finding.go - under test
*/

package finding

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFinding_ID(t *testing.T) {
	type issue struct {
		rule, title string
		target      Target
		location    Location
	}
	idOf := func(i issue) string {
		return New(i.rule, i.title, SeverityHigh, i.target).
			WithLocation(&i.location).ID
	}

	original := issue{
		"CIS-5.4",
		"Critical capability added: SYS_ADMIN",
		Target{TargetContainer, "web", "abc"},
		Location{"compose.yml", 4},
	}
	assert.Equal(t, idOf(original), idOf(original))

	for part, change := range map[string]func(i *issue){
		"rule":           func(i *issue) { i.rule = "CIS-5.5" },
		"title":          func(i *issue) { i.title += "_PTRACE" },
		"type of target": func(i *issue) { i.target.Type = TargetImage },
		"name of target": func(i *issue) { i.target.Name = "db" },
		"ID of target":   func(i *issue) { i.target.ID = "def" },
		"path":           func(i *issue) { i.location.Path = "prod.yml" },
		"line":           func(i *issue) { i.location.Line = 5 },
	} {
		other := original
		change(&other)
		assert.NotEqual(t, idOf(original), idOf(other), part)
	}
}

func titled(severities map[string]Severity, titles ...string) Collection {
	var findings Collection
	for _, title := range titles {
		findings = append(
			findings,
			New("X", title, severities[title], Target{}),
		)
	}
	return findings
}

func titlesOf(findings Collection) []string {
	var titles []string
	for _, f := range findings {
		titles = append(titles, f.Title)
	}
	return titles
}

func TestCollection_Split(t *testing.T) {
	findings := titled(nil, "a1", "b1", "a2", "b2")
	startsWithA := func(f *Finding) bool { return f.Title[0] == 'a' }

	wanted, others := findings.Split(startsWithA)
	assert.Equal(t, []string{"a1", "a2"}, titlesOf(wanted))
	assert.Equal(t, []string{"b1", "b2"}, titlesOf(others))
}

func TestCollection_WorstFirst(t *testing.T) {
	severities := map[string]Severity{
		"info": SeverityInfo, "low": SeverityLow,
		"high1": SeverityHigh, "high2": SeverityHigh, "high3": SeverityHigh,
		"critical": SeverityCritical,
	}
	order := []string{"low", "high1", "info", "high2", "critical", "high3"}
	findings := titled(severities, order...)

	assert.Equal(
		t,
		[]string{"critical", "high1", "high2", "high3", "low", "info"},
		titlesOf(findings.WorstFirst()),
	)
	assert.Equal(t, order, titlesOf(findings))
}

func TestNew_LongTitle(t *testing.T) {
	const twoBytes = "é"
	longest := strings.Repeat("a", maxTitleLength)
	accents := strings.Repeat(twoBytes, maxTitleLength/2-1)

	for title, want := range map[string]string{
		longest:                        longest,
		longest + "b":                  longest + "...",
		"a" + accents + twoBytes + "b": "a" + accents + "...",
	} {
		f := New("CIS-4.10", title, SeverityHigh, Target{})
		assert.Equal(t, want, f.Title)
	}
}

func TestTarget_String(t *testing.T) {
	digest := strings.Repeat("4bcff63911fcb444", 4)

	for want, target := range map[string]Target{
		"container:web (4bcff63911fc)": {TargetContainer, "web", digest},
		"image:web:1.4 (4bcff63911fc)": {
			TargetImage, "web:1.4", "sha256:" + digest,
		},
		"daemon:docker (short)":   {TargetDaemon, "docker", "short"},
		"compose:docker/prod.yml": {TargetCompose, "docker/prod.yml", ""},
	} {
		assert.Equal(t, want, target.String())
	}
}
