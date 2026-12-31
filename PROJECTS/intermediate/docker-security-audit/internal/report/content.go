/*
©AngelaMos | 2026
content.go

What a report shows, and what it leaves out

A report without findings reads as an all-clear, so a filter must never be
the silent reason for one. Filter keeps the findings it takes out, and every
format names the filter and says how many there are. A container that was
left out has no findings to count, because nobody looked at it. There the
report has the number of containers. The limit on the length of a report works
the same way: above MaxListedFindings only the worst findings are listed, and
the rest is one more entry of what is left out.

The limit is about the list alone. Content.Findings still has everything the
filters let through, so a total that is counted from it is true.

Key exports:
  Content - findings, what is left out, and targets that could not be
scanned
  Content.Filter - takes out the findings an option does not ask for
  Content.SkipContainers - notes how many containers an option left out
  Omission - findings or containers that are not in the report, and what left
them out

Connects to:
  scanner.go - fills a Content and passes it to the Reporter
  config/constants.go - reads MaxListedFindings
  finding.go - Collection splits, sorts, and counts the findings
  terminal.go, json.go, sarif.go, junit.go - write what list returns
*/

package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

var worstToLeast = []finding.Severity{
	finding.SeverityCritical,
	finding.SeverityHigh,
	finding.SeverityMedium,
	finding.SeverityLow,
	finding.SeverityInfo,
}

type Content struct {
	Findings finding.Collection
	LeftOut  []Omission
	Failures []error
}

type Omission struct {
	By         string
	Findings   finding.Collection
	Containers *int
}

func (c *Content) Filter(
	flag string,
	values []string,
	isWanted func(f *finding.Finding) bool,
) {
	if len(values) == 0 {
		return
	}

	wanted, others := c.Findings.Split(isWanted)
	c.Findings = wanted
	c.LeftOut = append(c.LeftOut, Omission{
		By:       spell(flag, values),
		Findings: others,
	})
}

func (c *Content) SkipContainers(flag string, patterns []string, count int) {
	if len(patterns) == 0 {
		return
	}
	c.LeftOut = append(c.LeftOut, Omission{
		By:         spell(flag, patterns),
		Containers: &count,
	})
}

func spell(flag string, values []string) string {
	return flag + " " + strings.Join(values, ",")
}

func (c Content) list() (listed finding.Collection, leftOut []Omission) {
	const limit = config.MaxListedFindings
	if len(c.Findings) <= limit {
		return c.Findings, c.LeftOut
	}

	sorted := c.Findings.WorstFirst()
	return sorted[:limit], append(slices.Clip(c.LeftOut), Omission{
		By:       fmt.Sprintf("the limit of %d findings per report", limit),
		Findings: sorted[limit:],
	})
}

func (c Content) describeEmpty(allClear string) string {
	if slices.ContainsFunc(c.LeftOut, Omission.isNotEmpty) {
		return "No findings match the filters"
	}
	return allClear
}

func (o Omission) isNotEmpty() bool {
	return len(o.Findings) > 0 || o.Containers != nil && *o.Containers > 0
}

func (o Omission) reason() string {
	return "Left out by " + o.By
}

func (o Omission) amount() string {
	if o.Containers != nil {
		return enumerate(*o.Containers, "container")
	}

	total := enumerate(len(o.Findings), "finding")
	var bySeverity []string
	counts := o.Findings.CountBySeverity()
	for _, severity := range worstToLeast {
		if count := counts[severity]; count > 0 {
			bySeverity = append(
				bySeverity,
				fmt.Sprintf("%d %s", count, severity),
			)
		}
	}
	if len(bySeverity) == 0 {
		return total
	}
	return total + " (" + strings.Join(bySeverity, ", ") + ")"
}

func enumerate(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", count, noun)
}

func (o Omission) String() string {
	return o.reason() + ": " + o.amount()
}
