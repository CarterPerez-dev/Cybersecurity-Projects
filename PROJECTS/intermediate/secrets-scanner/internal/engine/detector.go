/*
©AngelaMos | 2026
detector.go

Per-chunk secret detection combining regex rules and entropy analysis

Runs each text chunk through two phases: rule-based detection against rules
whose keywords appear in the chunk content, then a fallback entropy scan that
catches high-entropy strings not covered by any specific rule. Both phases
call FilterFinding to drop false positives. Already-caught findings on the
same line are checked to avoid double-reporting.

The base64 alphabet contains = and _, so an unquoted NAME=value is one token
to the entropy scan. The name counts towards the length and entropy that make
a token a candidate, but only the value is filtered and reported, and only if
it would qualify without the name or mixes letters and digits like random text.

Key exports:
  Detector - wraps a Registry and applies detection to a single Chunk
  NewDetector - constructs a Detector

Connects to:
  engine/filter.go - calls FilterFinding and HasAssignmentOperator
  rules/registry.go - calls MatchKeywords, IsDisabled, and Allowlist
  rules/entropy.go - calls ShannonEntropy and ExtractHighEntropyTokens
  engine/pipeline.go - calls Detector.Detect() per chunk
*/

package engine

import (
	"strings"

	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

type Detector struct {
	registry *rules.Registry
}

func NewDetector(reg *rules.Registry) *Detector {
	return &Detector{registry: reg}
}

func (d *Detector) Detect(chunk types.Chunk) []types.Finding { //nolint:gocognit
	lines := strings.Split(chunk.Content, "\n")
	var findings []types.Finding

	matched := d.registry.MatchKeywords(chunk.Content)
	for _, rule := range matched {
		for i, line := range lines {
			matches := rule.Pattern.FindAllStringSubmatchIndex(
				line, -1,
			)
			if len(matches) == 0 {
				continue
			}

			for _, loc := range matches {
				secret := extractSecret(line, loc, rule.SecretGroup)
				if secret == "" {
					continue
				}

				match := line[loc[0]:loc[1]]

				finding := types.Finding{
					RuleID:      rule.ID,
					Description: rule.Description,
					Severity:    rule.Severity,
					Match:       match,
					Secret:      secret,
					FilePath:    chunk.FilePath,
					LineNumber:  chunk.LineStart + i,
					LineContent: line,
					CommitSHA:   chunk.CommitSHA,
					CommitIndex: chunk.CommitIndex,
					Author:      chunk.Author,
					CommitDate:  chunk.CommitDate,
				}

				if rule.Entropy != nil {
					finding.Entropy = rules.ShannonEntropy(secret)
					if finding.Entropy < *rule.Entropy {
						continue
					}
				}

				if !d.accepts(&finding, rule) {
					continue
				}

				findings = append(findings, finding)
			}
		}
	}

	findings = append(
		findings,
		d.detectHighEntropy(chunk, lines, findings)...,
	)

	return findings
}

func (d *Detector) accepts(
	finding *types.Finding, rule *types.Rule,
) bool {
	return FilterFinding(finding, rule) &&
		!matchesAllowlist(finding, d.registry.Allowlist())
}

var entropyCharsets = []struct {
	charset   string
	threshold float64
}{
	{rules.Base64Charset, 4.5},
	{rules.HexCharset, 3.5},
}

func (d *Detector) detectHighEntropy(
	chunk types.Chunk,
	lines []string,
	existing []types.Finding,
) []types.Finding {
	rule := rules.EntropyRule
	if d.registry.IsDisabled(rule.ID) {
		return nil
	}

	var findings []types.Finding
	for i, line := range lines {
		if !HasAssignmentOperator(line) {
			continue
		}
		lineNum := chunk.LineStart + i

		for _, cs := range entropyCharsets {
			tokens := rules.ExtractHighEntropyTokens(
				line, cs.charset, cs.threshold, 20,
			)
			for _, token := range tokens {
				secret := assignedValue(token.Value)
				entropy := rules.ShannonEntropy(secret)
				if entropy < cs.threshold && !hasRandomPart(secret) {
					continue
				}
				if isAlreadyCaught(secret, lineNum, existing) ||
					isAlreadyCaught(secret, lineNum, findings) {
					continue
				}

				finding := types.Finding{
					RuleID:      rule.ID,
					Description: rule.Description,
					Severity:    rule.Severity,
					Match:       token.Value,
					Secret:      secret,
					Entropy:     entropy,
					FilePath:    chunk.FilePath,
					LineNumber:  lineNum,
					LineContent: line,
					CommitSHA:   chunk.CommitSHA,
					CommitIndex: chunk.CommitIndex,
					Author:      chunk.Author,
					CommitDate:  chunk.CommitDate,
				}

				if !d.accepts(&finding, rule) {
					continue
				}

				findings = append(findings, finding)
			}
		}
	}

	return findings
}

func assignedValue(token string) string {
	unpadded := strings.TrimRight(token, "=")
	return token[strings.LastIndexByte(unpadded, '=')+1:]
}

func isAlreadyCaught(
	token string, lineNum int, existing []types.Finding,
) bool {
	for _, f := range existing {
		if f.LineNumber == lineNum &&
			(strings.Contains(f.Secret, token) ||
				strings.Contains(token, f.Secret)) {
			return true
		}
	}
	return false
}

func extractSecret(
	line string, loc []int, group int,
) string {
	if group > 0 {
		for i := group * 2; i+1 < len(loc); i += 2 {
			if loc[i] >= 0 {
				return line[loc[i]:loc[i+1]]
			}
		}
	}
	if len(loc) >= 2 {
		return line[loc[0]:loc[1]]
	}
	return ""
}
