/*
©AngelaMos | 2026
config.go

Ignore-list configuration for suppressing known-good findings

Loads a YAML-like ignore file that specifies findings to suppress by
path, scanner name, title, or combinations thereof. Reduces noise
on systems with many legitimate persistence entries. A field left out
of a rule matches everything, so a line the parser cannot use is an
error rather than something to skip: dropping it would widen the rule.
*/

package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

type IgnoreRule struct {
	Path    string
	Scanner string
	Title   string
}

type IgnoreList struct {
	Rules []IgnoreRule
}

func LoadIgnoreFile(path string) (IgnoreList, error) {
	if path == "" {
		return IgnoreList{}, nil
	}

	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return IgnoreList{}, fmt.Errorf(
			"reading ignore file: %w", err,
		)
	}

	list, err := parseIgnoreFile(data)
	if err != nil {
		return IgnoreList{}, fmt.Errorf(
			"parsing ignore file %s: %w", path, err,
		)
	}
	return list, nil
}

func parseIgnoreFile(data []byte) (IgnoreList, error) {
	var list IgnoreList
	inIgnore := false

	for i, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)

		if line == "" || line == "---" ||
			strings.HasPrefix(line, "#") {
			continue
		}

		if stripComment(line) == "ignore:" {
			inIgnore = true
			continue
		}

		field, startsRule := strings.CutPrefix(line, "- ")
		if startsRule {
			list.Rules = append(list.Rules, IgnoreRule{})
		}
		atMargin := strings.TrimLeft(rawLine, " \t") == rawLine
		if !inIgnore || len(list.Rules) == 0 ||
			(atMargin && !startsRule) {
			return IgnoreList{}, fmt.Errorf(
				"line %d: expected a rule under \"ignore:\"", i+1,
			)
		}

		rule := &list.Rules[len(list.Rules)-1]
		if err := rule.set(field); err != nil {
			return IgnoreList{}, fmt.Errorf(
				"line %d: %w", i+1, err,
			)
		}
	}

	return list, nil
}

func (r *IgnoreRule) set(line string) error {
	key, raw, ok := strings.Cut(line, ": ")
	if !ok {
		return fmt.Errorf("expected \"key: value\", got %q", line)
	}
	key = strings.TrimSpace(key)

	field, known := map[string]*string{
		"path":    &r.Path,
		"scanner": &r.Scanner,
		"title":   &r.Title,
	}[key]
	if !known {
		return fmt.Errorf(
			"unknown key %q, expected path, scanner or title", key,
		)
	}
	if *field != "" {
		return fmt.Errorf("%s is set twice in one rule", key)
	}

	*field = parseValue(strings.TrimSpace(raw))
	if *field == "" {
		return fmt.Errorf("no usable value for %s in %q", key, line)
	}
	return nil
}

func parseValue(raw string) string {
	for _, quote := range []string{`"`, "'"} {
		quoted, opens := strings.CutPrefix(raw, quote)
		if !opens {
			continue
		}
		value, rest, closed := strings.Cut(quoted, quote)
		if !closed || stripComment(rest) != "" {
			return ""
		}
		return value
	}
	return stripComment(raw)
}

func stripComment(text string) string {
	text, _, _ = strings.Cut(" "+text, " #")
	return strings.TrimSpace(text)
}

func (il IgnoreList) Filter(
	findings []types.Finding,
) []types.Finding {
	if len(il.Rules) == 0 {
		return findings
	}

	var kept []types.Finding
	for _, f := range findings {
		if !il.matches(f) {
			kept = append(kept, f)
		}
	}
	return kept
}

func (il IgnoreList) matches(f types.Finding) bool {
	for _, r := range il.Rules {
		if r.matchesFinding(f) {
			return true
		}
	}
	return false
}

func (r IgnoreRule) matchesFinding(f types.Finding) bool {
	if r.Path != "" && f.Path != r.Path {
		return false
	}
	if r.Scanner != "" && f.Scanner != r.Scanner {
		return false
	}
	if r.Title != "" && f.Title != r.Title {
		return false
	}
	return true
}
