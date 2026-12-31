/*
©AngelaMos | 2026
extract.go

Finds the CVE IDs in the text of an article

StripHTML marks the places where only markup separates two digits. If an ID
could already end there, nobody can tell whether the next digit belongs to it,
so Extract drops it, as it does with more than seven digits after the year. A
missing CVE is better than a wrong one.

Connects to:
  ingest.go - feedItem calls Extract with the title, summary, and body
  normalize.go - StripHTML sets the mark, and WithoutEdges takes it out
*/

package cve

import (
	"regexp"
	"sort"
	"strings"

	"github.com/CarterPerez-dev/nadezhda/internal/normalize"
)

const (
	longestID = len("CVE-2026-1234567")

	edge        = normalize.MarkupEdge
	threeDigits = `(?:\d` + edge + `?){3}`
)

var pattern = regexp.MustCompile(`(?i)(CVE-` + threeDigits + `\d-` + threeDigits + `\d+)(` + edge + `\d)?`)

func Extract(texts ...string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, text := range texts {
		for _, match := range pattern.FindAllStringSubmatch(text, -1) {
			id := strings.ToUpper(normalize.WithoutEdges(match[1]))
			ambiguous := match[2] != ""
			if ambiguous || len(id) > longestID {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}
