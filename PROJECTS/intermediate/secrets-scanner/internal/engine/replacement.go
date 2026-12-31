/*
©AngelaMos | 2026
replacement.go

Finds the s/old/new/ commands in a line, and the text that each one writes

In sed 's/DB_PASSWORD=changeme/DB_PASSWORD=s3cretw0rd/' a pattern takes all that
follows the first = for the value. So the detector reads the old and the new text
as lines of their own, and drops a secret that starts or ends inside of a command.
If the new text has no name, the one from the address, the group behind \1, or the
placeholder goes in front of it.

Key exports:
  replacementsIn - the commands of a line in their order, without overlaps
  cutsInto - whether a range of the line starts or ends inside of a command

Connects to:
  detector.go - calls replacementsIn for each line and cutsInto for each secret
*/

package engine

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

type replacement struct {
	start, end   int
	old, written string
}

type replacementMark struct {
	start   string
	pattern *regexp.Regexp
}

var (
	replacementMarks = []replacementMark{
		replacementWith(`/`), replacementWith(`|`), replacementWith(`#`),
		replacementWith(`@`), replacementWith(`~`), replacementWith(`%`),
	}
	editorMarks = slices.Concat(replacementMarks, []replacementMark{
		replacementWith(`:`), replacementWith(`,`), replacementWith(`!`),
		replacementWith(`+`), replacementWith(`?`), replacementWith(`^`),
	})

	editorStarts  = []string{"sed ", "perl ", "-e "}
	editorCommand = regexp.MustCompile(`\b(?:g?sed|perl) |^\s*-e ["']s`)

	repeatedBlank  = regexp.MustCompile(`(?:\\s|\[\[:space:\]\]| )[*+]`)
	firstGroup     = regexp.MustCompile(`\\?\(([^()\\]*)`)
	groupReference = regexp.MustCompile(`^(?:\\1|\$1|\$\{1\})`)

	startsWithSign    = regexp.MustCompile(`^\s*[=:]`)
	startsWithName    = regexp.MustCompile(`^[\s"']*[\w.\-]+["']?\s*[=:]`)
	nameInAddress     = regexp.MustCompile(`([\w.\-]+)\W*/s$`)
	nameInPlaceholder = regexp.MustCompile(
		`^(?:\W*[<\[{(][\w ]* )?\W*` +
			`([\w\-]*?(?i:pass|pwd|secret|token|key)[\w\-]*?)` +
			`(?i:[_\-](?:goes[_\-])?(?:here|placeholder|value))?[\W_]*$`,
	)
)

func replacementWith(mark string) replacementMark {
	address := `(?:/(?:[^\\/]|\\.)*/|:%|[\d$,]+)?`
	char := `(?:[^\\` + mark + `]|\\.)`
	end := regexp.QuoteMeta(mark)

	return replacementMark{"s" + mark, regexp.MustCompile(
		"(?:^|[\\s'\"`;{])(" + address + "s)" +
			end + `(` + char + `+)` + end + `(` + char + `*)` + end,
	)}
}

func replacementsIn(line string) []replacement {
	var found []replacement
	for _, mark := range marksIn(line) {
		if !strings.Contains(line, mark.start) {
			continue
		}
		for _, loc := range mark.pattern.FindAllStringSubmatchIndex(line, -1) {
			command, old := line[loc[2]:loc[3]], line[loc[4]:loc[5]]
			found = append(found, replacement{
				loc[2], loc[1], old,
				textWritten(command, old, line[loc[6]:loc[7]]),
			})
		}
	}

	slices.SortFunc(found, func(a, b replacement) int {
		return a.start - b.start
	})
	var separate []replacement
	for _, r := range found {
		last := len(separate) - 1
		if last < 0 || r.start >= separate[last].end {
			separate = append(separate, r)
		}
	}
	return separate
}

func marksIn(line string) []replacementMark {
	for _, start := range editorStarts {
		if strings.Contains(line, start) && editorCommand.MatchString(line) {
			return editorMarks
		}
	}
	return replacementMarks
}

func textWritten(command, old, text string) string {
	group := firstGroup.FindStringSubmatch(
		repeatedBlank.ReplaceAllString(old, " "),
	)
	if group != nil {
		text = groupReference.ReplaceAllLiteralString(text, group[1])
	}
	return nameOf(command, old, text) + text
}

func nameOf(command, old, written string) string {
	if startsWithSign.MatchString(written) {
		if name := nameInAddress.FindStringSubmatch(command); name != nil {
			return name[1]
		}
		return ""
	}
	name := nameInPlaceholder.FindStringSubmatch(old)
	if name == nil || strings.Contains(written, name[1]) ||
		startsWithName.MatchString(written) {
		return ""
	}
	return name[1] + "="
}

func cutsInto(replacements []replacement, start, end int) bool {
	first := sort.Search(len(replacements), func(i int) bool {
		return replacements[i].end > start
	})
	last := sort.Search(len(replacements), func(i int) bool {
		return replacements[i].start >= end
	}) - 1
	return first <= last && (replacements[first].start < start ||
		end < replacements[last].end)
}
