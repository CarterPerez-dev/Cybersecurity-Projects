/*
©AngelaMos | 2026
detector.go

Per-chunk secret detection combining regex rules and entropy analysis

Runs each text chunk through two phases: rule-based detection against rules
whose keywords appear in the chunk content, then a fallback entropy scan that
catches high-entropy strings not covered by any specific rule. Both phases
call FilterFinding to drop false positives. Already-caught findings on the
same line are checked to avoid double-reporting, by the entropy scan and by the
rules that are a last resort.

A zero byte ends a line like a line break does, but only line breaks are
counted. Programs, databases, and the swap files of an editor end each text with
one. If a value could run past it, whatever is stored next to a password would
be a part of it. And a single = would be enough to make the entropy scan report
every symbol name in a compiled program.

Kubernetes manifests, Terraform variables, and many other files have the name of
a value on another line. A line that starts with "value:" or "default =" means
nothing on its own, so the rules see it with the line of the name in front.
valueLine ends in .*$ although it could stop before. It sees every line of a
scan, and Go only needs a single pass for a pattern with an anchor at each end.

The same goes for -u bob:s3cret on a line of its own, if the lines above end in
a backslash and one of them has the curl. The rules see it with those lines in
front, except for the ones that start with an option themselves.

search goes on behind each secret and not behind each match. A match can end
inside of the next parameter of a list, and that one can be a password too. If a
secret is rejected, search goes on at its start, because it can have another one
in it, as in PASSWORD="${PASSWORD:-s3cret}". It does that once. What is rejected
in there is skipped as a whole, otherwise a line such as pwd:pwd:pwd:... would
be searched again for every name in it.

A pattern can have to read on to the end of a line before it is sure of a match
in the middle. A line of 1 MB with a match every 15 bytes would take hours like
that. So after ordinaryMatches in a line, nextMatch only shows the pattern what
comes next, and more of the line if there is no match in it. A match that ends
where the text is cut off is none, because its value can go on behind that. Such
a match can hide a shorter one that ends before. So the pattern gets the text
again, cut off one character earlier, and then with a < behind the cut, because
no value without quotes ends there.

What the allowlist of the config file drops is known all the same, and neither
a last resort nor the entropy scan reports a part of it. Otherwise a database
URL that somebody allowed would come back as the password in it.

The base64 alphabet contains = and _, so an unquoted NAME=value is one token
to the entropy scan. The name counts towards the length and entropy that make
a token a candidate, but only the value is filtered and reported, and only if
it would qualify without the name or mixes letters and digits like random text.

Key exports:
  Detector - wraps a Registry and applies detection to a single Chunk
  NewDetector - constructs a Detector

Connects to:
  engine/filter.go - calls FilterFinding, IsCode, EndsCall, IsTranslation,
    IsAddress, and HasAssignmentOperator
  rules/registry.go - calls MatchKeywords, HasKeyword, IsDisabled, and Allowlist
  rules/entropy.go - calls ShannonEntropy and ExtractHighEntropyTokens
  engine/pipeline.go - calls Detector.Detect() per chunk
*/

package engine

import (
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

const minPasswordLength = 8

type Detector struct {
	registry *rules.Registry
}

func NewDetector(reg *rules.Registry) *Detector {
	return &Detector{registry: reg}
}

var (
	nameLine = regexp.MustCompile(
		`(?i)^\s*(?:["']?(?:name|(?:parameter)?key)["']?\s*[:=]|` +
			`<(?:[\w\-]+-)?(?:name|key)>|["']--?\w\w|--?n(?:ame)?[\s=])`,
	)
	valueLine = regexp.MustCompile(
		`(?i)^\s*(?:["']?(?:(?:default|parameter)?value|default)["']?\s*[:=]|` +
			`<(?:[\w\-]+-)?(?:value|string)>|` +
			`--?(?:value|secret-string)[\s=]).*$`,
	)
	optionLine = regexp.MustCompile(`^\s*--?\w`)
	optionItem = regexp.MustCompile(
		`^(?:-\s+)?["']?(--?\w[\w\-]*)["']?,?$`,
	)
	valueItem = regexp.MustCompile(
		`^(?:(?:-\s+)?(["'][^-].*?),?|-\s+([^\s"'-]\S*))$`,
	)

	commentLine = regexp.MustCompile(`^(?:#|//|/?\*|--|;|<!--)`)
	keySign     = regexp.MustCompile(`^\s*(?:[:=]|->|to\s)`)
	anotherText = regexp.MustCompile("\\W[\"'`][^\\s\"'`,;.)\\]}>]")

	plainAssignment = regexp.MustCompile(
		`^(?:[a-z][a-z_.\-]{2,}|[A-Z][A-Z_]{2,})=`,
	)
	labelCell = regexp.MustCompile(`^<(?:th|td|dt)\b.*</(?:th|td|dt)>$`)
	valueCell = regexp.MustCompile(`<(?:td|dd)\b`)

	numberedName = regexp.MustCompile(
		`^(?:pass|[a-z][a-zA-Z_]*\d?[a-zA-Z_]*(?i:pass|pwd))` +
			`(?i:w(?:or)?d|phrase)?_?\d?$`,
	)
)

const (
	quotes = "\"'`"

	ordinaryMatches = 8
	firstWindow     = 1 << 8
	windowGrowth    = 1 << 4
	behindCut       = "<"

	mostCompared = 1000
)

type lineSecret struct {
	line int
	text string
}

type knownSecrets struct {
	all     map[lineSecret]bool
	longest map[int][]string
}

type textLine struct {
	number       int
	text         string
	above        string
	from         int
	lower        string
	replacements []replacement
}

func newLine(number int, text string) textLine {
	return textLine{number: number, text: text, lower: strings.ToLower(text)}
}

func (l *textLine) has(start, end int) bool {
	return start >= l.from && !cutsInto(l.replacements, start, end)
}

func splitLines(chunk types.Chunk) (lines, named []textLine) {
	above := strings.Split(chunk.Above, "\n")
	for i, content := range strings.Split(chunk.Content, "\n") {
		number := chunk.LineStart + i
		for text := range strings.SplitSeq(content, "\x00") {
			if text == "" {
				continue
			}
			above = above[max(0, len(above)-types.LinesAbove):]
			line := newLine(number, text)
			line.replacements = replacementsIn(text)
			lines = append(lines, line)
			for _, r := range line.replacements {
				lines = append(lines,
					newLine(number, r.old), newLine(number, r.written))
			}

			line.above, line.from = nameFrom(above, text)
			if line.above != "" {
				line.lower = strings.ToLower(line.above) + line.lower
				named = append(named, line)
			}
			above = append(above, text)
		}
	}
	return lines, named
}

func nameFrom(above []string, text string) (name string, from int) {
	isOption := optionLine.MatchString(text)
	if valueLine.MatchString(text) {
		name = nameAbove(text, above)
		if name != "" || !isOption {
			return name, indent(text)
		}
	}
	if isOption {
		return commandAbove(above), 0
	}
	return opening(strings.TrimSpace(above[len(above)-1]), text)
}

func nameAbove(value string, above []string) string {
	for _, line := range slices.Backward(above) {
		if nameLine.MatchString(line) ||
			strings.TrimSpace(line) != "" && indent(line) < indent(value) {
			return strings.TrimRight(line, " \t\\`") + " "
		}
	}
	return ""
}

func opening(line, text string) (name string, from int) {
	from = indent(text)
	value := strings.TrimSpace(text)
	assignment := strings.TrimRight(line, " (")
	block := strings.TrimRight(line, " |>+-")

	switch word, behind := cutQuotes(value); {
	case word != "" && !strings.Contains(word, " ") && endsInSign(assignment):
		isName := commentLine.MatchString(line) &&
			secretNamePattern.MatchString(word) &&
			!strings.ContainsAny(word, digits+symbols)
		if !isName && !keySign.MatchString(behind) &&
			!anotherText.MatchString(behind) {
			return assignment + " ", from
		}
	case strings.HasPrefix(line, "<"):
		if labelCell.MatchString(line) &&
			len(valueCell.FindAllString(value, 2)) == 1 {
			return line, from
		}
	case strings.ContainsAny(line[len(block):], "|>"):
		if strings.HasSuffix(block, ":") && !strings.Contains(value, " ") &&
			!plainAssignment.MatchString(value) {
			return block + " ", from
		}
	default:
		option := optionItem.FindStringSubmatch(line)
		item := valueItem.FindStringSubmatchIndex(value)
		if option == nil || item == nil {
			return "", 0
		}
		start := max(item[2], item[4])
		_, behind = cutQuotes(value[start:])
		if !keySign.MatchString(behind) {
			return option[1] + "=", from + start
		}
	}
	return "", 0
}

func cutQuotes(value string) (text, behind string) {
	if value == "" || !strings.Contains(quotes, value[:1]) {
		return "", ""
	}
	text, behind, isClosed := strings.Cut(value[1:], value[:1])
	if !isClosed {
		return "", ""
	}
	return text, behind
}

func endsInSign(text string) bool {
	return strings.HasSuffix(text, "=") || strings.HasSuffix(text, ":")
}

func commandAbove(above []string) string {
	command := ""
	for _, line := range slices.Backward(above) {
		part, goesOn := strings.CutSuffix(strings.TrimSpace(line), `\`)
		if !goesOn {
			break
		}
		if !optionLine.MatchString(line) {
			command = part + " " + command
		}
	}
	return command
}

func indent(line string) int {
	return len(line) - len(strings.TrimLeft(line, " \t"))
}

func textOf(lines []textLine) string {
	var text strings.Builder
	for _, line := range lines {
		text.WriteString(line.lower)
		text.WriteByte('\n')
	}
	return text.String()
}

func (d *Detector) Detect(chunk types.Chunk) []types.Finding {
	lines, named := splitLines(chunk)
	all := slices.Concat(lines, named)
	matched := d.registry.MatchKeywords(textOf(all))

	findings, allowed := d.applyRules(matched, lines, chunk)
	byName, allowedByName := d.applyRules(matched, named, chunk)
	found, dropped := knownFrom(findings), knownFrom(allowed)
	byName = slices.DeleteFunc(byName, func(f types.Finding) bool {
		return isKnown(&f, found, dropped)
	})
	findings = append(findings, byName...)
	allowed = append(allowed, allowedByName...)

	return append(
		findings, d.detectHighEntropy(chunk, all, findings, allowed)...,
	)
}

func (d *Detector) applyRules(
	matched []*types.Rule, lines []textLine, chunk types.Chunk,
) (findings, allowed []types.Finding) {
	dropped := knownFrom(nil)
	for _, rule := range matched {
		var earlier knownSecrets
		if rule.LastResort {
			earlier = knownFrom(findings)
		}
		for _, line := range lines {
			if !rule.KeywordsAreContext && !rules.HasKeyword(rule, line.lower) {
				continue
			}
			for _, finding := range search(rule, line, chunk) {
				switch {
				case matchesAllowlist(&finding, d.registry.Allowlist()):
					allowed = append(allowed, finding)
					dropped.add(&finding)
				case !rule.LastResort || !isKnown(&finding, earlier, dropped):
					findings = append(findings, finding)
				}
			}
		}
	}
	return findings, allowed
}

func search(
	rule *types.Rule, line textLine, chunk types.Chunk,
) []types.Finding {
	var findings []types.Finding
	rejected, matches := 0, 0
	text := line.above + line.text[line.from:]
	at := line.from - len(line.above)
	for rest := text; rest != ""; matches++ {
		loc := nextMatch(rule.Pattern, rest, matches)
		if loc == nil || line.above != "" && at+loc[0] >= line.from {
			break
		}
		group := secretGroup(loc, rule.SecretGroup)
		start, end := loc[2*group], loc[2*group+1]

		finding := newFinding(rule, line, chunk)
		finding.Match = rest[loc[0]:loc[1]]
		finding.Secret = rest[start:end]
		form := rule.Pattern.SubexpNames()[group]

		next := max(end, 1)
		switch isSecret := accepts(&finding, rule) &&
			fits(form, finding.Secret); {
		case isSecret && line.has(at+start, at+end):
			if rule.SecretType == types.SecretTypePassword {
				front := text[:len(text)-len(rest)+start]
				finding.OrSecrets = orSecrets(
					front[max(0, len(front)-longestFront):],
					finding.Secret, rest[end:],
				)
			}
			findings = append(findings, finding)
		case !isSecret && start > max(loc[0], rejected):
			next, rejected = start, end
		}
		rest, rejected = rest[next:], max(rejected-next, 0)
		at += next
	}
	return findings
}

func newFinding(
	rule *types.Rule, line textLine, chunk types.Chunk,
) types.Finding {
	return types.Finding{
		RuleID:      rule.ID,
		Description: rule.Description,
		Severity:    rule.Severity,
		SecretType:  rule.SecretType,
		FilePath:    chunk.FilePath,
		LineNumber:  line.number,
		LineContent: line.text,
		CommitSHA:   chunk.CommitSHA,
		CommitIndex: chunk.CommitIndex,
		Author:      chunk.Author,
		CommitDate:  chunk.CommitDate,
		Inexact:     chunk.Inexact,
	}
}

func fits(form, value string) bool {
	switch form {
	case rules.Text:
		return true
	case rules.Pair:
		return false
	case rules.Setting:
		return !IsCode(value)
	case rules.Argument:
		return !IsAddress(value)
	case "":
		return !IsTranslation(value)
	}
	return !IsTranslation(value) && !IsCode(value) && !EndsCall(value)
}

func nextMatch(pattern *regexp.Regexp, text string, matches int) []int {
	if matches >= ordinaryMatches {
		for size := firstWindow; size < len(text); size *= windowGrowth {
			cut := size - 1
			for _, window := range []string{
				text[:size], text[:cut], text[:cut] + behindCut,
			} {
				loc := pattern.FindStringSubmatchIndex(window)
				if loc == nil {
					break
				}
				if loc[1] < cut {
					return loc
				}
			}
		}
	}
	return pattern.FindStringSubmatchIndex(text)
}

func accepts(finding *types.Finding, rule *types.Rule) bool {
	if rule.Entropy != nil {
		finding.Entropy = rules.ShannonEntropy(finding.Secret)
		if finding.Entropy < minEntropy(rule, finding.Secret) {
			return false
		}
	}
	return FilterFinding(finding, rule)
}

func minEntropy(rule *types.Rule, secret string) float64 {
	if rule.MixedEntropy != nil && hasLettersAndDigits(secret) &&
		!numberedName.MatchString(secret) {
		return *rule.MixedEntropy
	}
	return *rule.Entropy
}

func hasLettersAndDigits(secret string) bool {
	return utf8.RuneCountInString(secret) >= minPasswordLength &&
		strings.ContainsFunc(secret, unicode.IsLetter) &&
		strings.ContainsFunc(secret, unicode.IsDigit)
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
	lines []textLine,
	existing, allowed []types.Finding,
) []types.Finding {
	rule := rules.EntropyRule
	if d.registry.IsDisabled(rule.ID) {
		return nil
	}

	var findings []types.Finding
	found, dropped := knownFrom(existing), knownFrom(allowed)
	for _, line := range lines {
		if !HasAssignmentOperator(line.above + line.text) {
			continue
		}

		for _, cs := range entropyCharsets {
			tokens := rules.ExtractHighEntropyTokens(
				line.text, cs.charset, cs.threshold, 20,
			)
			for _, token := range tokens {
				secret := assignedValue(token.Value)
				entropy := rules.ShannonEntropy(secret)
				end := token.Start + len(token.Value)
				if entropy < cs.threshold && !hasRandomPart(secret) ||
					!line.has(end-len(secret), end) {
					continue
				}

				finding := newFinding(rule, line, chunk)
				finding.Match, finding.Secret = token.Value, secret
				finding.Entropy = entropy
				if isKnown(&finding, found, dropped) ||
					!accepts(&finding, rule) ||
					matchesAllowlist(&finding, d.registry.Allowlist()) {
					continue
				}

				findings = append(findings, finding)
				found.add(&finding)
			}
		}
	}

	return findings
}

func assignedValue(token string) string {
	unpadded := strings.TrimRight(token, "=")
	return token[strings.LastIndexByte(unpadded, '=')+1:]
}

func knownFrom(findings []types.Finding) knownSecrets {
	known := knownSecrets{make(map[lineSecret]bool), make(map[int][]string)}
	for i := range findings {
		known.add(&findings[i])
	}
	return known
}

func (k knownSecrets) add(finding *types.Finding) {
	line, text := finding.LineNumber, finding.Secret
	k.all[lineSecret{line, text}] = true

	longest := k.longest[line]
	place := sort.Search(len(longest), func(i int) bool {
		return len(longest[i]) < len(text)
	})
	if place < mostCompared {
		longest = slices.Insert(longest, place, text)
		k.longest[line] = longest[:min(len(longest), mostCompared)]
	}
}

func isKnown(finding *types.Finding, found, dropped knownSecrets) bool {
	line, text := finding.LineNumber, finding.Secret
	if found.all[lineSecret{line, text}] {
		return true
	}
	for _, known := range found.longest[line] {
		if strings.Contains(known, text) || strings.Contains(text, known) {
			return true
		}
	}
	for _, known := range dropped.longest[line] {
		if strings.Contains(known, text) {
			return true
		}
	}
	return false
}

func secretGroup(loc []int, first int) int {
	if first > 0 {
		for group := first; 2*group < len(loc); group++ {
			if loc[2*group] >= 0 {
				return group
			}
		}
	}
	return 0
}
