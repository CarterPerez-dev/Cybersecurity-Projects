/*
©AngelaMos | 2026
mask.go

Hides the secrets of a scan in what a report prints

A report shows nothing of a password, never more than half of another secret, and
nothing of one under 16 characters. That has to hold where secrets overlap as
well. A database URL can end in a password, and two rules can disagree about
where a value starts. So a masker looks for every secret of the scan at every
place of a line, and hides a character if one of them does not show it. The mask
of a secret is the part of its line that the secret takes up. The context of a
finding is the name in front of the secret or of the first password on the line,
and nothing else, because the rest can have a password in it that no rule finds.

A rule cannot always tell where a value ends, as in a1b2c3d4&useSSL=false. If the
token is only what stands in front of the next parameter, the first letters of
the whole would be most of it. So a short text in front of one is hidden.

A line can be as long as the file and hold thousands of secrets, and searching
it for one after the other would take minutes. So the masker looks up by the
first bytes at a place how long a secret can be that starts there, and then if
the text of that length is one. All tokens of a provider can start with the same
bytes, but most of them have the same length as well.

A long line stays cheap after that, because the masker keeps what is hidden as
spans and not letter by letter. A URL that is hidden to its end can have
thousands of tokens in it, and each of them would walk to that end again. It
also keeps every text of the place where the last finding was. One line of a
file can hold several, such as the ones between two zero bytes, and their
findings come in turns.

Connects to:
  reporter/terminal.go - masks secrets and gets the context of each finding
  reporter/json.go - masks secrets
*/

package reporter

import (
	"cmp"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

const (
	edgeFrom     = 16
	edge         = 4
	wideEdgeFrom = 24
	wideEdge     = 6
	maxStars     = 32

	longestKey = 32

	longestName = 100
	inNames     = "_-.$"
	quotes      = "\"'`"
	ellipsis    = "..."
	unknown     = string(utf8.RuneError)
)

var (
	beforeParameter = regexp.MustCompile(`^(.+?)(?:[&;,][^&;,=]+=|&&)`)
	assignSign      = regexp.MustCompile("^[\"'`\\])}]*\\s*[:=]")
)

type masker struct {
	isPassword map[string]bool
	lengths    map[string][]int
	keyLength  int
	place      place
	lines      map[string]*maskedLine
	last       *maskedLine
}

type place struct {
	file, commit string
	line         int
}

type maskedLine struct {
	text     string
	hidden   []span
	starts   map[string]int
	password int
	context  string
}

type span struct{ from, to int }

func newMasker(findings []types.Finding) *masker {
	m := &masker{
		isPassword: make(map[string]bool),
		lengths:    make(map[string][]int),
		keyLength:  longestKey,
	}
	for _, f := range findings {
		for _, secret := range append([]string{f.Secret}, f.OrSecrets...) {
			if secret == "" {
				continue
			}
			m.isPassword[secret] = m.isPassword[secret] ||
				f.SecretType == types.SecretTypePassword
			m.keyLength = min(m.keyLength, len(secret))
		}
	}
	for secret := range m.isPassword {
		key := secret[:m.keyLength]
		if !slices.Contains(m.lengths[key], len(secret)) {
			m.lengths[key] = append(m.lengths[key], len(secret))
		}
	}
	return m
}

func (m *masker) context(f *types.Finding) string {
	line := m.lineOf(f)
	start, found := line.starts[f.Secret]
	if !found || start > line.password {
		return line.context
	}
	front, _, _ := strings.Cut(f.Match, f.Secret)
	return line.around(start, start+len(f.Secret), front)
}

func (m *masker) secret(f *types.Finding) string {
	line := m.lineOf(f)
	start, found := line.starts[f.Secret]
	if !found {
		line = m.mask(f.Secret)
	}
	return line.show(start, start+len(f.Secret))
}

func (m *masker) lineOf(f *types.Finding) *maskedLine {
	if m.last != nil && m.last.text == f.LineContent {
		return m.last
	}
	here := place{f.FilePath, f.CommitSHA, f.LineNumber}
	if m.lines == nil || m.place != here {
		m.place, m.lines = here, make(map[string]*maskedLine)
	}
	line, isMasked := m.lines[f.LineContent]
	if !isMasked {
		line = m.mask(f.LineContent)
		m.lines[f.LineContent] = line
	}
	m.last = line
	return line
}

func (m *masker) mask(text string) *maskedLine {
	line := &maskedLine{
		text:     text,
		starts:   make(map[string]int),
		password: len(text),
	}
	for start := range len(text) - m.keyLength + 1 {
		for _, length := range m.lengths[text[start:start+m.keyLength]] {
			secret := text[start:min(start+length, len(text))]
			isPassword, isSecret := m.isPassword[secret]
			if !isSecret {
				continue
			}
			if _, found := line.starts[secret]; !found {
				line.starts[secret] = start
			}
			from, to := 0, len(secret)
			if isPassword {
				line.password = min(line.password, start)
			} else {
				from, to = hiddenPart(secret)
			}
			line.hidden = append(line.hidden, span{start + from, start + to})
		}
	}
	line.hidden = joined(line.hidden)

	if line.password < len(text) {
		line.context = line.around(line.password, line.password, "")
	}
	return line
}

func joined(spans []span) []span {
	slices.SortFunc(spans, func(a, b span) int {
		return cmp.Compare(a.from, b.from)
	})
	result := spans[:0]
	for _, next := range spans {
		last := len(result) - 1
		if last >= 0 && next.from <= result[last].to {
			result[last].to = max(result[last].to, next.to)
		} else {
			result = append(result, next)
		}
	}
	return result
}

func (l *maskedLine) hiddenFrom(at int) []span {
	first := sort.Search(len(l.hidden), func(i int) bool {
		return l.hidden[i].to > at
	})
	return l.hidden[first:]
}

func (l *maskedLine) around(start, end int, front string) string {
	from, to := wordBefore(l.text, start)
	if !l.isName(to, start, front) {
		from = start
	}
	if next := l.hiddenFrom(end); len(next) > 0 && next[0].from <= end {
		end = next[0].to
	}
	context := l.show(from, end)
	if strings.TrimRightFunc(l.text[:from], unicode.IsSpace) != "" {
		context = ellipsis + context
	}
	if strings.TrimLeftFunc(l.text[end:], unicode.IsSpace) != "" {
		context += ellipsis
	}
	return context
}

func wordBefore(text string, secret int) (from, to int) {
	window := max(0, secret-longestName)
	word := strings.TrimRightFunc(text[window:secret], isSign)
	before := strings.TrimRightFunc(word, isInName)
	if before == "" && window > 0 {
		before = word
	}
	return window + len(before), window + len(word)
}

func (l *maskedLine) isName(end, secret int, front string) bool {
	behind := l.text[end:secret]
	isFromRule := len(behind) < len(front) &&
		strings.HasSuffix(l.text[:secret], front)
	return assignSign.MatchString(behind) ||
		isFromRule && strings.IndexAny(behind, quotes) != 0
}

func isInName(r rune) bool {
	return !isSign(r) || strings.ContainsRune(inNames, r)
}

func isSign(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }

func (l *maskedLine) show(from, to int) string {
	var shown strings.Builder
	for _, hidden := range l.hiddenFrom(from) {
		if hidden.from >= to {
			break
		}
		start, end := max(from, hidden.from), min(hidden.to, to)
		shown.WriteString(strings.ToValidUTF8(l.text[from:start], unknown))
		shown.WriteString(stars(l.text[start:end]))
		from = end
	}
	shown.WriteString(strings.ToValidUTF8(l.text[from:to], unknown))
	return shown.String()
}

func stars(hidden string) string {
	hidden = hidden[:min(len(hidden), maxStars*utf8.UTFMax)]
	count := min(utf8.RuneCountInString(hidden), maxStars)
	return strings.Repeat("*", count)
}

func hiddenPart(secret string) (from, to int) {
	visible, length := 0, utf8.RuneCountInString(secret)
	switch {
	case length >= wideEdgeFrom:
		visible = wideEdge
	case length >= edgeFrom:
		visible = edge
	}

	from, to = 0, len(secret)
	for range visible {
		_, size := utf8.DecodeRuneInString(secret[from:])
		from += size
		_, size = utf8.DecodeLastRuneInString(secret[:to])
		to -= size
	}

	if scheme, _, isURL := strings.Cut(secret, "://"); isURL {
		from, to = min(from, len(scheme)), len(secret)
	}
	if value := beforeParameter.FindStringSubmatch(secret); value != nil {
		to = len(secret)
		if utf8.RuneCountInString(value[1]) < edgeFrom {
			from = 0
		}
	}
	colon := strings.LastIndexByte(secret, ':')
	if colon >= 0 && utf8.RuneCountInString(secret[colon+1:]) < edgeFrom {
		to = len(secret)
	}
	return from, to
}
