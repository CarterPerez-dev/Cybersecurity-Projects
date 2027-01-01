/*
©AngelaMos | 2026
normalize.go

Brings addresses, titles, and text from outside into one form

CanonicalURL gives an article its key in the store, so another rule there would
store known articles a second time. StripHTML puts MarkupEdge, an invisible
character, between two digits that only markup separates, because extract.go has
to know where a CVE ID may end. A terminal obeys control characters, so text
from outside goes through CleanText or CleanLine before it is stored.

Key exports:
  CanonicalURL, Fragment - An address without tracking, and its anchor
  StripHTML, WithoutEdges - HTML as text, and a text without the marks
  CleanText, CleanLine - Text that is safe to print, in paragraphs or one line

Connects to:
  ingest.go, parse.go, enrich.go (enrich) - clean feeds and CVE records
  extract.go - looks for CVE IDs around the marks
  prompt.go, http.go (ai) - clean the answers of a provider
*/

package normalize

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const (
	wildcardSuffix = "*"
	trailingSlash  = "/"

	MarkupEdge = "\u2060"
)

func CanonicalURL(raw string, trackingParams []string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("normalize: parse url %q: %w", raw, err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("normalize: url %q has no host", raw)
	}

	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	u.RawFragment = ""

	if q := u.Query(); len(q) > 0 {
		for key := range q {
			if isTracking(key, trackingParams) {
				q.Del(key)
			}
		}
		u.RawQuery = q.Encode()
	}

	u.Path = strings.TrimRight(u.Path, trailingSlash)
	if u.RawPath != "" {
		u.RawPath = strings.TrimRight(u.RawPath, trailingSlash)
	}

	return u.String(), nil
}

func Fragment(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Fragment == "" {
		return ""
	}
	return "#" + u.EscapedFragment()
}

func isTracking(key string, trackingParams []string) bool {
	lowered := strings.ToLower(key)
	for _, p := range trackingParams {
		if strings.HasSuffix(p, wildcardSuffix) {
			if strings.HasPrefix(lowered, strings.TrimSuffix(p, wildcardSuffix)) {
				return true
			}
			continue
		}
		if lowered == p {
			return true
		}
	}
	return false
}

func NormalizeTitle(title string) string {
	var b strings.Builder
	b.Grow(len(title))
	prevSpace := false
	for _, r := range strings.ToLower(title) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			prevSpace = false
			continue
		}
		if !prevSpace {
			b.WriteByte(' ')
			prevSpace = true
		}
	}
	return strings.TrimSpace(b.String())
}

func StripHTML(s string) string {
	var text strings.Builder
	hidden, crossed := false, false
	tokens := html.NewTokenizer(strings.NewReader(s))
	for {
		kind := tokens.Next()
		switch kind {
		case html.ErrorToken:
			return CleanLine(text.String())
		case html.TextToken:
			if hidden {
				continue
			}
			piece := CleanText(string(tokens.Text()))
			if crossed && splitsANumber(text.String(), piece) {
				text.WriteString(MarkupEdge)
			}
			text.WriteString(piece)
			crossed = false
		case html.CommentToken, html.DoctypeToken:
			crossed = true
		case html.StartTagToken, html.EndTagToken, html.SelfClosingTagToken:
			name, _ := tokens.TagName()
			tag := atom.Lookup(name)
			if kind == html.SelfClosingTagToken {
				tokens.NextIsNotRawText()
			}
			if !isInline(tag) {
				text.WriteByte(' ')
			}
			hidden = kind == html.StartTagToken && (tag == atom.Script || tag == atom.Style)
			crossed = crossed || tag != atom.Wbr
		}
	}
}

func isInline(tag atom.Atom) bool {
	switch tag {
	case atom.A, atom.Abbr, atom.B, atom.Bdi, atom.Bdo, atom.Cite, atom.Code, atom.Data, atom.Del, atom.Dfn,
		atom.Em, atom.Font, atom.I, atom.Ins, atom.Kbd, atom.Mark, atom.Q, atom.S, atom.Samp, atom.Small,
		atom.Span, atom.Strong, atom.Time, atom.U, atom.Var, atom.Wbr:
		return true
	default:
		return false
	}
}

func splitsANumber(before, after string) bool {
	return before != "" && after != "" && isDigit(before[len(before)-1]) && isDigit(after[0])
}

func isDigit(c byte) bool {
	return '0' <= c && c <= '9'
}

func WithoutEdges(s string) string {
	return strings.ReplaceAll(s, MarkupEdge, "")
}

func CleanText(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case unicode.IsControl(r) && unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r):
			return -1
		default:
			return r
		}
	}, s)
}

func CleanLine(s string) string {
	return strings.Join(strings.Fields(CleanText(s)), " ")
}

func ContentHash(canonicalURL string) string {
	return sha256Hex(canonicalURL)
}

func TitleHash(normalizedTitle string) string {
	return sha256Hex(normalizedTitle)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
