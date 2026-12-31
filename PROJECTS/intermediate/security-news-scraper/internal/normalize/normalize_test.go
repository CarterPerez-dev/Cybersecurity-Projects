/*
©AngelaMos | 2026
normalize_test.go

Tests for canonical addresses, titles, HTML, and unsafe characters

Tests:
  Links that differ only in tracking, anchor, or a last slash are one address
  An address without a host is an error
  Titles that differ only in case and punctuation have one hash
  HTML becomes text, with a space where an element ends a line or a cell
  The mark stands only between two digits that markup separates
  Control and direction characters are removed, and other scripts stay
  ContentHash still gives the hashes that existing databases hold

Connects to:
  normalize.go - the code under test
*/

package normalize

import (
	"strings"
	"testing"
)

var params = []string{"utm_*", "gclid", "fbclid", "ref", "mc_cid", "mc_eid"}

func TestCanonicalURL(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"lowercase host+scheme", "HTTPS://Example.COM/Path", "https://example.com/Path"},
		{"drop fragment", "https://example.com/a#section", "https://example.com/a"},
		{"strip utm params", "https://example.com/a?utm_source=x&utm_medium=y&id=7", "https://example.com/a?id=7"},
		{"strip gclid fbclid ref", "https://example.com/a?gclid=1&fbclid=2&ref=z&keep=1", "https://example.com/a?keep=1"},
		{"strip mailchimp", "https://example.com/a?mc_cid=1&mc_eid=2", "https://example.com/a"},
		{"drop trailing slash", "https://example.com/a/b/", "https://example.com/a/b"},
		{"root trailing slash", "https://example.com/", "https://example.com"},
		{"sorted query", "https://example.com/a?b=2&a=1", "https://example.com/a?a=1&b=2"},
		{"tracking case insensitive", "https://example.com/a?UTM_Source=x&id=1", "https://example.com/a?id=1"},
		{"path preserved case", "https://example.com/Foo/Bar", "https://example.com/Foo/Bar"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalURL(tc.in, params)
			if err != nil {
				t.Fatalf("CanonicalURL(%q): %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("CanonicalURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestCanonicalURLCollapsesTracking(t *testing.T) {
	a, _ := CanonicalURL("https://example.com/story?utm_source=twitter", params)
	b, _ := CanonicalURL("https://example.com/story", params)
	if a != b {
		t.Errorf("tracking variants did not collapse: %q vs %q", a, b)
	}
	if ContentHash(a) != ContentHash(b) {
		t.Error("content hashes differ for tracking variants")
	}
}

func TestCanonicalURLErrors(t *testing.T) {
	for _, in := range []string{"", "not a url", "/relative/only"} {
		if _, err := CanonicalURL(in, params); err == nil {
			t.Errorf("CanonicalURL(%q) expected error", in)
		}
	}
}

func TestNormalizeTitle(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"CVE-2021-44228: Log4Shell!", "cve 2021 44228 log4shell"},
		{"  Multiple   Spaces  ", "multiple spaces"},
		{"Punctuation, and; stuff.", "punctuation and stuff"},
		{"Café déjà vu", "café déjà vu"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := NormalizeTitle(tc.in); got != tc.want {
			t.Errorf("NormalizeTitle(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeTitleStableHash(t *testing.T) {
	a := TitleHash(NormalizeTitle("Breaking: Big Hack!!!"))
	b := TitleHash(NormalizeTitle("breaking big hack"))
	if a != b {
		t.Error("normalized-title hashes differ for equivalent titles")
	}
}

func TestStripHTML(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"<p>Hello <b>world</b></p>", "Hello world"},
		{"<div>a</div>\n<div>b</div>", "a b"},
		{"<script>bad()</script>visible", "visible"},
		{"plain text", "plain text"},
		{"<a href='x'>link</a> and text", "link and text"},
		{"<div>a</div><div>b</div>", "a b"},
		{"<table><tr><td>CVE-2026-1234</td><td>9.8</td></tr><tr><td>next</td></tr></table>", "CVE-2026-1234 9.8 next"},
		{"CVE-2026-1234<br>2026-07-01", "CVE-2026-1234 2026-07-01"},
		{"<ul><li>CVE-2026-1234</li><li>7 products</li></ul>", "CVE-2026-1234 7 products"},
		{"CVE-2026-1234<sup>1</sup>", "CVE-2026-1234 1"},
		{"<details><summary>CVE-2026-1234</summary>9 hosts</details>", "CVE-2026-1234 9 hosts"},
		{"CVE-<wbr>2026-<b>1234</b> and <em>un</em>related", "CVE-2026-1234 and unrelated"},
		{"a&#27;[2Jb", "a[2Jb"},
		{"<p>Numbers</p><svg><template><rect/></template></svg>", "Numbers"},
		{"<math><template><section>x</section></template></math>", "x"},
		{"before<style>p { margin: 0 }</style>after", "before after"},
		{"<iframe src='x'/><p>after</p>", "after"},
		{"<svg><style/></svg><p>after</p>", "after"},
		{"AT&amp;T <!-- hidden -->pays<!-- hidden -->out", "AT&T paysout"},
		{"2 < 3 and <b>unclosed", "2 < 3 and unclosed"},
	}
	for _, tc := range cases {
		if got := StripHTML(tc.in); got != tc.want {
			t.Errorf("StripHTML(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestStripHTMLMarksWhereANumberRunsThroughMarkup(t *testing.T) {
	cases := []struct{ in, want string }{
		{"<span>1234</span><span>9.8</span>", "1234|9.8"},
		{"1234<a href='#fn1'>1</a>", "1234|1"},
		{"<strong>1234</strong>5 hosts", "1234|5 hosts"},
		{"<b>1<i>2</i></b><u></u>3", "1|2|3"},
		{"<b>12</b>&#27;34", "12|34"},
		{"12<!-- hidden -->34", "12|34"},
		{"12<!doctype html>34", "12|34"},
		{"12<wbr>34", "1234"},
		{"<b>x</b> 12<wbr>34", "x 1234"},
		{"<b>12</b> <b>34</b><br>56", "12 34 56"},
		{"<b>2</b>nd and v<b>2</b>", "2nd and v2"},
	}
	for _, tc := range cases {
		if got := strings.ReplaceAll(StripHTML(tc.in), MarkupEdge, "|"); got != tc.want {
			t.Errorf("StripHTML(%q) = %q with | for the mark, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCleanTextRemovesControlAndBidiCharacters(t *testing.T) {
	cases := []struct {
		name, in, text, line string
	}{
		{"clipboard sequence", "Patch\x1b]52;c;ZQ==\x07 now", "Patch]52;c;ZQ== now", "Patch]52;c;ZQ== now"},
		{"C1 control", "a\u009b2Jb", "a2Jb", "a2Jb"},
		{"DEL and NUL", "a\x7f\x00b", "ab", "ab"},
		{"bidi override", "safe\u202egpj.exe\u202c \u2066x\u2069", "safegpj.exe x", "safegpj.exe x"},
		{"paragraphs", "one\n\n\ttwo", "one\n\n\ttwo", "one two"},
		{"carriage return", "real\rfake", "real fake", "real fake"},
		{"other scripts", "Café 脆弱性 नमस्ते", "Café 脆弱性 नमस्ते", "Café 脆弱性 नमस्ते"},
	}
	for _, tc := range cases {
		if got := CleanText(tc.in); got != tc.text {
			t.Errorf("%s: CleanText = %q, want %q", tc.name, got, tc.text)
		}
		if got := CleanLine(tc.in); got != tc.line {
			t.Errorf("%s: CleanLine = %q, want %q", tc.name, got, tc.line)
		}
	}
}

func TestContentHashMatchesHashesAlreadyInTheDatabase(t *testing.T) {
	const want = "2dce0a4c50441bfccfa9caf4b58c3cba6e06c420505dd829f0436de1aa44baac"
	if got := ContentHash("https://example.com/a"); got != want {
		t.Errorf("ContentHash = %s, want %s", got, want)
	}
}
