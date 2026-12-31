/*
©AngelaMos | 2026
parse_test.go

Tests for reading feeds, and for answers that are no feed

testdata/feeds has a captured file of each default source, with three items.

Tests:
  Every source gives titles, links, and dates, and some give the full text
  Titles and dates are exact
  Entities are decoded, and control characters are removed
  An error message or a web page is an error, and a feed without items is not

Connects to:
  parse.go - the code under test
*/

package parse

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
)

const feedsDir = "../../testdata/feeds"

func loadFeed(t *testing.T, name string) []Item {
	t.Helper()
	f, err := os.Open(filepath.Join(feedsDir, name))
	if err != nil {
		t.Fatalf("open fixture %s: %v", name, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	items, err := Feed(f)
	if err != nil {
		t.Fatalf("Feed(%s): %v", name, err)
	}
	return items
}

func TestFeedGolden(t *testing.T) {
	cases := []struct {
		file      string
		wantItems int
		fullBody  bool
	}{
		{"krebs.xml", 3, true},
		{"theregister.xml", 3, true},
		{"thehackernews.xml", 3, false},
		{"bleepingcomputer.xml", 3, false},
		{"securityweek.xml", 3, false},
		{"darkreading.xml", 3, false},
		{"cisa.xml", 3, false},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			items := loadFeed(t, tc.file)
			if len(items) != tc.wantItems {
				t.Fatalf("items = %d, want %d", len(items), tc.wantItems)
			}
			for i, it := range items {
				if it.Title == "" {
					t.Errorf("item %d: empty title", i)
				}
				if it.Link == "" {
					t.Errorf("item %d: empty link", i)
				}
				if it.Published.IsZero() {
					t.Errorf("item %d (%q): published time did not parse", i, it.Title)
				}
				if tc.fullBody && it.Body == "" {
					t.Errorf("item %d (%q): expected full body, got empty", i, it.Title)
				}
			}
		})
	}
}

func TestFeedExactPublishedTime(t *testing.T) {
	cases := []struct {
		file string
		raw  string
	}{
		{"thehackernews.xml", "Sat, 04 Jul 2026 18:17:53 +0530"},
		{"krebs.xml", "Thu, 02 Jul 2026 19:27:33 +0000"},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			want, err := time.Parse(time.RFC1123Z, tc.raw)
			if err != nil {
				t.Fatalf("parse expected time: %v", err)
			}
			items := loadFeed(t, tc.file)
			if !items[0].Published.Equal(want) {
				t.Errorf("published = %s, want %s", items[0].Published, want.UTC())
			}
		})
	}
}

func rss(title, creator string) string {
	return `<?xml version="1.0"?><rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><channel><title>f</title><item><title>` + title +
		`</title><link>https://a.example/1</link><dc:creator>` + creator + `</dc:creator></item></channel></rss>`
}

func TestTitleAndAuthorEntitiesAreDecoded(t *testing.T) {
	cases := []struct {
		name, xml, want string
	}{
		{"HTML in CDATA", "<![CDATA[R&amp;D&nbsp;&#8216;leak&#8217;]]>", "R&D ‘leak’"},
		{"escaped once", "R&amp;D", "R&D"},
		{"escaped twice", "R&amp;amp;D", "R&D"},
		{"words that look like tags", "Sandboxed &amp;lt;iframe&amp;gt; escape", "Sandboxed <iframe> escape"},
	}
	for _, tc := range cases {
		items, err := Feed(strings.NewReader(rss(tc.xml, tc.xml)))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if it := items[0]; it.Title != tc.want || it.Author != tc.want {
			t.Errorf("%s: title = %q, author = %q, want %q", tc.name, it.Title, it.Author, tc.want)
		}
	}
}

func TestFeedTextHasNoControlCharacters(t *testing.T) {
	const creator = "Jo&#x9b;1m Doe"
	cases := []struct {
		name, body, title string
	}{
		{"JSON Feed", `{"version":"https://jsonfeed.org/version/1.1","title":"f","items":[{"id":"1","url":"https://a.example/1?;\u009b2J",
			"title":"Patch\u001b]52;c;ZQ==\u0007\n  now \u202e","authors":[{"name":"Jo\u001b[1m Doe"}]}]}`, "Patch]52;c;ZQ== now"},
		{"C1 character reference", rss("Patch &#x9b;2Jnow", creator), ""},
		{"escaped ESC in CDATA", rss("<![CDATA[Patch &#27;[2Jnow]]>", creator), "Patch [2Jnow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			items, err := Feed(strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			it := items[0]
			for field, value := range map[string]string{"title": it.Title, "author": it.Author, "link": it.Link} {
				if value == "" || strings.ContainsFunc(value, unicode.IsControl) {
					t.Errorf("%s = %q", field, value)
				}
			}
			if tc.title != "" && it.Title != tc.title {
				t.Errorf("title = %q, want %q", it.Title, tc.title)
			}
		})
	}
}

func TestAnswerThatIsNoFeedIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"JSON with an error message":  `{"error":"an API key is required"}`,
		"JSON with another version":   `{"version":"1.0","status":"error","items":[]}`,
		"JSON problem document":       `{"type":"about:blank","title":"Unauthorized","status":401}`,
		"RSS without a channel":       `<?xml version="1.0"?><rss version="2.0"><error>an API key is required</error></rss>`,
		"Atom with an error message":  `<feed xmlns="http://www.w3.org/2005/Atom"><error>an API key is required</error></feed>`,
		"XML that is not a feed":      `<?xml version="1.0"?><error>an API key is required</error>`,
		"text instead of a document":  `an API key is required`,
		"nothing at all":              ``,
		"page for people, not a feed": `<!doctype html><html><head><title>News</title></head></html>`,
	} {
		if items, err := Feed(strings.NewReader(body)); err == nil {
			t.Errorf("%s was read as a feed with %d items", name, len(items))
		}
	}
}

func TestFeedWithoutItemsIsNotAnError(t *testing.T) {
	for name, body := range map[string]string{
		"RSS":       `<?xml version="1.0"?><rss version="2.0"><channel><title>News</title></channel></rss>`,
		"Atom":      `<feed xmlns="http://www.w3.org/2005/Atom"><title>News</title><id>urn:news</id></feed>`,
		"JSON Feed": `{"version":"https://jsonfeed.org/version/1.1","title":"News","items":[]}`,
	} {
		if items, err := Feed(strings.NewReader(body)); err != nil || len(items) != 0 {
			t.Errorf("%s: %d items, %v; want none and no error", name, len(items), err)
		}
	}
}

func TestFeedExactTitles(t *testing.T) {
	cases := []struct {
		file  string
		title string
	}{
		{"krebs.xml", "FBI Seizes NetNut Proxy Platform, Popa Botnet"},
		{"thehackernews.xml", "U.S. Government Entity Paid Kairos $1 Million in Data-Theft Extortion Case"},
		{"darkreading.xml", "Chinese LLMs Broaden the Gap Between Attackers & Defenders"},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			items := loadFeed(t, tc.file)
			if items[0].Title != tc.title {
				t.Errorf("first title = %q, want %q", items[0].Title, tc.title)
			}
		})
	}
}
