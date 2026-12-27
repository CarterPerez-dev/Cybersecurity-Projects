// ©AngelaMos | 2026
// parser.go

package wikipedia

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/PuerkitoBio/goquery"
)

const (
	// Only the headlines are a list at the top level of the page. The lists of
	// the footer and of the toolbox for editors are further down.
	headlineSelector = ".mw-parser-output > ul > li"

	// Every headline has its article in bold. The other links only explain
	// names and places.
	articleSelector = "b a, a:has(b)"
)

type Response struct {
	RevID int64
	HTML  string
}

type ITNEntry struct {
	Text        string
	ArticleSlug string
}

type rawAPI struct {
	Error struct {
		Code string `json:"code"`
		Info string `json:"info"`
	} `json:"error"`
	Parse struct {
		Title string `json:"title"`
		RevID int64  `json:"revid"`
		Text  struct {
			Star string `json:"*"`
		} `json:"text"`
	} `json:"parse"`
}

// DecodeResponse has to look for an error itself, because Wikipedia sends it
// with status 200.
func DecodeResponse(body []byte) (Response, error) {
	var r rawAPI
	if err := json.Unmarshal(body, &r); err != nil {
		return Response{}, fmt.Errorf("decode wikipedia response: %w", err)
	}
	if r.Error.Code != "" {
		return Response{}, fmt.Errorf(
			"wikipedia error %s: %s", r.Error.Code, r.Error.Info)
	}
	if r.Parse.RevID == 0 {
		return Response{}, errors.New("wikipedia response has no revision")
	}
	return Response{RevID: r.Parse.RevID, HTML: r.Parse.Text.Star}, nil
}

func ParseEntries(html string) []ITNEntry {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	if err != nil {
		return nil
	}
	var out []ITNEntry
	doc.Find(headlineSelector).Each(func(_ int, s *goquery.Selection) {
		href, _ := s.Find(articleSelector).First().Attr("href")
		slug := slugFromHref(href)
		if slug == "" {
			return
		}
		out = append(out, ITNEntry{
			Text:        strings.TrimSpace(s.Text()),
			ArticleSlug: slug,
		})
	})
	return out
}

func slugFromHref(href string) string {
	const prefix = "/wiki/"
	if !strings.HasPrefix(href, prefix) {
		return ""
	}
	slug := strings.TrimPrefix(href, prefix)
	if hash := strings.Index(slug, "#"); hash >= 0 {
		slug = slug[:hash]
	}
	return slug
}
