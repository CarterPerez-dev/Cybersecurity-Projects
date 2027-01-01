/*
©AngelaMos | 2026
parser.go

Reads the headlines out of the news box of Wikipedia

DecodeResponse unpacks an answer of the API, and looks for an error in it,
because that comes with the status 200 as well. ParseEntries takes the items
of the list at the top level of the HTML. The link in bold names the article
that a headline is about, and an item without one is skipped.

Key exports:
  Response, DecodeResponse - HTML of the box with the number of its revision
  ITNEntry, ParseEntries - Text of a headline with the name of its article

Connects to:
  client.go - decodes the answer
  collector.go - parses the HTML of each revision
*/

package wikipedia

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/PuerkitoBio/goquery"
)

const (
	headlineSelector = ".mw-parser-output > ul > li"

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
