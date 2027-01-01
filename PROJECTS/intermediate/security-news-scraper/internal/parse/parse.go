/*
©AngelaMos | 2026
parse.go

Reads an RSS, Atom, or JSON feed into a list of items

gofeed takes any JSON object for a feed, also an error message, so a feed
without items has to say what it is before isFeed accepts it. Titles and authors
are decoded once more, because some feeds put escaped HTML into them. An item
without a readable date has a zero time.

Key exports:
  Feed, Item - Reads a feed, and one entry of it

Connects to:
  ingest.go - calls Feed, and strips the HTML of summary and body
  normalize.go - CleanLine and CleanText remove control characters
*/

package parse

import (
	"errors"
	"fmt"
	"html"
	"io"
	"strings"
	"time"

	"github.com/mmcdole/gofeed"

	"github.com/CarterPerez-dev/nadezhda/internal/normalize"
)

const (
	typeJSON        = "json"
	jsonFeedVersion = "jsonfeed.org/version/"
)

var errNotAFeed = errors.New("the answer is not a feed")

type Item struct {
	Title      string
	Link       string
	Summary    string
	Body       string
	Author     string
	Published  time.Time
	Categories []string
}

var timeLayouts = []string{time.RFC1123Z, time.RFC1123, time.RFC822Z, time.RFC822, time.RFC3339}

func Feed(r io.Reader) ([]Item, error) {
	feed, err := gofeed.NewParser().Parse(r)
	if err == nil && !isFeed(feed) {
		err = errNotAFeed
	}
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	items := make([]Item, 0, len(feed.Items))
	for _, it := range feed.Items {
		items = append(items, Item{
			Title:      decodeLine(it.Title),
			Link:       strings.TrimSpace(normalize.CleanText(it.Link)),
			Summary:    it.Description,
			Body:       it.Content,
			Author:     decodeLine(author(it)),
			Published:  published(it),
			Categories: it.Categories,
		})
	}
	return items, nil
}

func isFeed(feed *gofeed.Feed) bool {
	switch {
	case len(feed.Items) > 0:
		return true
	case feed.FeedType == typeJSON:
		return strings.Contains(feed.FeedVersion, jsonFeedVersion)
	default:
		return feed.Title != "" || feed.Link != "" || feed.Description != ""
	}
}

func decodeLine(s string) string {
	return normalize.CleanLine(html.UnescapeString(s))
}

func author(it *gofeed.Item) string {
	if it.Author != nil && it.Author.Name != "" {
		return it.Author.Name
	}
	if len(it.Authors) > 0 {
		return it.Authors[0].Name
	}
	return ""
}

func published(it *gofeed.Item) time.Time {
	if it.PublishedParsed != nil {
		return it.PublishedParsed.UTC()
	}
	if it.UpdatedParsed != nil {
		return it.UpdatedParsed.UTC()
	}
	raw := strings.TrimSpace(it.Published)
	if raw == "" {
		raw = strings.TrimSpace(it.Updated)
	}
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
