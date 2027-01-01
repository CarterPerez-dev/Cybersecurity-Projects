// ©AngelaMos | 2026
// parse.go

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
