/*
©AngelaMos | 2026
ingest.go

Reads the feeds in parallel and stores the articles that are new

A feed that fails is noted in its SourceResult and never stops the others. Only
the newest 1,000 items of a feed are kept, because the clustering compares every
pair of articles. Some vendors keep all bulletins on one page, so an address
keeps its #anchor if a feed links to several of that page.

Key exports:
  Run - Reads the given feeds once
  Summary, SourceResult - What each feed brought, or why it failed

Connects to:
  pipeline.go - calls Run
  fetch.go, parse.go, normalize.go, extract.go - the steps for one feed
  store.go - StoreFeed writes a feed completely or not at all
*/

package ingest

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/cve"
	"github.com/CarterPerez-dev/nadezhda/internal/fetch"
	"github.com/CarterPerez-dev/nadezhda/internal/normalize"
	"github.com/CarterPerez-dev/nadezhda/internal/parse"
	"github.com/CarterPerez-dev/nadezhda/internal/source"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

const maxItemsPerFeed = 1000

var errEverySourceFailed = errors.New("every source failed")

type SourceResult struct {
	Name        string
	Parsed      int
	Dropped     int
	New         int
	Duplicates  int
	CVEs        int
	ItemErrors  int
	NotModified bool
	Err         error
}

type Summary struct {
	Results []SourceResult
}

func (s Summary) Totals() (newArticles, duplicates, failed int) {
	for _, r := range s.Results {
		newArticles += r.New
		duplicates += r.Duplicates
		if r.Err != nil {
			failed++
		}
	}
	return newArticles, duplicates, failed
}

func (s Summary) Err() error {
	if _, _, failed := s.Totals(); failed > 0 && failed == len(s.Results) {
		return errEverySourceFailed
	}
	return nil
}

func (s Summary) ItemErrors() int {
	total := 0
	for _, r := range s.Results {
		total += r.ItemErrors
	}
	return total
}

func Run(ctx context.Context, fc *fetch.Client, st *store.Store, cfg config.Config, targets []source.Source, now time.Time) (Summary, error) {
	results := make([]SourceResult, len(targets))

	workers := cfg.Fetch.Workers
	if workers < 1 {
		workers = 1
	}

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(workers)

	for i, src := range targets {
		results[i].Name = src.Name
		g.Go(func() error {
			process(gctx, fc, st, cfg, src, now, &results[i])
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return Summary{Results: results}, err
	}
	return Summary{Results: results}, nil
}

func process(ctx context.Context, fc *fetch.Client, st *store.Store, cfg config.Config, src source.Source, now time.Time, out *SourceResult) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(cfg.Fetch.SourceTimeoutSeconds)*time.Second)
	defer cancel()

	id, err := st.UpsertSource(store.SourceInput{
		Name: src.Name, Title: src.Title, URL: src.URL, Type: string(src.Type),
		Weight: src.Weight, Tags: src.Tags, Enabled: src.Enabled,
	})
	if err != nil {
		out.Err = err
		return
	}

	prev, _, err := st.GetFetchState(id)
	if err != nil {
		out.Err = err
		return
	}

	res, err := fc.Fetch(ctx, fetch.Request{
		URL: src.URL, ETag: prev.ETag, LastModified: prev.LastModified,
	})
	if err != nil {
		out.Err = err
		return
	}

	if res.NotModified {
		out.NotModified = true
		out.Err = st.UpsertFetchState(id, store.FetchState{
			ETag: prev.ETag, LastModified: prev.LastModified,
			LastFetched: now.Unix(), LastStatus: int64(res.Status),
		})
		return
	}

	items, err := parse.Feed(bytes.NewReader(res.Body))
	if err != nil {
		out.Err = err
		return
	}
	out.Parsed = len(items)
	items = newest(items, maxItemsPerFeed)
	out.Dropped = out.Parsed - len(items)

	urls := articleURLs(items, cfg.Cluster.TrackingParams)
	batch := make([]store.FeedItem, 0, len(items))
	for i, it := range items {
		if urls[i].url == "" {
			out.ItemErrors++
			continue
		}
		batch = append(batch, feedItem(it, urls[i], id, now))
	}

	counts, err := st.StoreFeed(ctx, id, batch, store.FetchState{
		ETag: res.ETag, LastModified: res.LastModified,
		LastFetched: now.Unix(), LastStatus: int64(res.Status),
	})
	if err != nil {
		out.Err = err
		return
	}
	out.New, out.Duplicates, out.CVEs = counts.New, counts.Duplicates, counts.CVEs
}

func newest(items []parse.Item, limit int) []parse.Item {
	if len(items) <= limit {
		return items
	}
	slices.SortStableFunc(items, func(a, b parse.Item) int { return b.Published.Compare(a.Published) })
	return items[:limit]
}

type articleURL struct {
	url      string
	anchored string
}

func articleURLs(items []parse.Item, trackingParams []string) []articleURL {
	urls := make([]articleURL, len(items))
	anchors := make(map[string]map[string]struct{})
	for i, it := range items {
		page, err := normalize.CanonicalURL(it.Link, trackingParams)
		if err != nil {
			continue
		}
		anchor := normalize.Fragment(it.Link)
		urls[i] = articleURL{url: page, anchored: page + anchor}
		if anchors[page] == nil {
			anchors[page] = make(map[string]struct{})
		}
		anchors[page][anchor] = struct{}{}
	}
	for i, u := range urls {
		if len(anchors[u.url]) > 1 {
			urls[i].url = u.anchored
		}
	}
	return urls
}

func feedItem(it parse.Item, at articleURL, sourceID int64, now time.Time) store.FeedItem {
	summary := normalize.StripHTML(it.Summary)
	body := normalize.StripHTML(it.Body)

	var publishedAt int64
	if !it.Published.IsZero() {
		publishedAt = min(it.Published.Unix(), now.Unix())
	}

	item := store.FeedItem{
		Article: store.Article{
			SourceID:     sourceID,
			CanonicalURL: at.url,
			ContentHash:  normalize.ContentHash(at.url),
			TitleHash:    normalize.TitleHash(normalize.NormalizeTitle(it.Title)),
			Title:        it.Title,
			Summary:      normalize.WithoutEdges(summary),
			Body:         normalize.WithoutEdges(body),
			Author:       it.Author,
			PublishedAt:  publishedAt,
			FetchedAt:    now.Unix(),
		},
		CVEs: cve.Extract(it.Title, summary, body),
	}
	if at.anchored != at.url {
		anchored := item.Article
		anchored.CanonicalURL = at.anchored
		anchored.ContentHash = normalize.ContentHash(at.anchored)
		item.Anchored = &anchored
	}
	return item
}
