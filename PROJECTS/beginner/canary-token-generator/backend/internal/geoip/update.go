/*
©AngelaMos | 2026
update.go

Downloads the databases, and new ones every month

RunUpdateLoop compares the months in the file names once an hour. DB-IP puts the
files of a month online in the course of its first day, so a month counts from
its second day on, and the month before has to do while a file is missing. A
download only becomes the new file once it could be opened as a database, so a
broken one never replaces a good one. If it fails after the server has begun to
send it, it is not repeated for a day, because each attempt costs the supplier
up to 60 MB of traffic.

Key exports:
  Service.RunUpdateLoop - Looks for newer files until the context ends

Connects to:
  main.go (canary) - runs the loop in the background
  source.go - has the URLs and unpacks the answers
  service.go - opens the files and puts them into use
*/

package geoip

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

const (
	extension   = ".mmdb"
	monthLayout = "2006-01"

	updateInterval   = time.Hour
	downloadTimeout  = 3 * time.Hour
	maxDatabaseBytes = 512 << 20

	publishingTime = 24 * time.Hour

	repeatInterval = 24 * time.Hour
)

var errTooLarge = errors.New("larger than a database can be")

func (s *Service) RunUpdateLoop(ctx context.Context) {
	for {
		s.update(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(updateInterval):
		}
	}
}

func (s *Service) update(ctx context.Context) {
	for _, src := range s.sources {
		s.renew(ctx, src, &src.city)
		s.renew(ctx, src, &src.asn)
		if src.isComplete() {
			return
		}
	}
}

func (s *Service) renew(ctx context.Context, src *source, db *database) {
	newest := time.Now().UTC().Add(-publishingTime)
	for age := range src.monthsToTry {
		month := time.Date(
			newest.Year(), newest.Month()-time.Month(age), 1,
			0, 0, 0, 0, time.UTC,
		).Format(monthLayout)
		path := s.pathOf(db.edition, month)
		if path <= db.path || ctx.Err() != nil {
			return
		}
		if time.Now().Before(s.retryAt[path]) {
			continue
		}
		s.logger.InfoContext(ctx, "geoip download started", "file", path)
		received, err := s.download(ctx, src, db, month, path)
		if err == nil {
			s.removeBefore(ctx, db.edition, path)
			return
		}
		if ctx.Err() != nil {
			return
		}
		wait := updateInterval
		if received {
			wait = repeatInterval
			s.retryAt[path] = time.Now().Add(wait)
		}
		s.logger.WarnContext(ctx, "geoip download failed",
			"file", path,
			"error", err,
			"in_use", s.sourceInUse().files(),
			"next_try_in", wait.String())
	}
}

func (s *Service) pathOf(edition, month string) string {
	return filepath.Join(s.dir, edition+"-"+month+extension)
}

func (s *Service) download(
	ctx context.Context,
	src *source,
	db *database,
	month, path string,
) (received bool, err error) {
	part, err := os.Create(filepath.Join(s.dir, db.edition+".part"))
	if err != nil {
		return false, err
	}
	defer func() {
		err = errors.Join(err, part.Close(), os.RemoveAll(part.Name()))
	}()

	received, err = s.fetch(ctx, src, db.edition, month, part)
	if err != nil {
		return received, err
	}
	opened, err := openDatabase(part.Name())
	if err != nil {
		return received, err
	}
	if err = os.Rename(part.Name(), path); err != nil {
		return received, errors.Join(err, opened.Close())
	}
	s.use(db, path, opened)
	return received, nil
}

func (s *Service) fetch(
	ctx context.Context,
	src *source,
	edition, month string,
	target *os.File,
) (received bool, err error) {
	req, err := src.request(ctx, edition, month)
	if err != nil {
		return false, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return false, withoutURL(err)
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()

	if resp.StatusCode != http.StatusOK {
		return false, errors.New(resp.Status)
	}
	content, err := src.unpack(resp.Body)
	if err != nil {
		return true, err
	}
	if err = copyAtMost(target, content, maxDatabaseBytes); err != nil {
		return true, err
	}
	return true, target.Sync()
}

func copyAtMost(target io.Writer, content io.Reader, limit int64) error {
	_, err := io.CopyN(target, content, limit)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return errTooLarge
	}
	return err
}

func withoutURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

func (s *Service) removeBefore(ctx context.Context, edition, path string) {
	entries, err := os.ReadDir(s.dir)
	for _, file := range s.pathsOf(edition, entries) {
		if file < path {
			err = errors.Join(err, os.Remove(file))
		}
	}
	if err != nil {
		s.logger.WarnContext(ctx, "geoip old file not deleted", "error", err)
	}
}

func (s *Service) pathsOf(edition string, entries []os.DirEntry) []string {
	var paths []string
	for _, entry := range entries {
		matches, err := filepath.Match(
			edition+"-????-??"+extension, entry.Name(),
		)
		if err == nil && matches {
			paths = append(paths, filepath.Join(s.dir, entry.Name()))
		}
	}
	return paths
}
