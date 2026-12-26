/*
©AngelaMos | 2026
download.go

Downloads the databases of DB-IP and renews them while hive runs

DB-IP publishes both files anew at the start of every month, under names
that contain the month. The new ones can be some hours late, and until
then those of the month before have to do. The databases of MaxMind need
an account, so the owner of the sensor has to renew them.

A download is unpacked next to the file it is meant to replace. Only a
complete database gets the name of that file and is used from then on.
Whatever else arrives is reported in the log, and the old file stays.
Lookups go on all the time. KeepCurrent closes the channel it is given
as soon as both databases are there or the first attempt to get them is
over, so that whoever needs them can wait for that.

Somebody can start hive twice in the same directory. Every download has
a file of its own, so two processes never write into the same one. The
file of a process that was killed stays behind. No download goes on for
longer than its time limit, so a file that is older belongs to nobody.

A server can accept a connection and then stay silent until the download
is given up. The other file does not wait for that, and the time until
the next attempt runs from the start of the last one, not from its end.
*/

package geo

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"

	"github.com/CarterPerez-dev/hive/internal/config"
)

const yearAndMonth = "2006-01"

func (l *Lookup) KeepCurrent(
	ctx context.Context, ready chan<- struct{},
) {
	ticker := time.NewTicker(config.DefaultGeoIPCheckInterval)
	defer ticker.Stop()

	announce := sync.OnceFunc(func() { close(ready) })
	if l.city.isLoaded() && l.asn.isLoaded() {
		announce()
	}
	for {
		l.update(ctx)
		announce()

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (l *Lookup) update(ctx context.Context) {
	var downloads sync.WaitGroup
	for _, db := range l.databases() {
		if db.source != config.DBIP {
			continue
		}
		db.removeLeftovers()
		if db.needsDownload() {
			downloads.Go(func() { l.renew(ctx, db) })
		}
	}
	downloads.Wait()
}

func (l *Lookup) renew(ctx context.Context, db *database) {
	l.logger.Info().
		Str("path", db.path).
		Msg("downloading geoip database")
	err := l.download(ctx, db)
	switch {
	case err == nil:
		l.report(db, "geoip database downloaded")
	case ctx.Err() == nil:
		l.reportFailure(db, err)
	}
}

func (l *Lookup) reportFailure(db *database, err error) {
	consequence := "lookups go on without this database"
	if db.isLoaded() {
		consequence = "the old file stays in use"
	}
	l.logger.Warn().Err(err).
		Str("path", db.path).
		Msg("geoip download failed, " + consequence)
}

func (l *Lookup) download(ctx context.Context, db *database) error {
	ctx, cancel := context.WithTimeout(
		ctx, config.DefaultGeoIPDownloadTimeout,
	)
	defer cancel()

	packed, err := l.request(ctx, db.name)
	if err != nil {
		return err
	}
	defer func() { _ = packed.Close() }()

	if err := os.MkdirAll(filepath.Dir(db.path), 0o755); err != nil {
		return err
	}
	partial := db.partial(rand.Text())
	defer func() { _ = os.Remove(partial) }()
	if err := unpack(
		packed, partial, config.DefaultMaxGeoIPSize,
	); err != nil {
		return fmt.Errorf("unpacking: %w", err)
	}

	reader, err := maxminddb.Open(partial)
	if err != nil {
		return err
	}
	err = l.sources.AddGeoSource(ctx, db.source)
	if err == nil {
		err = os.Rename(partial, db.path)
	}
	if err != nil {
		return errors.Join(err, reader.Close())
	}
	return db.replace(reader)
}

func (l *Lookup) request(
	ctx context.Context, name string,
) (io.ReadCloser, error) {
	today := time.Now().UTC()
	packed, err := l.requestMonth(ctx, name, today)
	if errors.Is(err, fs.ErrNotExist) {
		monthBefore := today.AddDate(0, 0, -today.Day())
		packed, err = l.requestMonth(ctx, name, monthBefore)
	}
	return packed, err
}

func (l *Lookup) requestMonth(
	ctx context.Context, name string, month time.Time,
) (io.ReadCloser, error) {
	url := fmt.Sprintf(
		config.DBIPDownloadURL, name, month.Format(yearAndMonth),
	)
	req, err := http.NewRequestWithContext(
		ctx, http.MethodGet, url, nil,
	)
	if err != nil {
		return nil, err
	}

	resp, err := l.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		return resp.Body, nil
	}

	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%s: %w", url, fs.ErrNotExist)
	}
	return nil, fmt.Errorf("%s: %s", url, resp.Status)
}

func unpack(packed io.Reader, path string, limit int64) error {
	unpacked, err := gzip.NewReader(packed)
	if err != nil {
		return err
	}
	file, err := os.Create(path)
	if err != nil {
		return err
	}

	_, err = io.CopyN(file, unpacked, limit)
	switch {
	case err == nil:
		err = fmt.Errorf("larger than %d bytes", limit)
	case errors.Is(err, io.EOF):
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}
