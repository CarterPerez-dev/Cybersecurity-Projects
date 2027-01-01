/*
©AngelaMos | 2026
client.go

Client for the files in which GDELT lists the news of every quarter of an hour

NewestFile returns the time in the name of the last file, which can be up to a
quarter of an hour ahead. CountArticles downloads a file and counts its
articles, in all and about each theme. The size is limited before and after
unpacking, because an archive can be far larger inside. The largest one that
GDELT has published has 51 MB, and 155 MB unpacked, and both limits are about
twice as high. Only the archive is held in memory, the articles are counted
while they are unpacked. The files only have themes from
https://data.gdeltproject.org/api/v2/guides/LOOKUP-GKGTHEMES.TXT.

Key exports:
  Client, NewClient, ClientConfig - Downloads the files and counts
  DefaultThemes - Themes that are counted if the collector gets no others
  ErrMissing, ErrBroken - A file that is not there, or that cannot be counted

Connects to:
  collector.go - calls both methods through Fetcher
  baseline.go - Count is the result
  client.go (httpx) - limits and repeats the requests, and caps the downloads
*/

package gdelt

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/httpx"
)

const (
	defaultGDELTBaseURL = "https://data.gdeltproject.org"
	pathFiles           = "/gdeltv2/"
	pathLastUpdate      = pathFiles + "lastupdate.txt"
	articlesSuffix      = ".gkg.csv"
	archiveSuffix       = articlesSuffix + ".zip"
	fileTimeLayout      = "20060102150405"
	defaultGDELTRate    = time.Second
	defaultGDELTBurst   = 1 + newFilesPerPoll + oldFilesPerPoll
	defaultGDELTBudget  = 5
	defaultGDELTBreaker = 60 * time.Second
	defaultGDELTTimeout = time.Minute

	maxListBytes     = 4 << 10
	maxArchiveBytes  = 96 << 20
	maxUnpackedBytes = 320 << 20

	maxRowBytes = 1 << 20

	articleColumns = 27
	themesColumn   = 7
	themeSeparator = ";"

	quarterHour = 15 * time.Minute
)

var (
	ErrMissing = errors.New("gdelt: file is missing")

	ErrBroken = errors.New("gdelt: broken file")
)

var DefaultThemes = []string{
	"NATURAL_DISASTER",
	"ARMEDCONFLICT",
	"TAX_DISEASE_OUTBREAK",
	"ECON_BANKRUPTCY",
	"TERROR",
}

type ClientConfig struct {
	BaseURL string
}

type Client struct {
	hx *httpx.Client
}

func NewClient(cfg ClientConfig) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultGDELTBaseURL
	}
	return &Client{
		hx: httpx.New(httpx.Config{
			Name:                     "gdelt",
			BaseURL:                  cfg.BaseURL,
			Rate:                     rate.Every(defaultGDELTRate),
			Burst:                    defaultGDELTBurst,
			ConsecutiveFailureBudget: defaultGDELTBudget,
			BreakerTimeout:           defaultGDELTBreaker,
			RequestTimeout:           defaultGDELTTimeout,
		}),
	}
}

func (c *Client) NewestFile(ctx context.Context) (time.Time, error) {
	list, err := c.hx.GetBytes(ctx, pathLastUpdate, nil, maxListBytes)
	if err != nil {
		return time.Time{}, fmt.Errorf("gdelt file list: %w", err)
	}
	for field := range strings.FieldsSeq(string(list)) {
		stamp, found := strings.CutSuffix(path.Base(field), archiveSuffix)
		if !found {
			continue
		}
		file, err := time.Parse(fileTimeLayout, stamp)
		if err != nil {
			return time.Time{}, fmt.Errorf("gdelt file list: %w", err)
		}
		return file, nil
	}
	return time.Time{}, errors.New("gdelt file list: no file with articles")
}

func (c *Client) CountArticles(
	ctx context.Context,
	file time.Time,
	themes []string,
) (Count, error) {
	stamp := file.UTC().Format(fileTimeLayout)
	archive, err := c.hx.GetBytes(
		ctx, pathFiles+stamp+archiveSuffix, nil, maxArchiveBytes)
	var refusal *httpx.StatusError
	switch {
	case errors.As(err, &refusal) && refusal.Code == http.StatusNotFound:
		return Count{}, ErrMissing
	case errors.Is(err, httpx.ErrTooLarge):
		return Count{}, fmt.Errorf("%w %s: %w", ErrBroken, stamp, err)
	case err != nil:
		return Count{}, fmt.Errorf("gdelt file %s: %w", stamp, err)
	}
	articles, err := unpack(archive, stamp+articlesSuffix)
	if err != nil {
		return Count{}, fmt.Errorf("%w %s: %w", ErrBroken, stamp, err)
	}
	defer func() { _ = articles.Close() }()

	count, err := countThemes(articles, themes)
	if err != nil {
		return Count{}, fmt.Errorf("%w %s: %w", ErrBroken, stamp, err)
	}
	return count, nil
}

func unpack(archive []byte, name string) (io.ReadCloser, error) {
	files, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	for _, file := range files.File {
		if file.Name != name {
			continue
		}
		if file.UncompressedSize64 > maxUnpackedBytes {
			return nil, fmt.Errorf(
				"unpacks to %d bytes", file.UncompressedSize64)
		}
		return file.Open()
	}
	return nil, errors.New("not in its archive")
}

func countThemes(articles io.Reader, themes []string) (Count, error) {
	count := Count{Themes: make(map[string]int, len(themes))}
	for _, theme := range themes {
		count.Themes[theme] = 0
	}
	hasThemes := false
	rows := bufio.NewReaderSize(articles, maxRowBytes)
	for {
		row, _, err := rows.ReadLine()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Count{}, err
		}
		columns := strings.Split(string(row), "\t")
		if len(columns) != articleColumns {
			continue
		}
		count.Articles++
		if columns[themesColumn] == "" {
			continue
		}
		hasThemes = true
		found := strings.Split(columns[themesColumn], themeSeparator)
		for _, theme := range themes {
			if slices.Contains(found, theme) {
				count.Themes[theme]++
			}
		}
	}
	if !hasThemes {
		return Count{}, errors.New("no article with a theme")
	}
	return count, nil
}
