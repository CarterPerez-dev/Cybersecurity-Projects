// ©AngelaMos | 2026
// client.go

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

	// An archive has about 3 MB, or 8 MB on a busy day, and three times as much
	// when it is unpacked.
	maxListBytes     = 4 << 10
	maxArchiveBytes  = 32 << 20
	maxUnpackedBytes = 128 << 20

	// A few articles have megabytes of links in the last column. The reader
	// returns a longer row in pieces, and only one of them can have all columns.
	maxRowBytes = 1 << 20

	// The rows of version 2.1 of the Global Knowledge Graph.
	articleColumns = 27
	themesColumn   = 7
	themeSeparator = ";"

	// GDELT publishes a file for every quarter of an hour.
	quarterHour = 15 * time.Minute
)

var (
	// ErrMissing is the answer for a file that GDELT has not published, or not
	// yet.
	ErrMissing = errors.New("gdelt: file is missing")

	// ErrBroken is the answer for a file without articles that can be counted.
	ErrBroken = errors.New("gdelt: broken file")
)

// GDELT counts nothing for a theme that is not in its list:
// https://data.gdeltproject.org/api/v2/guides/LOOKUP-GKGTHEMES.TXT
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

// NewestFile returns the time in the name of the last file. GDELT publishes a
// file up to a quarter of an hour before that time.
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

// CountArticles returns how many articles a file has in all and about each theme.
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

// unpack only has to check the size that the archive declares, because the
// reader fails on a file that turns out to be larger.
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
