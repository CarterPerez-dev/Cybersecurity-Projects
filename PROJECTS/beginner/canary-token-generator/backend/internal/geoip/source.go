/*
©AngelaMos | 2026
source.go

The two suppliers of the databases, DB-IP and MaxMind

DB-IP needs no account. Its URL names the month, so the file of the month before
can stand in for one that is missing. MaxMind needs an account ID and a license
key, and sends an archive that is read to its end, where gzip compares the
checksum. The manage page refuses any name for a source but the two below
(event.ts), and has a credit for each of them (copy.ts).

Key exports:
  SourceDBIP, SourceMaxMind - Names of the two, stored with every location

Connects to:
  service.go - puts them in the order of preference
  update.go - sends the requests and unpacks the answers
*/

package geoip

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
)

const (
	SourceDBIP    = "dbip"
	SourceMaxMind = "maxmind"

	editionInURL = "{edition}"
	monthInURL   = "{month}"
)

var errNoDatabase = errors.New("no database in the archive")

type source struct {
	name        string
	city        database
	asn         database
	url         string
	accountID   string
	licenseKey  string
	monthsToTry int
	unpack      func(archive io.Reader) (io.Reader, error)
}

func dbip() *source {
	return &source{
		name: SourceDBIP,
		city: database{edition: "dbip-city-lite"},
		asn:  database{edition: "dbip-asn-lite"},
		url: "https://download.db-ip.com/free/" +
			editionInURL + "-" + monthInURL + ".mmdb.gz",
		monthsToTry: 2,
		unpack: func(archive io.Reader) (io.Reader, error) {
			return gzip.NewReader(archive)
		},
	}
}

func maxMind(accountID, licenseKey string) *source {
	return &source{
		name: SourceMaxMind,
		city: database{edition: "GeoLite2-City"},
		asn:  database{edition: "GeoLite2-ASN"},
		url: "https://download.maxmind.com/geoip/databases/" +
			editionInURL + "/download?suffix=tar.gz",
		accountID:   accountID,
		licenseKey:  licenseKey,
		monthsToTry: 1,
		unpack:      databaseInArchive,
	}
}

func (s *source) files() []string {
	files := []string{}
	for _, db := range []*database{&s.city, &s.asn} {
		if db.path != "" {
			files = append(files, db.path)
		}
	}
	return files
}

func (s *source) isComplete() bool {
	return s.city.path != "" && s.asn.path != ""
}

func (s *source) request(
	ctx context.Context,
	edition, month string,
) (*http.Request, error) {
	url := strings.NewReplacer(
		editionInURL, edition, monthInURL, month,
	).Replace(s.url)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if s.accountID != "" {
		req.SetBasicAuth(s.accountID, s.licenseKey)
	}
	return req, nil
}

func databaseInArchive(archive io.Reader) (io.Reader, error) {
	unzipped, err := gzip.NewReader(archive)
	if err != nil {
		return nil, err
	}
	files := tar.NewReader(unzipped)
	for {
		file, err := files.Next()
		if errors.Is(err, io.EOF) {
			return nil, errNoDatabase
		}
		if err != nil {
			return nil, err
		}
		if path.Ext(file.Name) == extension {
			return io.MultiReader(files, restOf{unzipped}), nil
		}
	}
}

type restOf struct {
	archive io.Reader
}

func (r restOf) Read([]byte) (int, error) {
	err := copyAtMost(io.Discard, r.archive, maxDatabaseBytes)
	if err != nil {
		return 0, err
	}
	return 0, io.EOF
}
