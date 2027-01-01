/*
©AngelaMos | 2026
lookup_test.go

Tests for looking up an address, and for which databases are used for it

The files in testdata are test databases of MaxMind. Those of testkit stand in
for DB-IP. They know other addresses, so an answer shows which of them was
asked. sourceList takes the place of the table with the sources.

Tests:
  Location and network come from a database each, and either can be blank
  A file of MaxMind is preferred, and one that cannot be read is an error
  The source of a database is recorded, or the database is not used

Connects to:
  lookup.go - the code under test
  download_test.go - has the website for downloads, and uses helpers from here
  geoip.go (testkit) - has the databases that stand in for DB-IP
*/

package geo

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/testkit"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	maxMindCity = "testdata/GeoLite2-City-Test.mmdb"
	maxMindASN  = "testdata/GeoLite2-ASN-Test.mmdb"
	maxMindIP   = "89.160.20.112"
)

var (
	maxMindPlace = types.GeoInfo{
		CountryCode: "SE",
		Country:     "Sweden",
		City:        "Linköping",
		Latitude:    58.4167,
		Longitude:   15.6167,
	}
	maxMindNetwork = types.GeoInfo{ASN: 29518, Org: "Bredband2 AB"}
)

func together(place, network types.GeoInfo) *types.GeoInfo {
	place.ASN, place.Org = network.ASN, network.Org
	return &place
}

func addFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()

	path := filepath.Join(dir, name+extension)
	require.NoError(t, os.WriteFile(path, content, 0o600))
	return path
}

func read(t *testing.T, path string) []byte {
	t.Helper()

	content, err := os.ReadFile(path)
	require.NoError(t, err)
	return content
}

type sourceList struct {
	mu    sync.Mutex
	names []string
	err   error
}

func (s *sourceList) AddGeoSource(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.err != nil {
		return s.err
	}
	s.names = append(s.names, name)
	return nil
}

func openLookup(t *testing.T, dir string) (*Lookup, *bytes.Buffer) {
	t.Helper()
	return openLookupWith(t, dir, &sourceList{})
}

func openLookupWith(
	t *testing.T, dir string, sources SourceStore,
) (*Lookup, *bytes.Buffer) {
	t.Helper()

	var log bytes.Buffer
	lookup, err := NewLookup(
		t.Context(), config.GeoIPConfig{Dir: dir}, sources,
		zerolog.New(zerolog.SyncWriter(&log)),
	)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, lookup.Close()) })
	return lookup, &log
}

func assertLocated(
	t *testing.T, lookup *Lookup, ip string, want *types.GeoInfo,
) {
	t.Helper()

	info, err := lookup.Resolve(ip)
	require.NoError(t, err)
	assert.Equal(t, want, info)
}

func TestEachDatabaseContributesItsPart(t *testing.T) {
	dbip, maxMind := testkit.GeoIPDir(t), t.TempDir()
	addFile(t, maxMind, config.MaxMindCity, read(t, maxMindCity))
	addFile(t, maxMind, config.MaxMindASN, read(t, maxMindASN))
	withoutCity := types.GeoInfo{
		CountryCode: "US",
		Country:     "United States",
		Latitude:    39.5,
		Longitude:   -98.25,
	}

	tests := []struct {
		name string
		dir  string
		ip   string
		want *types.GeoInfo
	}{
		{"both of DB-IP", dbip, "127.0.0.1", &testkit.Loopback},
		{"location only", dbip, "203.0.113.7", &withoutCity},
		{
			"network only", dbip, "198.51.100.9",
			&types.GeoInfo{ASN: 64501, Org: "Example Documentation"},
		},
		{
			"IPv6", dbip, "2001:db8::1", together(
				withoutCity, types.GeoInfo{ASN: 64502, Org: "Example IPv6"},
			),
		},
		{"address in neither", dbip, "192.168.1.1", nil},
		{
			"both of MaxMind", maxMind, maxMindIP,
			together(maxMindPlace, maxMindNetwork),
		},
		{"no database", t.TempDir(), "127.0.0.1", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookup, _ := openLookup(t, tt.dir)
			assertLocated(t, lookup, tt.ip, tt.want)
		})
	}
}

func TestFileOfMaxMindIsPreferred(t *testing.T) {
	dir := testkit.GeoIPDir(t)
	addFile(t, dir, config.MaxMindCity, read(t, maxMindCity))

	lookup, log := openLookup(t, dir)
	assertLocated(t, lookup, maxMindIP, &maxMindPlace)
	assertLocated(t, lookup, "127.0.0.1", together(
		types.GeoInfo{}, testkit.Loopback,
	))
	assert.Contains(t, log.String(), `"type":"GeoLite2-City"`)
	assert.Contains(t, log.String(),
		`"type":"DBIP-ASN-Lite (compat=GeoLite2-ASN)"`,
	)
	assert.NotContains(t, log.String(), `"type":"DBIP-City-Lite"`)
}

func TestUnreadableFileOfMaxMindIsAnError(t *testing.T) {
	for _, name := range []string{config.MaxMindCity, config.MaxMindASN} {
		dir := testkit.GeoIPDir(t)
		broken := addFile(t, dir, name, []byte("<html>"))
		_, err := NewLookup(
			t.Context(), config.GeoIPConfig{Dir: dir},
			&sourceList{}, zerolog.Nop(),
		)
		assert.ErrorContains(t, err, broken)
	}
}

func TestSourceIsRecordedOnceItsDatabaseIsThere(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		waitUntil(t, "2026-12-26")
		dir := t.TempDir()
		sourcesWith := func(site answer) []string {
			var sources sourceList
			lookup, _ := openLookupWith(t, dir, &sources)
			keepCurrent(t, lookup, &website{answer: site})
			return sources.names
		}

		assert.Empty(t, sourcesWith(refuse))
		for _, site := range []answer{filesOf(t, "2026-12"), refuse} {
			assert.Equal(t,
				[]string{config.DBIP, config.DBIP}, sourcesWith(site),
			)
		}
		addFile(t, dir, config.MaxMindASN, read(t, maxMindASN))
		assert.Equal(t,
			[]string{config.DBIP, config.MaxMind}, sourcesWith(refuse),
		)
		addFile(t, dir, config.MaxMindCity, read(t, maxMindCity))
		assert.Equal(t,
			[]string{config.MaxMind, config.MaxMind}, sourcesWith(refuse),
		)
	})
}

func TestDatabaseIsNotUsedUntilItsSourceIsRecorded(t *testing.T) {
	sources := &sourceList{err: errors.New("connection refused")}
	_, err := NewLookup(
		t.Context(), config.GeoIPConfig{Dir: testkit.GeoIPDir(t)},
		sources, zerolog.Nop(),
	)
	require.ErrorIs(t, err, sources.err)

	synctest.Test(t, func(t *testing.T) {
		waitUntil(t, "2026-12-26")
		dir := t.TempDir()
		lookup, log := openLookupWith(t, dir, sources)
		keepCurrent(t, lookup, &website{answer: filesOf(t, "2026-12")})
		assertLocated(t, lookup, "127.0.0.1", nil)
		assert.Empty(t, fileNames(t, dir))
		assert.Contains(t, log.String(), sources.err.Error())
	})
}
