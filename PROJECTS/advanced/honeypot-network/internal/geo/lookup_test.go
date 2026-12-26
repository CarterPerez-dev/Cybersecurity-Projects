/*
©AngelaMos | 2026
lookup_test.go
*/

package geo

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	cityDatabase = "testdata/GeoLite2-City-Test.mmdb"
	asnDatabase  = "testdata/GeoLite2-ASN-Test.mmdb"
	noDatabase   = "testdata/none.mmdb"
)

func openLookup(t *testing.T, city, asn string) (*Lookup, string) {
	t.Helper()

	var log bytes.Buffer
	lookup, err := NewLookup(
		config.GeoIPConfig{DBPath: city, ASNDBPath: asn},
		zerolog.New(&log),
	)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, lookup.Close()) })
	return lookup, log.String()
}

func TestEachDatabaseContributesItsPart(t *testing.T) {
	located := types.GeoInfo{
		CountryCode: "SE",
		Country:     "Sweden",
		City:        "Linköping",
		Latitude:    58.4167,
		Longitude:   15.6167,
	}
	complete := located
	complete.ASN, complete.Org = 29518, "Bredband2 AB"

	tests := []struct {
		name string
		city string
		asn  string
		ip   string
		want *types.GeoInfo
	}{
		{
			"both databases", cityDatabase, asnDatabase,
			"89.160.20.112", &complete,
		},
		{
			"location only", cityDatabase, noDatabase,
			"89.160.20.112", &located,
		},
		{
			"network only", noDatabase, asnDatabase, "1.128.0.0",
			&types.GeoInfo{ASN: 1221, Org: "Telstra Pty Ltd"},
		},
		{
			"address in neither", cityDatabase, asnDatabase,
			"203.0.113.7", nil,
		},
		{
			"private address", cityDatabase, asnDatabase,
			"192.168.1.1", nil,
		},
		{"no database", noDatabase, noDatabase, "89.160.20.112", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookup, _ := openLookup(t, tt.city, tt.asn)
			info, err := lookup.Resolve(tt.ip)
			require.NoError(t, err)
			assert.Equal(t, tt.want, info)
		})
	}
}

func TestMissingDatabaseIsNamedInTheLog(t *testing.T) {
	_, log := openLookup(t, cityDatabase, noDatabase)
	assert.Contains(t, log, `"level":"warn"`)
	assert.Contains(t, log, noDatabase)
	assert.NotContains(t, log, cityDatabase)
}

func TestUnreadableDatabaseIsAnError(t *testing.T) {
	broken := filepath.Join(t.TempDir(), "broken.mmdb")
	require.NoError(t, os.WriteFile(broken, []byte("<html>"), 0o600))

	for _, cfg := range []config.GeoIPConfig{
		{DBPath: broken, ASNDBPath: asnDatabase},
		{DBPath: cityDatabase, ASNDBPath: broken},
	} {
		_, err := NewLookup(cfg, zerolog.Nop())
		assert.ErrorContains(t, err, broken)
	}
}
