/*
©AngelaMos | 2026
geoip.go

Small GeoIP databases for tests

They have the type and the fields of the files from DB-IP, but made-up
entries for addresses that nobody has on the internet. Loopback is what
they say about the address that tests connect from. They were written
with github.com/maxmind/mmdbwriter.
*/

package testkit

import (
	"embed"
	"io/fs"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/pkg/types"
)

const geoIPFiles = "geoip"

//go:embed geoip/*.mmdb
var geoIP embed.FS

var Loopback = types.GeoInfo{
	CountryCode: "SE",
	Country:     "Sweden",
	City:        "Stockholm (Södermalm)",
	Latitude:    59.3125,
	Longitude:   18.0625,
	ASN:         64500,
	Org:         "Example Loopback",
}

func GeoIPDir(t *testing.T) string {
	t.Helper()

	files, err := fs.Sub(geoIP, geoIPFiles)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.CopyFS(dir, files))
	return dir
}
