/*
©AngelaMos | 2026
service_test.go

Tests for the lookup and for closing the databases

Fakes stand in for the databases, except in the tests of Open. One of those
opens MaxMind's small ASN database from testdata/.

Tests:
  The city database can be missing, and so can both
  A directory that cannot be read is named in the log, and any name will do
  A lookup joins both, and an unreadable record does not hide the other one
  Text that is no IP address never gets to a database
  The region is the first subdivision with an English name or an ISO code
  Close closes every database and returns all of their errors

Connects to:
  service.go - the code under test
  update_test.go - has store() and openWith()
*/

package geoip

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oschwald/geoip2-golang/v2"
	"github.com/stretchr/testify/require"
)

type fakeCityReader struct {
	reader
	rec        *geoip2.City
	err        error
	calls      int
	closeCalls int
	closeErr   error
}

func (f *fakeCityReader) City(netip.Addr) (*geoip2.City, error) {
	f.calls++
	return f.rec, f.err
}

func (f *fakeCityReader) Close() error {
	f.closeCalls++
	return f.closeErr
}

type fakeASNReader struct {
	reader
	rec        *geoip2.ASN
	err        error
	closeCalls int
	closeErr   error
}

func (f *fakeASNReader) ASN(netip.Addr) (*geoip2.ASN, error) {
	return f.rec, f.err
}

func (f *fakeASNReader) Close() error {
	f.closeCalls++
	return f.closeErr
}

func newServiceWithFakes(city, asn reader) *Service {
	return &Service{sources: []*source{{
		city: database{reader: city, path: "city"},
		asn:  database{reader: asn, path: "asn"},
	}}}
}

func newServiceWithFake(r *fakeCityReader) *Service {
	return newServiceWithFakes(r, nil)
}

func TestServiceImplementsLookuper(t *testing.T) {
	t.Parallel()
	var _ Lookuper = (*Service)(nil)
}

func TestOpen_WorksWithoutTheCityDatabase(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	networks, err := os.ReadFile("testdata/GeoLite2-ASN-Test.mmdb")
	require.NoError(t, err)
	store(t, dir, "dbip-asn-lite-2026-12.mmdb", networks)

	s, _ := openWith(t, Config{Dir: dir})

	for ip, want := range map[string]Lookup{
		"1.128.0.9": {
			ASN: 1221, ASNOrg: "Telstra Pty Ltd", Source: SourceDBIP,
		},
		"2600:6000::1": {
			ASN: 237, ASNOrg: "Merit Network Inc.", Source: SourceDBIP,
		},
		"12.81.96.1":    {ASN: 7018, Source: SourceDBIP},
		"203.0.113.200": {},
	} {
		require.Equal(t, want, s.Lookup(ip), ip)
	}
}

func TestOpen_WithoutAnyDatabaseEveryLookupIsEmpty(t *testing.T) {
	t.Parallel()
	s, logs := openWith(t, Config{Dir: t.TempDir()})
	require.Equal(t, Lookup{}, s.Lookup("1.128.0.9"))
	require.Empty(t, logs.String(), "that is how every first start looks")
}

func TestOpen_SaysOnceThatTheDirectoryIsUnusable(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store(t, dir, "a file", nil)
	for name, reason := range map[string]string{
		"missing": "no such file or directory",
		"a file":  "not a directory",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			unusable := filepath.Join(dir, name)

			_, logs := openWith(t, Config{
				Dir:               unusable,
				MaxMindAccountID:  "1234",
				MaxMindLicenseKey: "k_e=y",
			})

			require.Equal(t, 1, strings.Count(logs.String(), "\n"))
			require.Contains(t, logs.String(), "geoip directory unusable")
			require.Contains(t, logs.String(), unusable+": "+reason)
		})
	}
}

func TestOpen_TakesAnyNameForTheDirectory(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "geo[ip]*?")
	require.NoError(t, os.Mkdir(dir, 0o750))
	store(t, dir, cityName(thisMonth), dbipCity("Porto"))
	store(t, dir, asnName(thisMonth), dbipASN("Example Net"))

	s, _ := openWith(t, Config{Dir: dir})

	require.Equal(t, located("Porto", "Example Net"), s.Lookup(visitor))
}

func TestService_Lookup_NilReceiverReturnsEmpty(t *testing.T) {
	t.Parallel()
	var s *Service
	require.Equal(t, Lookup{}, s.Lookup("203.0.113.1"))
}

func TestService_Lookup_CombinesBothDatabases(t *testing.T) {
	t.Parallel()
	city := &geoip2.City{}
	city.Country.ISOCode = "AU"
	city.City.Names.English = "Melbourne"
	asn := &geoip2.ASN{
		AutonomousSystemNumber:       1221,
		AutonomousSystemOrganization: "Telstra Pty Ltd",
	}
	located := Lookup{Country: "AU", City: "Melbourne"}
	owned := Lookup{ASN: 1221, ASNOrg: "Telstra Pty Ltd"}
	both := located
	both.ASN, both.ASNOrg = owned.ASN, owned.ASNOrg
	unreadable := errors.New("corrupt record")

	cases := []struct {
		name string
		svc  *Service
		want Lookup
	}{
		{
			"both answer",
			newServiceWithFakes(
				&fakeCityReader{rec: city}, &fakeASNReader{rec: asn},
			),
			both,
		},
		{
			"city record is unreadable",
			newServiceWithFakes(
				&fakeCityReader{err: unreadable}, &fakeASNReader{rec: asn},
			),
			owned,
		},
		{
			"ASN record is unreadable",
			newServiceWithFakes(
				&fakeCityReader{rec: city}, &fakeASNReader{err: unreadable},
			),
			located,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.want, tc.svc.Lookup("1.128.0.9"))
		})
	}
}

func TestService_Lookup_EmptyIPReturnsEmpty(t *testing.T) {
	t.Parallel()
	fake := &fakeCityReader{}
	s := newServiceWithFake(fake)
	require.Equal(t, Lookup{}, s.Lookup(""))
	require.Equal(t, 0, fake.calls,
		"empty IP must short-circuit before reader call")
}

func TestService_Lookup_MalformedIPReturnsEmpty(t *testing.T) {
	t.Parallel()
	fake := &fakeCityReader{}
	s := newServiceWithFake(fake)
	for _, bad := range []string{"not-an-ip", "999.999.999.999", "::xyz", " "} {
		require.Equal(t, Lookup{}, s.Lookup(bad), "input=%q", bad)
	}
	require.Equal(t, 0, fake.calls,
		"malformed IP must short-circuit before reader call")
}

func TestService_Lookup_ReaderErrorReturnsEmpty(t *testing.T) {
	t.Parallel()
	fake := &fakeCityReader{err: errors.New("boom")}
	s := newServiceWithFake(fake)
	require.Equal(t, Lookup{}, s.Lookup("203.0.113.1"))
	require.Equal(t, 1, fake.calls)
}

func TestService_Lookup_NoDataReturnsEmpty(t *testing.T) {
	t.Parallel()
	fake := &fakeCityReader{rec: &geoip2.City{}}
	s := newServiceWithFake(fake)
	require.Equal(t, Lookup{}, s.Lookup("203.0.113.1"))
}

func TestService_Lookup_NilRecordReturnsEmpty(t *testing.T) {
	t.Parallel()
	fake := &fakeCityReader{rec: nil}
	s := newServiceWithFake(fake)
	require.Equal(t, Lookup{}, s.Lookup("203.0.113.1"))
}

func TestService_Lookup_PopulatesAllAvailableFields(t *testing.T) {
	t.Parallel()
	rec := &geoip2.City{}
	rec.Country.ISOCode = "US"
	rec.Country.Names.English = "United States"
	rec.City.Names.English = "Mountain View"
	rec.Subdivisions = []geoip2.CitySubdivision{
		{Names: geoip2.Names{English: "California"}, ISOCode: "CA"},
	}
	fake := &fakeCityReader{rec: rec}
	s := newServiceWithFake(fake)

	got := s.Lookup("203.0.113.1")
	require.Equal(t, "US", got.Country)
	require.Equal(t, "California", got.Region)
	require.Equal(t, "Mountain View", got.City)
}

func TestService_Lookup_AcceptsIPv6(t *testing.T) {
	t.Parallel()
	rec := &geoip2.City{}
	rec.Country.ISOCode = "DE"
	rec.City.Names.English = "Berlin"
	fake := &fakeCityReader{rec: rec}
	s := newServiceWithFake(fake)

	got := s.Lookup("2001:db8::1")
	require.Equal(t, "DE", got.Country)
	require.Equal(t, "Berlin", got.City)
}

func TestExtractLookup_NilReturnsEmpty(t *testing.T) {
	t.Parallel()
	require.Equal(t, Lookup{}, extractLookup(nil))
}

func TestExtractLookup_PicksFirstSubdivisionEnglishName(t *testing.T) {
	t.Parallel()
	rec := &geoip2.City{}
	rec.Subdivisions = []geoip2.CitySubdivision{
		{Names: geoip2.Names{English: "England"}, ISOCode: "ENG"},
		{Names: geoip2.Names{English: "Oxfordshire"}, ISOCode: "OXF"},
	}
	require.Equal(t, "England", extractLookup(rec).Region)
}

func TestExtractLookup_FallsBackToISOCodeWhenEnglishMissing(t *testing.T) {
	t.Parallel()
	rec := &geoip2.City{}
	rec.Subdivisions = []geoip2.CitySubdivision{
		{ISOCode: "CA"},
	}
	require.Equal(t, "CA", extractLookup(rec).Region)
}

func TestExtractLookup_NoSubdivisionsLeavesRegionEmpty(t *testing.T) {
	t.Parallel()
	rec := &geoip2.City{}
	rec.Country.ISOCode = "JP"
	got := extractLookup(rec)
	require.Empty(t, got.Region)
	require.Equal(t, "JP", got.Country)
}

func TestService_Close_NilReceiverIsNoOp(t *testing.T) {
	t.Parallel()
	var s *Service
	require.NoError(t, s.Close())
}

func TestService_Close_NilReaderIsNoOp(t *testing.T) {
	t.Parallel()
	require.NoError(t, (&Service{}).Close())
}

func TestService_Close_ClosesTheDatabasesOfEverySource(t *testing.T) {
	t.Parallel()
	cityErr, asnErr := errors.New("city"), errors.New("asn")
	city := &fakeCityReader{closeErr: cityErr}
	asn := &fakeASNReader{closeErr: asnErr}
	other := &fakeCityReader{}

	s := newServiceWithFakes(city, asn)
	s.sources = append(s.sources, &source{city: database{reader: other}})
	err := s.Close()

	require.ErrorIs(t, err, cityErr)
	require.ErrorIs(t, err, asnErr)
	require.Equal(t, 1, city.closeCalls)
	require.Equal(t, 1, asn.closeCalls)
	require.Equal(t, 1, other.closeCalls)
	require.Equal(t, Lookup{}, s.Lookup("203.0.113.1"))
}

func TestFirstSubdivisionName_EmptySliceReturnsEmpty(t *testing.T) {
	t.Parallel()
	require.Empty(t, firstSubdivisionName(nil))
	require.Empty(t, firstSubdivisionName([]geoip2.CitySubdivision{}))
}

func TestFirstSubdivisionName_PrefersEnglishName(t *testing.T) {
	t.Parallel()
	subs := []geoip2.CitySubdivision{{
		Names:   geoip2.Names{English: "California"},
		ISOCode: "CA",
	}}
	require.Equal(t, "California", firstSubdivisionName(subs))
}

func TestFirstSubdivisionName_FallsBackToISOCode(t *testing.T) {
	t.Parallel()
	subs := []geoip2.CitySubdivision{{ISOCode: "CA"}}
	require.Equal(t, "CA", firstSubdivisionName(subs))
}

func TestFirstSubdivisionName_SkipsEntirelyEmptyEntries(t *testing.T) {
	t.Parallel()
	subs := []geoip2.CitySubdivision{
		{},
		{Names: geoip2.Names{English: "Oxfordshire"}},
	}
	require.Equal(t, "Oxfordshire", firstSubdivisionName(subs))
}

func TestFirstSubdivisionName_AllEmptyEntriesReturnsEmpty(t *testing.T) {
	t.Parallel()
	subs := []geoip2.CitySubdivision{{}, {}, {}}
	require.Empty(t, firstSubdivisionName(subs))
}
