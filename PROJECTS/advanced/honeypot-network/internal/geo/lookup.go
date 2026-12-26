/*
©AngelaMos | 2026
lookup.go

GeoIP resolution using the MaxMind GeoLite2 databases

MaxMind publishes the location of an address in GeoLite2-City and the
network it belongs to in GeoLite2-ASN. Both files are optional, so that
the system runs without a MaxMind account, and a missing one is named in
the log. A file that is there but cannot be read is an error. Resolve
returns nil when neither database knows the address.
*/

package geo

import (
	"errors"
	"fmt"
	"io/fs"
	"net"

	"github.com/oschwald/maxminddb-golang"
	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const language = "en"

type cityRecord struct {
	Country struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Location struct {
		Latitude  float64 `maxminddb:"latitude"`
		Longitude float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
}

type asnRecord struct {
	Number       int    `maxminddb:"autonomous_system_number"`
	Organization string `maxminddb:"autonomous_system_organization"`
}

type Lookup struct {
	city *maxminddb.Reader
	asn  *maxminddb.Reader
}

func NewLookup(
	cfg config.GeoIPConfig, logger zerolog.Logger,
) (*Lookup, error) {
	var l Lookup
	var err error

	if l.city, err = open(cfg.DBPath, logger); err != nil {
		return nil, err
	}
	if l.asn, err = open(cfg.ASNDBPath, logger); err != nil {
		return nil, errors.Join(err, l.Close())
	}
	return &l, nil
}

func open(
	path string, logger zerolog.Logger,
) (*maxminddb.Reader, error) {
	reader, err := maxminddb.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		logger.Warn().
			Str("path", path).
			Msg("geoip database not found")
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	return reader, nil
}

func (l *Lookup) Resolve(
	ip string,
) (*types.GeoInfo, error) {
	addr := net.ParseIP(ip)
	if addr == nil {
		return nil, fmt.Errorf("invalid ip: %s", ip)
	}

	city, err := find[cityRecord](l.city, addr)
	if err != nil {
		return nil, fmt.Errorf("location lookup: %w", err)
	}

	asn, err := find[asnRecord](l.asn, addr)
	if err != nil {
		return nil, fmt.Errorf("network lookup: %w", err)
	}

	info := types.GeoInfo{
		CountryCode: city.Country.ISOCode,
		Country:     city.Country.Names[language],
		City:        city.City.Names[language],
		Latitude:    city.Location.Latitude,
		Longitude:   city.Location.Longitude,
		ASN:         asn.Number,
		Org:         asn.Organization,
	}
	if info == (types.GeoInfo{}) {
		return nil, nil
	}
	return &info, nil
}

func find[T any](
	database *maxminddb.Reader, addr net.IP,
) (record T, err error) {
	if database != nil {
		err = database.Lookup(addr, &record)
	}
	return record, err
}

func (l *Lookup) Close() error {
	var errs []error
	for _, database := range []*maxminddb.Reader{l.city, l.asn} {
		if database != nil {
			errs = append(errs, database.Close())
		}
	}
	return errors.Join(errs...)
}
