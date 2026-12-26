/*
©AngelaMos | 2026
lookup.go

GeoIP resolution using databases in the MaxMind format

One database knows the location of an address and another one the network
it belongs to. Hive gets both from DB-IP, which needs no account. A file
from MaxMind in the same folder takes precedence, because only the owner
of the sensor can have put it there. For the same reason it is an error
if hive cannot read that file, while one from DB-IP is simply downloaded
again. Resolve returns nil when neither database knows the address.

Both suppliers want to be credited wherever their data is shown. The
pages show stored locations, so the files in use do not tell whose data
that is. The source of a database is therefore recorded before the first
lookup in it, and without that, the database is not used. Credits has
the text and the link for each source.
*/

package geo

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"time"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const language = "en"

var credits = map[string]types.GeoCredit{
	config.DBIP: {
		Text: "IP Geolocation by DB-IP",
		URL:  "https://db-ip.com",
	},
	config.MaxMind: {
		Text: "This product includes GeoLite Data created by MaxMind",
		URL:  "https://www.maxmind.com",
	},
}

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

type SourceStore interface {
	AddGeoSource(ctx context.Context, name string) error
}

type Lookup struct {
	city    *database
	asn     *database
	client  *http.Client
	sources SourceStore
	logger  zerolog.Logger
}

func NewLookup(
	ctx context.Context,
	cfg config.GeoIPConfig,
	sources SourceStore,
	logger zerolog.Logger,
) (*Lookup, error) {
	l := &Lookup{
		client:  &http.Client{},
		sources: sources,
		logger:  logger,
	}
	var err error

	if l.city, err = l.choose(
		newDatabase(config.MaxMind, cfg.Dir, config.MaxMindCity),
		newDatabase(config.DBIP, cfg.Dir, config.DBIPCity),
	); err != nil {
		return nil, err
	}
	if l.asn, err = l.choose(
		newDatabase(config.MaxMind, cfg.Dir, config.MaxMindASN),
		newDatabase(config.DBIP, cfg.Dir, config.DBIPASN),
	); err != nil {
		return nil, errors.Join(err, l.city.replace(nil))
	}

	for _, db := range l.databases() {
		if !db.isLoaded() {
			continue
		}
		if err := sources.AddGeoSource(ctx, db.source); err != nil {
			return nil, errors.Join(err, l.Close())
		}
	}
	return l, nil
}

func (l *Lookup) choose(maxMind, dbip *database) (*database, error) {
	err := maxMind.open()
	if err == nil {
		l.report(maxMind, "geoip database opened")
		return maxMind, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	err = dbip.open()
	if err == nil {
		l.report(dbip, "geoip database opened")
	} else if !errors.Is(err, fs.ErrNotExist) {
		l.logger.Warn().Err(err).Msg("geoip database is unreadable")
	}
	return dbip, nil
}

func (l *Lookup) report(db *database, msg string) {
	metadata := db.metadata()
	l.logger.Info().
		Str("path", db.path).
		Str("type", metadata.DatabaseType).
		Time("built", time.Unix(int64(metadata.BuildEpoch), 0).UTC()).
		Msg(msg)
}

func (l *Lookup) databases() []*database {
	return []*database{l.city, l.asn}
}

func (l *Lookup) Resolve(
	ip string,
) (*types.GeoInfo, error) {
	addr := net.ParseIP(ip)
	if addr == nil {
		return nil, fmt.Errorf("invalid ip: %s", ip)
	}

	var city cityRecord
	if err := l.city.find(addr, &city); err != nil {
		return nil, fmt.Errorf("location lookup: %w", err)
	}

	var asn asnRecord
	if err := l.asn.find(addr, &asn); err != nil {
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

func Credits(sources []string) []types.GeoCredit {
	owed := make([]types.GeoCredit, len(sources))
	for i, source := range sources {
		owed[i] = credits[source]
	}
	return owed
}

func (l *Lookup) Close() error {
	var errs []error
	for _, db := range l.databases() {
		errs = append(errs, db.replace(nil))
	}
	return errors.Join(errs...)
}
