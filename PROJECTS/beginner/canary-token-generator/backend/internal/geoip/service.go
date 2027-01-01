/*
©AngelaMos | 2026
service.go

Looks up where an IP address is and who owns its network

One database has the country, region and city, the other the number and the
owner of the network, and either works without the other. With a MaxMind account
there are two sources. A lookup asks the one with more databases, or MaxMind if
both have as many, and never mixes them.

Key exports:
  Service, Open, Config - The databases in use, and what opens them
  Lookup, Lookuper - What is known about an address, and who finds it out

Connects to:
  main.go (canary) - opens the service, and closes it at the end
  service.go (event) - looks up the address of every hit
  source.go - has the two sources
  update.go - finds the files in the directory and downloads newer ones
*/

package geoip

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/oschwald/geoip2-golang/v2"
)

type Lookup struct {
	Country string
	Region  string
	City    string
	ASNOrg  string
	ASN     int
	Source  string
}

type Lookuper interface {
	Lookup(ip string) Lookup
}

type Config struct {
	Dir               string
	MaxMindAccountID  string
	MaxMindLicenseKey string
	Transport         http.RoundTripper
	Logger            *slog.Logger
}

type reader interface {
	City(netip.Addr) (*geoip2.City, error)
	ASN(netip.Addr) (*geoip2.ASN, error)
	Close() error
}

type database struct {
	reader  reader
	edition string
	path    string
}

type Service struct {
	dir     string
	client  *http.Client
	logger  *slog.Logger
	retryAt map[string]time.Time

	mu      sync.RWMutex
	sources []*source
}

func Open(cfg Config) *Service {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	s := &Service{
		dir: cfg.Dir,
		client: &http.Client{
			Transport: cfg.Transport,
			Timeout:   downloadTimeout,
		},
		logger:  cfg.Logger,
		retryAt: map[string]time.Time{},
		sources: byPreference(cfg),
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		s.logger.Warn("geoip directory unusable", "error", err)
	}
	for _, src := range s.sources {
		s.openNewest(&src.city, entries)
		s.openNewest(&src.asn, entries)
		if src.isComplete() {
			break
		}
	}
	return s
}

func byPreference(cfg Config) []*source {
	if cfg.MaxMindAccountID == "" || cfg.MaxMindLicenseKey == "" {
		return []*source{dbip()}
	}
	return []*source{
		maxMind(cfg.MaxMindAccountID, cfg.MaxMindLicenseKey), dbip(),
	}
}

func (s *Service) openNewest(db *database, entries []os.DirEntry) {
	for _, file := range slices.Backward(s.pathsOf(db.edition, entries)) {
		opened, err := openDatabase(file)
		if err == nil {
			s.use(db, file, opened)
			return
		}
		s.logger.Warn("geoip database unreadable", "error", err)
	}
}

func openDatabase(path string) (*geoip2.Reader, error) {
	r, err := geoip2.Open(path)
	if err != nil {
		return nil, fmt.Errorf("geoip open %q: %w", path, err)
	}
	return r, nil
}

func (s *Service) use(db *database, path string, opened reader) {
	s.mu.Lock()
	err := db.close()
	db.reader, db.path = opened, path
	s.mu.Unlock()

	s.logger.Info("geoip database opened", "file", path)
	if err != nil {
		s.logger.Warn("geoip close error", "error", err)
	}
}

func (s *Service) Lookup(ip string) Lookup {
	addr, err := netip.ParseAddr(ip)
	if s == nil || err != nil {
		return Lookup{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sourceInUse().lookup(addr)
}

func (s *Service) sourceInUse() *source {
	inUse := &source{}
	for _, src := range s.sources {
		if len(src.files()) > len(inUse.files()) {
			inUse = src
		}
	}
	return inUse
}

func (s *source) lookup(addr netip.Addr) Lookup {
	var found Lookup
	if s.city.reader != nil {
		if rec, err := s.city.reader.City(addr); err == nil {
			found = extractLookup(rec)
		}
	}
	if s.asn.reader != nil {
		if rec, err := s.asn.reader.ASN(addr); err == nil {
			found.ASN = int(rec.AutonomousSystemNumber)
			found.ASNOrg = rec.AutonomousSystemOrganization
		}
	}
	if found != (Lookup{}) {
		found.Source = s.name
	}
	return found
}

func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for _, src := range s.sources {
		errs = append(errs, src.city.close(), src.asn.close())
	}
	return errors.Join(errs...)
}

func (db *database) close() error {
	if db.reader == nil {
		return nil
	}
	err := db.reader.Close()
	db.reader = nil
	return err
}

func extractLookup(rec *geoip2.City) Lookup {
	if rec == nil {
		return Lookup{}
	}
	return Lookup{
		Country: rec.Country.ISOCode,
		Region:  firstSubdivisionName(rec.Subdivisions),
		City:    rec.City.Names.English,
	}
}

func firstSubdivisionName(subs []geoip2.CitySubdivision) string {
	for _, s := range subs {
		if s.Names.English != "" {
			return s.Names.English
		}
		if s.ISOCode != "" {
			return s.ISOCode
		}
	}
	return ""
}
