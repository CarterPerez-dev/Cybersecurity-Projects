// ©AngelaMos | 2026
// service.go

package geoip

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/oschwald/geoip2-golang/v2"
)

type Lookup struct {
	Country string
	Region  string
	City    string
	ASNOrg  string
	ASN     int
}

type Lookuper interface {
	Lookup(ip string) Lookup
}

type cityReader interface {
	City(netip.Addr) (*geoip2.City, error)
	Close() error
}

type asnReader interface {
	ASN(netip.Addr) (*geoip2.ASN, error)
	Close() error
}

type Service struct {
	city cityReader
	asn  asnReader
}

func Open(cityPath, asnPath string) (*Service, error) {
	s := &Service{}
	city, cityErr := openDatabase(cityPath)
	if cityErr == nil {
		s.city = city
	}
	asn, asnErr := openDatabase(asnPath)
	if asnErr == nil {
		s.asn = asn
	}
	return s, errors.Join(cityErr, asnErr)
}

func openDatabase(path string) (*geoip2.Reader, error) {
	r, err := geoip2.Open(path)
	if err != nil {
		return nil, fmt.Errorf("geoip open %q: %w", path, err)
	}
	return r, nil
}

func (s *Service) Lookup(ip string) Lookup {
	addr, err := netip.ParseAddr(ip)
	if s == nil || err != nil {
		return Lookup{}
	}
	var found Lookup
	if s.city != nil {
		if rec, cityErr := s.city.City(addr); cityErr == nil {
			found = extractLookup(rec)
		}
	}
	if s.asn != nil {
		if rec, asnErr := s.asn.ASN(addr); asnErr == nil {
			found.ASN = int(rec.AutonomousSystemNumber)
			found.ASNOrg = rec.AutonomousSystemOrganization
		}
	}
	return found
}

func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.city != nil {
		errs = append(errs, s.city.Close())
	}
	if s.asn != nil {
		errs = append(errs, s.asn.Close())
	}
	return errors.Join(errs...)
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
