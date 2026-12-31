/*
©AngelaMos | 2026
handler.go

HTTP API for the lists in the panels of the dashboard

The snapshot only has the last event of each topic, so a page gets the rows of
its panels from /intel, with the same field names as in the events. A request
gets 50 rows by default and 500 at most, or 100 if they are ransomware victims.
The page needs no more, and the terms of ransomware.live forbid serving its data
on like an API. A shared cache may keep a list for 30 seconds, which feed.ts
allows for, but a browser may not, because a page asks again after a reconnect.
/intel/cves/velocity counts the CVEs published in each of the last 24 hours.

Key exports:
  Handler, NewHandler - The routes, which are public
  HandlerConfig - A repository for each list, which stays empty without one

Connects to:
  repo.go - in cve, kev, cfradar, outage, ransomware, usgs and wikipedia
  main.go - fills the config and mounts the routes under /v1
  useFeed.ts, useCveVelocity.ts - load the lists and the counts
*/

package intel

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/kev"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/usgs"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/wikipedia"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
)

const (
	defaultLimit = 50
	maxLimit     = 500

	cacheControl = "public, max-age=0, s-maxage=30"

	maxVictims = 100
)

type CVERepo interface {
	RecentByLastModified(ctx context.Context, limit int) ([]cve.Row, error)
	PublishedPerHour(ctx context.Context, now time.Time) ([]int, error)
}

type KEVRepo interface {
	RecentByDateAdded(ctx context.Context, limit int) ([]kev.Row, error)
}

type CFRadarRepo interface {
	RecentHijacks(ctx context.Context, limit int) ([]cfradar.HijackRow, error)
}

type OutageRepo interface {
	Recent(ctx context.Context, limit int) ([]json.RawMessage, error)
}

type RansomwareRepo interface {
	Recent(ctx context.Context, limit int) ([]ransomware.Victim, error)
}

type USGSRepo interface {
	RecentByTime(ctx context.Context, limit int) ([]usgs.Row, error)
}

type NewsRepo interface {
	Recent(ctx context.Context, limit int) ([]wikipedia.Headline, error)
}

type Handler struct {
	cveRepo        CVERepo
	kevRepo        KEVRepo
	cfradarRepo    CFRadarRepo
	outageRepo     OutageRepo
	ransomwareRepo RansomwareRepo
	usgsRepo       USGSRepo
	newsRepo       NewsRepo
}

type HandlerConfig struct {
	CVE        CVERepo
	KEV        KEVRepo
	CFRadar    CFRadarRepo
	Outages    OutageRepo
	Ransomware RansomwareRepo
	USGS       USGSRepo
	News       NewsRepo
}

func NewHandler(cfg HandlerConfig) *Handler {
	return &Handler{
		cveRepo:        cfg.CVE,
		kevRepo:        cfg.KEV,
		cfradarRepo:    cfg.CFRadar,
		outageRepo:     cfg.Outages,
		ransomwareRepo: cfg.Ransomware,
		usgsRepo:       cfg.USGS,
		newsRepo:       cfg.News,
	}
}

func (h *Handler) RegisterRoutes(r chi.Router) {
	r.Route("/intel", func(r chi.Router) {
		r.Get("/cves", h.recentCVEs)
		r.Get("/cves/velocity", h.cveVelocity)
		r.Get("/kev", h.recentKEV)
		r.Get("/hijacks", h.recentHijacks)
		r.Get("/outages", h.recentOutages)
		r.Get("/ransomware", h.recentRansomware)
		r.Get("/quakes", h.recentQuakes)
		r.Get("/news", h.recentNews)
	})
}

func parseLimit(r *http.Request) int {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return defaultLimit
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return defaultLimit
	}
	if n > maxLimit {
		return maxLimit
	}
	return n
}

func (h *Handler) recentCVEs(w http.ResponseWriter, r *http.Request) {
	if h.cveRepo == nil {
		core.OK(w, []any{})
		return
	}
	rows, err := h.cveRepo.RecentByLastModified(r.Context(), parseLimit(r))
	if err != nil {
		core.InternalServerError(w, err)
		return
	}
	w.Header().Set("Cache-Control", cacheControl)
	core.OK(w, intelCVERows(rows))
}

type velocityDTO struct {
	Hourly []int `json:"hourly"`
}

func (h *Handler) cveVelocity(w http.ResponseWriter, r *http.Request) {
	if h.cveRepo == nil {
		core.OK(w, velocityDTO{Hourly: []int{}})
		return
	}
	hourly, err := h.cveRepo.PublishedPerHour(r.Context(), time.Now())
	if err != nil {
		core.InternalServerError(w, err)
		return
	}
	w.Header().Set("Cache-Control", cacheControl)
	core.OK(w, velocityDTO{Hourly: hourly})
}

func (h *Handler) recentKEV(w http.ResponseWriter, r *http.Request) {
	if h.kevRepo == nil {
		core.OK(w, []any{})
		return
	}
	rows, err := h.kevRepo.RecentByDateAdded(r.Context(), parseLimit(r))
	if err != nil {
		core.InternalServerError(w, err)
		return
	}
	w.Header().Set("Cache-Control", cacheControl)
	core.OK(w, intelKEVRows(rows))
}

func (h *Handler) recentHijacks(w http.ResponseWriter, r *http.Request) {
	if h.cfradarRepo == nil {
		core.OK(w, []any{})
		return
	}
	rows, err := h.cfradarRepo.RecentHijacks(r.Context(), parseLimit(r))
	if err != nil {
		core.InternalServerError(w, err)
		return
	}
	out := make([]json.RawMessage, 0, len(rows))
	for _, r := range rows {
		if len(r.Payload) > 0 {
			out = append(out, r.Payload)
		}
	}
	w.Header().Set("Cache-Control", cacheControl)
	core.OK(w, out)
}

func (h *Handler) recentOutages(w http.ResponseWriter, r *http.Request) {
	if h.outageRepo == nil {
		core.OK(w, []any{})
		return
	}
	outages, err := h.outageRepo.Recent(r.Context(), parseLimit(r))
	if err != nil {
		core.InternalServerError(w, err)
		return
	}
	w.Header().Set("Cache-Control", cacheControl)
	core.OK(w, outages)
}

func (h *Handler) recentRansomware(w http.ResponseWriter, r *http.Request) {
	if h.ransomwareRepo == nil {
		core.OK(w, []any{})
		return
	}
	victims, err := h.ransomwareRepo.Recent(
		r.Context(), min(parseLimit(r), maxVictims))
	if err != nil {
		core.InternalServerError(w, err)
		return
	}
	w.Header().Set("Cache-Control", cacheControl)
	core.OK(w, victims)
}

func (h *Handler) recentQuakes(w http.ResponseWriter, r *http.Request) {
	if h.usgsRepo == nil {
		core.OK(w, []any{})
		return
	}
	rows, err := h.usgsRepo.RecentByTime(r.Context(), parseLimit(r))
	if err != nil {
		core.InternalServerError(w, err)
		return
	}
	out := make([]json.RawMessage, 0, len(rows))
	for _, r := range rows {
		if len(r.Payload) > 0 {
			out = append(out, r.Payload)
		}
	}
	w.Header().Set("Cache-Control", cacheControl)
	core.OK(w, out)
}

func (h *Handler) recentNews(w http.ResponseWriter, r *http.Request) {
	if h.newsRepo == nil {
		core.OK(w, []any{})
		return
	}
	headlines, err := h.newsRepo.Recent(r.Context(), parseLimit(r))
	if err != nil {
		core.InternalServerError(w, err)
		return
	}
	w.Header().Set("Cache-Control", cacheControl)
	core.OK(w, headlines)
}

type cveDTO struct {
	CveID          string          `json:"CveID"`
	Published      time.Time       `json:"Published"`
	LastModified   time.Time       `json:"LastModified"`
	Severity       string          `json:"Severity"`
	CVSS           float64         `json:"CVSS"`
	EPSSScore      *float64        `json:"EPSSScore"`
	EPSSPercentile *float64        `json:"EPSSPercentile"`
	InKEV          bool            `json:"InKEV"`
	Payload        json.RawMessage `json:"-"`
}

func intelCVERows(rows []cve.Row) []cveDTO {
	out := make([]cveDTO, 0, len(rows))
	for _, r := range rows {
		out = append(out, cveDTO{
			CveID:          r.CveID,
			Published:      r.Published,
			LastModified:   r.LastModified,
			Severity:       r.Severity,
			CVSS:           r.CVSS,
			EPSSScore:      r.EPSSScore,
			EPSSPercentile: r.EPSSPercentile,
			InKEV:          r.InKEV,
		})
	}
	return out
}

type kevDTO struct {
	CveID                      string `json:"cveID"`
	VendorProject              string `json:"vendorProject"`
	Product                    string `json:"product"`
	VulnerabilityName          string `json:"vulnerabilityName"`
	DateAdded                  string `json:"dateAdded"`
	DueDate                    string `json:"dueDate,omitempty"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse,omitempty"`
}

func intelKEVRows(rows []kev.Row) []kevDTO {
	out := make([]kevDTO, 0, len(rows))
	for _, r := range rows {
		dto := kevDTO{
			CveID:                      r.CveID,
			VendorProject:              r.Vendor,
			Product:                    r.Product,
			VulnerabilityName:          r.VulnerabilityName,
			DateAdded:                  r.DateAdded.Format(time.DateOnly),
			KnownRansomwareCampaignUse: r.RansomwareUse,
		}
		if r.DueDate != nil {
			dto.DueDate = r.DueDate.Format(time.DateOnly)
		}
		out = append(out, dto)
	}
	return out
}
