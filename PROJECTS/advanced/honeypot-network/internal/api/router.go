/*
©AngelaMos | 2026
router.go

Chi-based HTTP router for the hive dashboard API

Mounts all REST endpoints and the WebSocket handler behind a
middleware chain of panic recovery, CORS, and request logging. The
REST endpoints also have a deadline, and the WebSocket stays open.
Implements the types.Service interface so the API server
participates in the errgroup-managed lifecycle alongside the
honeypot services. There is no login, so unlike the honeypots the
server listens on one address, by default the loopback one. When the
context ends, requests in progress get a moment to finish.
*/

package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"golang.org/x/time/rate"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/internal/mitre"
	"github.com/CarterPerez-dev/hive/internal/session"
	"github.com/CarterPerez-dev/hive/internal/store"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	defaultPageLimit     = 50
	maxPageLimit         = 500
	defaultStatsDuration = 24 * time.Hour
	defaultCredentialTop = 20
	defaultAttackerTop   = 50
	corsMaxAgeSeconds    = "86400"
	wsEventBuffer        = 256
)

type Server struct {
	store     store.Store
	feed      *event.Bus
	mitreIdx  *mitre.Index
	tracker   *session.Tracker
	cfg       *config.Config
	logger    *zerolog.Logger
	router    *chi.Mux
	replayDir string
	startedAt time.Time
	outageLog rate.Sometimes
}

func New(
	db store.Store,
	feed *event.Bus,
	mitreIdx *mitre.Index,
	tracker *session.Tracker,
	cfg *config.Config,
	logger *zerolog.Logger,
) *Server {
	s := &Server{
		store:     db,
		feed:      feed,
		mitreIdx:  mitreIdx,
		tracker:   tracker,
		cfg:       cfg,
		logger:    logger,
		replayDir: cfg.Log.ReplayDir,
		startedAt: time.Now().UTC(),
		outageLog: rate.Sometimes{Interval: config.DefaultAPIOutageLog},
	}

	s.router = s.buildRouter()
	return s
}

func (s *Server) Name() string {
	return "api"
}

func (s *Server) Start(ctx context.Context) error {
	addr := net.JoinHostPort(
		s.cfg.API.Host, strconv.Itoa(s.cfg.API.Port),
	)

	srv := &http.Server{
		Addr:         addr,
		Handler:      s.router,
		ReadTimeout:  s.cfg.API.ReadTimeout,
		WriteTimeout: s.cfg.API.WriteTimeout,
	}

	drained := make(chan struct{})
	context.AfterFunc(ctx, func() {
		defer close(drained)
		deadline, cancel := context.WithTimeout(
			context.WithoutCancel(ctx),
			config.DefaultAPIDrainTimeout,
		)
		defer cancel()
		if srv.Shutdown(deadline) != nil {
			_ = srv.Close()
		}
	})

	s.logger.Info().
		Str("addr", addr).
		Msg("api server listening")

	err := srv.ListenAndServe()
	if !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("api server: %w", err)
	}

	<-drained
	return nil
}

func (s *Server) buildRouter() *chi.Mux {
	r := chi.NewRouter()

	r.Use(recoverer(s.logger))
	r.Use(corsMiddleware(s.cfg.API.CORSOrigins))
	r.Use(requestLogger(s.logger))

	r.Route("/api", func(r chi.Router) {
		r.Use(answerWithin(config.DefaultAPIAnswerLimit))

		r.Get("/health", s.handleHealth)

		r.Route("/stats", func(r chi.Router) {
			r.Get("/overview", s.handleStatsOverview)
			r.Get("/countries", s.handleStatsCountries)
			r.Get(
				"/credentials",
				s.handleStatsCredentials,
			)
		})

		r.Route("/events", func(r chi.Router) {
			r.Get("/", s.handleEvents)
		})

		r.Route("/sessions", func(r chi.Router) {
			r.Get("/", s.handleSessions)
			r.Get("/{id}", s.handleSessionByID)
			r.Get("/{id}/events", s.handleSessionEvents)
			r.Get(
				"/{id}/replay",
				s.handleSessionReplay,
			)
		})

		r.Route("/attackers", func(r chi.Router) {
			r.Get("/", s.handleAttackers)
			r.Get("/{id}", s.handleAttackerByID)
		})

		r.Get("/geo/credits", s.handleGeoCredits)

		r.Route("/mitre", func(r chi.Router) {
			r.Get(
				"/techniques",
				s.handleMITRETechniques,
			)
			r.Get("/heatmap", s.handleMITREHeatmap)
		})

		r.Route("/iocs", func(r chi.Router) {
			r.Get("/", s.handleIOCs)
			r.Get(
				"/export/stix",
				s.handleIOCExportSTIX,
			)
			r.Get(
				"/export/blocklist",
				s.handleIOCExportBlocklist,
			)
		})

		r.Get("/sensors", s.handleSensors)
	})

	r.Get("/ws/events", s.handleWebSocket)

	return r
}

var _ types.Service = (*Server)(nil)
