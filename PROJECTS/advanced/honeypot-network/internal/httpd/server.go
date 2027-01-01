/*
©AngelaMos | 2026
server.go

HTTP honeypot service emulating a WordPress/phpMyAdmin web server

Serves fake WordPress login pages, phpMyAdmin panels, and common
vulnerability probe paths like .env, .git/config, and wp-config.php.
The Server header is spoofed to match Apache on Ubuntu. Every request
that net/http accepts passes through capture, which records it unless
its address is over the rate limit. Those that it rejects are recorded
with the help of connection.go. When the context ends, Start closes
every connection and returns once their last requests have been recorded.
*/

package httpd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"

	"github.com/rs/zerolog"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/internal/ratelimit"
	"github.com/CarterPerez-dev/hive/internal/session"
)

type HTTPService struct {
	cfg     *config.Config
	events  *event.Publisher
	logger  zerolog.Logger
	tracker *session.Tracker
	limiter *ratelimit.IPLimiter
	open    sync.WaitGroup
}

func New(
	cfg *config.Config,
	events *event.Publisher,
	logger *zerolog.Logger,
	tracker *session.Tracker,
	limiter *ratelimit.IPLimiter,
) *HTTPService {
	return &HTTPService{
		cfg:     cfg,
		events:  events,
		logger:  logger.With().Str("service", "http").Logger(),
		tracker: tracker,
		limiter: limiter,
	}
}

func (s *HTTPService) Name() string { return "http" }

func (s *HTTPService) Start(ctx context.Context) error {
	listener, err := net.ListenTCP(
		"tcp", &net.TCPAddr{Port: s.cfg.HTTP.Port},
	)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Handler:                      http.HandlerFunc(s.capture),
		ReadTimeout:                  config.DefaultReadTimeout,
		WriteTimeout:                 config.DefaultWriteTimeout,
		ConnContext:                  withConnection,
		ConnState:                    s.followConnection,
		DisableGeneralOptionsHandler: true,
	}

	s.logger.Info().
		Str("addr", s.cfg.Addr(s.cfg.HTTP.Port)).
		Msg("http honeypot listening")

	closed := make(chan struct{})
	context.AfterFunc(ctx, func() {
		defer close(closed)
		_ = srv.Close()
	})

	err = srv.Serve(&connectionListener{
		TCPListener: listener,
		wrap: func(conn *net.TCPConn) *connection {
			return s.newConnection(ctx, conn)
		},
	})
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	<-closed
	s.open.Wait()
	return nil
}

func (s *HTTPService) newConnection(
	ctx context.Context, conn *net.TCPConn,
) *connection {
	return &connection{
		TCPConn: conn,
		refusal: func() []byte {
			return badRequest(s.cfg.HTTP.ServerHeader, s.cfg.SSH.Hostname)
		},
		rejected: func(raw []byte) {
			s.recordRejected(ctx, conn, raw)
		},
	}
}

func handleGitConfig(
	w http.ResponseWriter, _ *http.Request,
) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprint(w,
		"[core]\n"+
			"\trepositoryformatversion = 0\n"+
			"\tfilemode = true\n"+
			"\tbare = false\n"+
			"[remote \"origin\"]\n"+
			"\turl = https://github.com/example/webapp.git\n"+
			"\tfetch = +refs/heads/*:refs/remotes/origin/*\n"+
			"[branch \"main\"]\n"+
			"\tremote = origin\n"+
			"\tmerge = refs/heads/main\n",
	)
}

func handleGitHead(
	w http.ResponseWriter, _ *http.Request,
) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprint(w, "ref: refs/heads/main\n")
}

const robotsTxt = "User-agent: *\n" +
	"Disallow: /wp-admin/\n" +
	"Allow: /wp-admin/admin-ajax.php\n\n" +
	"Sitemap: /sitemap.xml\n"

func handleRobots(
	w http.ResponseWriter, _ *http.Request,
) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprint(w, robotsTxt)
}

const welcomeHTML = `<!DOCTYPE html>
<html>
<head><title>Welcome</title></head>
<body>
<h1>Welcome</h1>
<p>This site is currently under maintenance. Please check back later.</p>
</body>
</html>`

func handleWelcome(
	w http.ResponseWriter, _ *http.Request,
) {
	w.Header().Set("Content-Type", pageType)
	fmt.Fprint(w, welcomeHTML)
}
