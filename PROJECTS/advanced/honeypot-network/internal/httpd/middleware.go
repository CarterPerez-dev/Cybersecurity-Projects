/*
©AngelaMos | 2026
middleware.go

Request capture for the HTTP honeypot

Answers every incoming HTTP request and captures its method, host, path,
headers, and the first 64 KiB of its body. Publishes request events to
the event bus, reports submitted credentials as logins and attacks as
exploits, and runs user-agent scanner detection. Each request gets its
own session for tracking in the event pipeline, including those that
never became valid and are recorded as raw text. A request over the rate
limit of its address leaves no record, and a valid one gets a 429.
*/

package httpd

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	maxBodyCapture = 64 * 1024

	fieldPath = "path"
)

type statusWriter struct {
	http.ResponseWriter
	status int
	size   int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.size += n
	return n, err
}

func (s *HTTPService) capture(
	w http.ResponseWriter, r *http.Request,
) {
	claim(r)
	w.Header().Set(headerServer, s.cfg.HTTP.ServerHeader)

	srcIP, srcPort := parseHTTPAddr(r)
	if !s.limiter.Allow(srcIP) {
		refuse(w, r, http.StatusTooManyRequests)
		return
	}

	sess := s.startSession(srcIP, srcPort)
	defer s.tracker.End(sess.ID)

	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(
			io.LimitReader(r.Body, maxBodyCapture),
		)
		r.Body = io.NopCloser(bytes.NewReader(body))
	}

	sw := &statusWriter{
		ResponseWriter: w,
		status:         http.StatusOK,
	}
	pattern, page := route(r)
	r.Pattern = pattern
	page(sw, r)

	ctx := r.Context()
	_ = s.events.Publish(
		ctx, requestEvent(sess, r, body, sw.status),
	)
	s.publishExploit(ctx, sess, map[string]string{
		"method": r.Method, "target": r.RequestURI,
	}, requestExploits(r, body))
	s.publishLogins(
		ctx, sess, r.URL.Path,
		submittedLogins(r, body, sw.status),
	)
	s.publishScan(ctx, sess, r)
}

func (s *HTTPService) startSession(
	srcIP string, srcPort int,
) *types.Session {
	return s.tracker.Start(
		s.cfg.Sensor.ID, types.ServiceHTTP,
		srcIP, srcPort, s.cfg.HTTP.Port,
	)
}

func (s *HTTPService) recordRejected(
	ctx context.Context, conn net.Conn, raw []byte,
) {
	srcIP, srcPort := types.RemoteAddr(conn)
	if !s.limiter.Allow(srcIP) {
		return
	}

	sess := s.startSession(srcIP, srcPort)
	defer s.tracker.End(sess.ID)

	data := map[string]any{"malformed": true, "raw": string(raw)}
	_ = s.events.Publish(ctx, event.New(
		sess, types.EventRequest, data, "malformed-request",
	))
	s.publishExploit(ctx, sess, data, exploitTags(string(raw)))
}

func requestEvent(
	sess *types.Session, r *http.Request, body []byte, status int,
) *types.Event {
	headers := make(
		map[string]string, len(r.Header),
	)
	for k, v := range r.Header {
		headers[k] = strings.Join(v, "; ")
	}

	return event.New(sess, types.EventRequest, map[string]any{
		"method":     r.Method,
		"host":       r.Host,
		fieldPath:    r.URL.Path,
		"query":      r.URL.RawQuery,
		"headers":    headers,
		"body":       string(body),
		"status":     status,
		"user_agent": r.UserAgent(),
	})
}

func (s *HTTPService) publishLogins(
	ctx context.Context,
	sess *types.Session,
	path string,
	logins []login,
) {
	for _, attempt := range logins {
		kind := types.EventLoginFailed
		if attempt.granted {
			kind = types.EventLoginSuccess
		}

		s.tracker.SetLogin(
			sess.ID, attempt.granted, attempt.username, "",
		)
		if s.events.Publish(ctx, event.New(
			sess, kind, map[string]string{
				"username":    attempt.username,
				"password":    attempt.password,
				"auth_method": attempt.method,
				fieldPath:     path,
			},
		)) != nil {
			return
		}
	}
}

func (s *HTTPService) publishScan(
	ctx context.Context, sess *types.Session, r *http.Request,
) {
	scanner := DetectScanner(r.UserAgent())
	if scanner == "" {
		return
	}

	_ = s.events.Publish(ctx, event.New(
		sess, types.EventScan, map[string]string{
			"scanner":    scanner,
			"user_agent": r.UserAgent(),
			fieldPath:    r.URL.Path,
		},
		"scanner:"+scanner, "mitre:T1595",
	))
}

func parseHTTPAddr(
	r *http.Request,
) (string, int) {
	host, portStr, err := net.SplitHostPort(
		r.RemoteAddr,
	)
	if err != nil {
		return r.RemoteAddr, 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}
