/*
©AngelaMos | 2026
errors.go

Error pages in the words of an Apache server

Go answers "404 page not found" where Apache has a whole page, and
scanners know both. Every refusal of the HTTP honeypot uses this one,
except for a login to phpMyAdmin, which has an error page of its own.
*/

package httpd

import (
	"fmt"
	"html"
	"net"
	"net/http"
	"time"
)

const (
	headerServer = "Server"
	errorType    = "text/html; charset=iso-8859-1"
	defaultPort  = "80"

	errorPage = `<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>%[1]d %[2]s</title>
</head><body>
<h1>%[2]s</h1>
<p>%[3]s</p>
<hr>
<address>%[4]s Server at %[5]s Port %[6]s</address>
</body></html>
`
)

var errorTexts = map[int]string{
	http.StatusBadRequest: "Your browser sent a request that this server " +
		"could not understand.<br />\n",
	http.StatusForbidden: "You don't have permission to access this " +
		"resource.",
	http.StatusNotFound: "The requested URL was not found on this server.",
	http.StatusMethodNotAllowed: "The requested method %s is not allowed " +
		"for this URL.",
	http.StatusTooManyRequests: "The user has sent too many requests\n" +
		"in a given amount of time.",
}

func renderError(status int, text, server, host string) string {
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		name, port = host, defaultPort
	}
	return fmt.Sprintf(errorPage,
		status, http.StatusText(status), text,
		server, html.EscapeString(name), port,
	)
}

func refuse(w http.ResponseWriter, r *http.Request, status int) {
	text := errorTexts[status]
	if status == http.StatusMethodNotAllowed {
		text = fmt.Sprintf(text, r.Method)
	}

	page := renderError(
		status, text, w.Header().Get(headerServer), r.Host,
	)
	w.Header().Set("Content-Type", errorType)
	w.WriteHeader(status)
	fmt.Fprint(w, page)
}

func badRequest(server, host string) []byte {
	const status = http.StatusBadRequest
	page := renderError(status, errorTexts[status], server, host)
	return fmt.Appendf(nil,
		"HTTP/1.1 400 Bad Request\r\n"+
			"Date: %s\r\n"+
			"Server: %s\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: close\r\n"+
			"Content-Type: %s\r\n\r\n%s",
		time.Now().UTC().Format(http.TimeFormat),
		server, len(page), errorType, page,
	)
}
