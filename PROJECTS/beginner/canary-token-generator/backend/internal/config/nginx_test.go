/*
©AngelaMos | 2026
nginx_test.go

Tests for the configuration of nginx, which they read from infra/nginx

nginx itself does not run here. accessLogLine does what it does with a request
at the end: it puts the variables of the request into the log format, and first
finds those that come from a map. A variable that the test does not know is an
error, so nobody can add one without a look at what it writes into the log.

Tests:
  The access log has no ID of a path, a query string or a Referer
  Both server blocks use that format
  In production no error log takes a line that names the whole request
  The pages may load their own files and the human check, and nothing else

Connects to:
  nginx.prod.conf, nginx.conf, prod.nginx, dev.nginx - the files under test
  index.tsx (turnstile) - has the address of the human check
  deployment_test.go - has readProjectFile() and submatches()
*/

package config

import (
	"regexp"
	"strings"
	"testing"
)

const (
	nginxProduction  = "infra/nginx/nginx.prod.conf"
	nginxDevelopment = "infra/nginx/nginx.conf"

	pagesInProduction  = "infra/nginx/prod.nginx"
	pagesInDevelopment = "infra/nginx/dev.nginx"

	manageID = "9b1d2c8a-1d23-4567-89ab-cdef01234567"
	canaryID = "k7m2p9x4q1ab"
)

func withoutNginxComments(text string) string {
	return regexp.MustCompile(`(?m)^\s*#.*$`).ReplaceAllString(text, "")
}

func requestVariables(uri string) map[string]string {
	page := "https://canary.example.com/m/" + manageID
	return map[string]string{
		"request":                "GET " + uri + " HTTP/1.1",
		"request_uri":            uri,
		"uri":                    uri,
		"args":                   uri,
		"http_referer":           page,
		"request_method":         "GET",
		"server_protocol":        "HTTP/1.1",
		"remote_addr":            "203.0.113.9",
		"remote_user":            "-",
		"time_local":             "28/Dec/2026:06:00:00 +0000",
		"status":                 "200",
		"body_bytes_sent":        "512",
		"http_user_agent":        "curl/8.17.0",
		"request_time":           "0.004",
		"upstream_connect_time":  "0.000",
		"upstream_header_time":   "0.004",
		"upstream_response_time": "0.004",
	}
}

func addMappedVariables(t *testing.T, conf string, known map[string]string) {
	t.Helper()
	maps := regexp.MustCompile(`(?s)map \$(\w+) \$(\w+) \{(.*?)\n\s*\}`).
		FindAllStringSubmatch(conf, -1)
	for _, m := range maps {
		source, target, rules := m[1], m[2], m[3]
		value, isKnown := known[source]
		if !isKnown {
			continue
		}
		for _, rule := range regexp.MustCompile(`"~(.+)"\s+\$(\w+);`).
			FindAllStringSubmatch(rules, -1) {
			pattern := regexp.MustCompile(rule[1])
			if found := pattern.FindStringSubmatch(value); found != nil {
				known[target] = found[pattern.SubexpIndex(rule[2])]
			}
		}
	}
}

func accessLogLine(t *testing.T, conf, uri string) string {
	t.Helper()
	format := regexp.MustCompile(`(?s)log_format main_timed (.*?);`).
		FindStringSubmatch(conf)
	if format == nil {
		t.Fatal("there is no log format main_timed")
	}
	known := requestVariables(uri)
	addMappedVariables(t, conf, known)
	return regexp.MustCompile(`\$(\w+)`).ReplaceAllStringFunc(
		strings.Join(submatches(`'([^']*)'`, format[1]), ""),
		func(variable string) string {
			value, isKnown := known[variable[1:]]
			if !isKnown {
				t.Fatalf("what does nginx write for %s?", variable)
			}
			return value
		},
	)
}

func TestNginxLogsOnlyTheBeginningOfAPath(t *testing.T) {
	for _, name := range []string{nginxProduction, nginxDevelopment} {
		conf := withoutNginxComments(readProjectFile(t, name))
		for uri, logged := range map[string]string{
			"/":                                 "/",
			"/wp-login.php":                     "/wp-login.php",
			"/api/tokens/types":                 "/api/tokens",
			"/m/" + manageID:                    "/m",
			"/M/" + manageID + "/":              "/M",
			"/api/m/" + manageID:                "/api/m",
			"/api/m/" + manageID + "?limit=20":  "/api/m",
			"/api/admin/tokens/" + canaryID:     "/api/admin",
			"/c/" + canaryID + "?p=____":        "/c",
			"/c/" + canaryID + "/api/v1/series": "/c",
			"/k/" + canaryID + "/api":           "/k",
			"/apis/" + canaryID:                 "/apis",
			"//m/" + manageID:                   "/",
			"/api//m/" + manageID:               "/api/",
			"/?link=" + manageID:                "/",
			"/m%2F" + manageID:                  "/m",
			"/api%2fm%2f" + manageID:            "/api",
			"/api/m%2F" + manageID:              "/api/m",
			"/" + manageID:                      "/",
			"/m" + manageID:                     "/m",
			`/m\` + manageID:                    "/m",
			"/api/" + manageID:                  "/api/",
			"/" + canaryID:                      "/k",
			"/@vite/client":                     "/@vite",
		} {
			t.Run(name+" "+uri, func(t *testing.T) {
				line := accessLogLine(t, conf, uri)

				if !strings.Contains(line, `"GET `+logged+` HTTP/1.1" 200 `) {
					t.Errorf("no %s in %s", logged, line)
				}
				for _, secret := range []string{manageID, canaryID} {
					if strings.Contains(line, secret) {
						t.Errorf("whoever reads the log gets %s", line)
					}
				}
			})
		}
	}
}

func TestNginxUsesThatFormatForEveryAccessLog(t *testing.T) {
	for _, name := range []string{pagesInProduction, pagesInDevelopment} {
		t.Run(name, func(t *testing.T) {
			written := 0
			for _, log := range submatches(
				`access_log ([^;]+);`,
				withoutNginxComments(readProjectFile(t, name)),
			) {
				if log == "off" {
					continue
				}
				written++
				if strings.Fields(log)[1] != "main_timed" {
					t.Errorf("access_log %s has the whole request", log)
				}
			}
			if written == 0 {
				t.Error("no request is logged")
			}
		})
	}
}

func policyOfThePages(t *testing.T) map[string]string {
	t.Helper()
	pages := submatches(
		`(?s)\n    location / \{\n(.*?)\n    \}`,
		withoutNginxComments(readProjectFile(t, pagesInProduction)),
	)
	if len(pages) != 1 {
		t.Fatalf("got %d blocks for the pages", len(pages))
	}
	policies := submatches(
		`add_header Content-Security-Policy "([^"]+)" always;`, pages[0],
	)
	if len(policies) != 1 {
		t.Fatalf("got %d policies for the pages", len(policies))
	}
	sources := map[string]string{}
	for directive := range strings.SplitSeq(policies[0], ";") {
		name, allowed, _ := strings.Cut(strings.TrimSpace(directive), " ")
		sources[name] = allowed
	}
	return sources
}

func TestThePagesMayLoadNothingButWhatTheyNeed(t *testing.T) {
	turnstile := submatches(
		`'(https://[^/']+)/[^']*\.js`,
		readProjectFile(t, "frontend/src/core/turnstile/index.tsx"),
	)
	if len(turnstile) != 1 {
		t.Fatalf("the human check comes from %q", turnstile)
	}
	policy := policyOfThePages(t)
	for name, allowed := range map[string]string{
		"default-src":     "'none'",
		"script-src":      "'self' " + turnstile[0],
		"frame-src":       turnstile[0],
		"style-src":       "'self' 'unsafe-inline'",
		"connect-src":     "'self'",
		"font-src":        "'self'",
		"img-src":         "'self' data:",
		"manifest-src":    "'self'",
		"base-uri":        "'none'",
		"form-action":     "'self'",
		"frame-ancestors": "'none'",
	} {
		if policy[name] != allowed {
			t.Errorf("%s is %q, want %q", name, policy[name], allowed)
		}
		delete(policy, name)
	}
	if len(policy) > 0 {
		t.Errorf("nobody needs %q", policy)
	}
}

func TestNginxRepeatsNoRequestInTheErrorLogOfProduction(t *testing.T) {
	levels := submatches(
		`error_log \S+ (\w+);`,
		withoutNginxComments(readProjectFile(t, pagesInProduction)),
	)
	if len(levels) != 1 || levels[0] != "emerg" {
		t.Errorf("got %q, but a line of any level below emerg can name a "+
			"request with its ID", levels)
	}
}
