//go:build integration

/*
©AngelaMos | 2026
e2e_test.go

Test that uses an artifact of every token type, as whoever finds it would

useArtifact takes the URL or the user name out of the artifact and sends the
request, or the MySQL login. After that the alert has to arrive, and the manage
page has to show the hit.

Tests:
  Each of the seven types records its hit and sends its alert

Connects to:
  integration_test.go - has bootStack(), mint() and mysqlLogin()
  main.go - the code under test
*/

package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/config"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
)

func fileContent(t *testing.T, art token.ArtifactJSON) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(art.ContentB64)
	require.NoError(t, err)
	return raw
}

func footerRelations(t *testing.T, docx []byte) string {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(docx), int64(len(docx)))
	require.NoError(t, err)
	f, err := archive.Open("word/_rels/footer2.xml.rels")
	require.NoError(t, err)
	raw, err := io.ReadAll(f)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	return string(raw)
}

func submatch(t *testing.T, pattern, content string) string {
	t.Helper()
	found := regexp.MustCompile(pattern).FindStringSubmatch(content)
	require.NotNil(t, found, "%s is not in the artifact", pattern)
	return found[1]
}

func requestedURL(t *testing.T, kind string, art token.ArtifactJSON) string {
	t.Helper()
	switch kind {
	case "pdf":
		return submatch(
			t, `/URI \(([^)]+)\)`, string(fileContent(t, art)),
		)
	case "docx":
		return submatch(
			t,
			`Target="([^"]+)" TargetMode="External"`,
			footerRelations(t, fileContent(t, art)),
		)
	case "envfile":
		return submatch(
			t, `(?m)^INTERNAL_METRICS_ENDPOINT=(.+)$`, art.Content,
		)
	case "kubeconfig":
		return submatch(t, `(?m)^ +server: (.+)$`, art.Content) +
			"/api/v1/namespaces/default/pods?limit=500"
	default:
		return art.URL
	}
}

func (s *intgStack) useArtifact(
	t *testing.T,
	kind string,
	art token.ArtifactJSON,
) {
	t.Helper()
	if kind == "mysql" {
		login, err := url.Parse(art.ConnectionString)
		require.NoError(t, err)
		require.Contains(
			t, s.mysqlLogin(t, login.User.Username()), "Access denied",
		)
		return
	}
	target, err := url.Parse(requestedURL(t, kind, art))
	require.NoError(t, err)
	require.Equal(t, intgBaseURL, target.Scheme+"://"+target.Host)
	want := http.StatusOK
	if kind == "kubeconfig" {
		want = http.StatusForbidden
	}
	status, _ := s.do(
		t,
		http.MethodGet,
		target.RequestURI(),
		"",
		fromClient(intgClientIP),
	)
	require.Equal(t, want, status)
}

func TestE2E_UsingAnArtifactReportsItsToken(t *testing.T) {
	s := bootStack(t, func(c *config.Config) { c.MySQL.Enabled = true })
	for i, kind := range []string{
		"webbug",
		"slowredirect",
		"docx",
		"pdf",
		"kubeconfig",
		"envfile",
		"mysql",
	} {
		t.Run(kind, func(t *testing.T) {
			tok := s.mint(t, kind)

			s.useArtifact(t, kind, tok.Artifact)

			require.Eventually(t, func() bool {
				return len(s.telegram.alerts()) == i+1
			}, intgWaitFor, intgTick)
			require.Contains(t, s.telegram.alerts()[i], "*Type:* "+kind)
			_, page := s.do(
				t, http.MethodGet, "/api/m/"+tok.ManageID, "", nil,
			)
			require.Contains(t, page, `"events_total":1`)
			require.Contains(t, page, `"source_ip":"`+intgClientIP+`"`)
		})
	}
}
