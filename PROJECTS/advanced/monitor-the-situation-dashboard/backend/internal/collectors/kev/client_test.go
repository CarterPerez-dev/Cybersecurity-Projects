/*
©AngelaMos | 2026
client_test.go

Tests for the KEV client, against a local server with a recorded catalog

Tests:
  The entries and the release date of the recorded catalog are read
  A catalog without entries, or without a field of the panel, is an error
  A single entry without an ID is left out
  An answer with the status 400 is an error

Connects to:
  client.go - the code under test
  collector_test.go - uses recorded() and answering() as well
*/

package kev_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/kev"
)

func answering(t *testing.T, answer string) *kev.Client {
	t.Helper()
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(answer))
		}),
	)
	t.Cleanup(srv.Close)
	return kev.NewClient(kev.ClientConfig{URL: srv.URL})
}

func fetch(t *testing.T, answer string) (kev.Catalog, error) {
	t.Helper()
	return answering(t, answer).FetchCatalog(t.Context())
}

func recorded(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile("testdata/kev_catalog.json")
	require.NoError(t, err)
	return string(body)
}

func idsOf(cat kev.Catalog) []string {
	ids := []string{}
	for _, v := range cat.Vulnerabilities {
		ids = append(ids, v.CveID)
	}
	return ids
}

func TestKEVClient_ReadsTheRecordedCatalog(t *testing.T) {
	cat, err := fetch(t, recorded(t))
	require.NoError(t, err)
	require.Equal(t, "2026.12.23", cat.CatalogVersion)
	require.Equal(t,
		time.Date(2026, 12, 23, 17, 48, 1, 474.5e6, time.UTC),
		cat.DateReleased)
	require.Equal(t, []string{
		"CVE-2026-156442", "CVE-2026-156441", "CVE-2026-142748",
	}, idsOf(cat))
	last := cat.Vulnerabilities[2]
	require.Equal(t, "Microsoft", last.VendorProject)
	require.Equal(t, ".NET Framework", last.Product)
	require.Equal(t, "2026-12-09", last.DateAdded)
	require.Equal(t, "2026-12-12", last.DueDate)
	require.Equal(t, "Known", last.KnownRansomwareCampaignUse)
}

func TestKEVClient_ACatalogWithoutAFieldOfThePanelIsAnError(t *testing.T) {
	const failure = "kev catalog: all 3 entries are incomplete"
	for _, field := range []string{
		"cveID", "vendorProject", "product", "dateAdded",
	} {
		_, err := fetch(t, strings.ReplaceAll(
			recorded(t), `"`+field+`"`, `"renamed"`))
		require.ErrorContains(t, err, failure, field)
	}
	_, err := fetch(t, strings.ReplaceAll(
		recorded(t), `"dateAdded": "2026-`, `"dateAdded": "December 2026, `))
	require.ErrorContains(t, err, failure)
}

func TestKEVClient_LeavesOutAnIncompleteEntry(t *testing.T) {
	cat, err := fetch(t, strings.Replace(
		recorded(t), `"CVE-2026-156441"`, `""`, 1))
	require.NoError(t, err)
	require.Equal(t,
		[]string{"CVE-2026-156442", "CVE-2026-142748"}, idsOf(cat))
}

func TestKEVClient_RejectsServerError(t *testing.T) {
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
		}),
	)
	defer srv.Close()

	c := kev.NewClient(kev.ClientConfig{URL: srv.URL})
	_, err := c.FetchCatalog(context.Background())
	require.Error(t, err)
}

func TestKEVClient_ACatalogWithoutEntriesIsAnError(t *testing.T) {
	for _, answer := range []string{`{}`, `{"count":0,"vulnerabilities":[]}`} {
		_, err := fetch(t, answer)
		require.Error(t, err, answer)
	}
}
