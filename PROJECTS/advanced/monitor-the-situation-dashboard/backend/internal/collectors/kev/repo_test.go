// ©AngelaMos | 2026
// repo_test.go

package kev_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/kev"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

func entry(id, vendor string) kev.Row {
	due := time.Date(2026, 4, 22, 0, 0, 0, 0, time.UTC)
	return kev.Row{
		CveID:             id,
		Vendor:            vendor,
		Product:           "product",
		VulnerabilityName: "name",
		DateAdded:         time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
		DueDate:           &due,
		RansomwareUse:     "Unknown",
		Payload:           json.RawMessage(`{"vendor": "` + vendor + `"}`),
	}
}

func storedRows(t *testing.T, repo *kev.Repo) []kev.Row {
	t.Helper()
	rows, err := repo.RecentByDateAdded(context.Background(), 10)
	require.NoError(t, err)
	for i := range rows {
		rows[i].DateAdded = rows[i].DateAdded.UTC()
		due := rows[i].DueDate.UTC()
		rows[i].DueDate = &due
	}
	return rows
}

func TestRepo_StoreAddsUpdatesAndReturnsAdditions(t *testing.T) {
	repo := kev.NewRepo(testdb.New(t))
	ctx := context.Background()

	added, err := repo.Store(ctx,
		[]kev.Row{entry("CVE-1", "v1"), entry("CVE-2", "v1")})
	require.NoError(t, err)
	require.Empty(t, added)
	require.Equal(t,
		[]kev.Row{entry("CVE-2", "v1"), entry("CVE-1", "v1")},
		storedRows(t, repo))

	added, err = repo.Store(ctx, []kev.Row{
		entry("CVE-3", "v1"), entry("CVE-3", "v1"),
		entry("CVE-2", "v2"), entry("CVE-1", "v1"),
	})
	require.NoError(t, err)
	require.Equal(t, []string{"CVE-3"}, added)
	require.Equal(t,
		[]kev.Row{
			entry("CVE-3", "v1"), entry("CVE-2", "v2"), entry("CVE-1", "v1"),
		},
		storedRows(t, repo))
}

func TestRepo_StoresAllOfACatalogOrNothing(t *testing.T) {
	repo := kev.NewRepo(testdb.New(t))
	ctx := context.Background()

	broken := entry("CVE-2", "v1")
	broken.Payload = json.RawMessage(`null`)
	_, err := repo.Store(ctx, []kev.Row{entry("CVE-1", "v1"), broken})
	require.Error(t, err)
	require.Empty(t, storedRows(t, repo))
}
