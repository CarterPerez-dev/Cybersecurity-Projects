// ©AngelaMos | 2026
// enrich.go

package enrich

import (
	"context"
	"slices"
	"time"

	"github.com/CarterPerez-dev/nadezhda/internal/cve"
	"github.com/CarterPerez-dev/nadezhda/internal/normalize"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

const secondsPerHour = 3600

type Clients struct {
	Core cve.CVESource
	KEV  *cve.KEVClient
	EPSS *cve.EPSSClient
}

type Stats struct {
	Total      int
	Enriched   int
	NotFound   int
	KEVHits    int
	Errors     int
	FirstError error
}

func (s *Stats) fail(err error) {
	s.Errors++
	if s.FirstError == nil {
		s.FirstError = err
	}
}

type run struct {
	st          *store.Store
	now         int64
	positiveTTL int64
	negativeTTL int64
	stats       Stats
}

func Run(ctx context.Context, st *store.Store, clients Clients, now time.Time, positiveTTLHours, negativeTTLHours int) (Stats, error) {
	r := run{
		st:          st,
		now:         now.Unix(),
		positiveTTL: int64(positiveTTLHours) * secondsPerHour,
		negativeTTL: int64(negativeTTLHours) * secondsPerHour,
	}
	err := r.refresh(ctx, clients)
	return r.stats, err
}

func (r *run) refresh(ctx context.Context, clients Clients) error {
	stored, err := r.st.KEVStatuses()
	if err != nil || len(stored) == 0 {
		return err
	}
	catalog, err := clients.KEV.Fetch(ctx)
	if err != nil {
		return err
	}
	if err := r.st.UpdateKEV(ctx, changedStatuses(stored, catalog)); err != nil {
		return err
	}
	if err := r.refreshEPSS(ctx, clients.EPSS); err != nil {
		return err
	}
	return r.refreshRecords(ctx, clients.Core, catalog)
}

func changedStatuses(stored map[string]store.KEVStatus, catalog cve.KEVCatalog) map[string]store.KEVStatus {
	changed := make(map[string]store.KEVStatus)
	for id, before := range stored {
		entry, listed := catalog.Lookup(id)
		after := store.KEVStatus{
			Listed:     listed,
			DateAdded:  normalize.CleanLine(entry.DateAdded),
			Ransomware: entry.Ransomware,
		}
		if after != before {
			changed[id] = after
		}
	}
	return changed
}

func (r *run) refreshEPSS(ctx context.Context, client *cve.EPSSClient) error {
	due, err := r.st.CVEsNeedingEPSS(r.now, r.positiveTTL, r.negativeTTL)
	if err != nil {
		return err
	}
	for batch := range slices.Chunk(due, cve.EPSSBatchSize) {
		scores, err := client.Fetch(ctx, batch)
		if err == nil {
			err = r.st.UpdateEPSS(ctx, withScores(batch, scores), r.now)
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r.stats.fail(err)
			if cve.TimedOut(err) {
				return nil
			}
		}
	}
	return nil
}

func withScores(batch []string, scores map[string]cve.EPSSScore) []store.CVE {
	answered := make([]store.CVE, len(batch))
	for i, id := range batch {
		answered[i].ID = id
		if score, scored := scores[id]; scored {
			answered[i].EPSS = &score.EPSS
			answered[i].EPSSPercentile = &score.Percentile
		}
	}
	return answered
}

func (r *run) refreshRecords(ctx context.Context, source cve.CVESource, catalog cve.KEVCatalog) error {
	due, err := r.st.CVEsNeedingEnrichment(r.now, r.positiveTTL, r.negativeTTL)
	if err != nil {
		return err
	}
	r.stats.Total = len(due)
	for _, id := range due {
		record, err := source.Fetch(ctx, id)
		if err == nil {
			err = r.saveRecord(id, record)
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r.stats.fail(err)
			continue
		}
		if record.Found {
			r.stats.Enriched++
		} else {
			r.stats.NotFound++
		}
		if _, listed := catalog.Lookup(id); listed {
			r.stats.KEVHits++
		}
	}
	return nil
}

func (r *run) saveRecord(id string, record cve.CoreResult) error {
	if !record.Found {
		return r.st.MarkCVENotFound(id, r.now)
	}
	return r.st.UpdateCVERecord(store.CVE{
		ID:           id,
		Description:  normalize.CleanText(record.Description),
		CVSSScore:    record.CVSSScore,
		CVSSVersion:  normalize.CleanLine(record.CVSSVersion),
		CVSSSeverity: normalize.CleanLine(record.CVSSSeverity),
		CVSSVector:   normalize.CleanLine(record.CVSSVector),
		CWE:          normalize.CleanLine(record.CWE),
		NVDPublished: normalize.CleanLine(record.Published),
		NVDModified:  normalize.CleanLine(record.Modified),
		EnrichedAt:   r.now,
	})
}
