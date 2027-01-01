/*
©AngelaMos | 2026
enrich.go

Asks the CVE sources about the stored CVEs that are due, and stores the answers

KEV comes first. Without it nobody can tell "not listed" from "unknown", so a
failure there ends the run before anything is written. The other two may fail.
02-ARCHITECTURE.md explains when a run gives up on a source, and what keeps a
CVE that fails every time from holding up the others.

Key exports:
  Run, Clients - One pass over the three sources, and the sources
  Stats, Progress - What was due, answered, and failed, with the last error

Connects to:
  enrich.go (cmd), scrape.go, watch.go (cmd) - call Run
  enrichment.go - has the queues, and stores answers and failures
  kev.go, epss.go, cvelist.go, http.go (cve) - the clients and their errors
*/

package enrich

import (
	"context"
	"slices"
	"time"

	"github.com/CarterPerez-dev/nadezhda/internal/cve"
	"github.com/CarterPerez-dev/nadezhda/internal/normalize"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

const (
	secondsPerHour = 3600
	failuresInARow = 3
	smallerBatches = 10
)

type Clients struct {
	Core cve.CVESource
	KEV  *cve.KEVClient
	EPSS *cve.EPSSClient
}

type Progress struct {
	Due       int
	Answered  int
	Failures  int
	LastError error

	inARow int
}

func (p Progress) Waiting() int { return p.Due - p.Answered }

func (p *Progress) answer(cves int) {
	p.Answered += cves
	p.inARow = 0
}

func (p *Progress) fail(err error) {
	p.Failures++
	p.inARow++
	p.LastError = err
}

type Stats struct {
	Records  Progress
	EPSS     Progress
	NotFound int
	KEVHits  int
}

func (s Stats) Enriched() int { return s.Records.Answered - s.NotFound }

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
	progress := &r.stats.EPSS
	progress.Due = len(due)
	for _, batch := range epssBatches(due) {
		scores, err := client.Fetch(ctx, batch)
		if err == nil {
			if err := r.st.UpdateEPSS(ctx, withScores(batch, scores), r.now); err != nil {
				return err
			}
			progress.answer(len(batch))
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.fail(err)
		if err := r.st.MarkEPSSFailed(ctx, batch, r.now); err != nil {
			return err
		}
		if progress.inARow == failuresInARow || cve.TimedOut(err) || cve.NeedsBreak(err) {
			return nil
		}
	}
	return nil
}

func epssBatches(due []store.DueCVE) [][]string {
	failedTogether := make(map[int64]int)
	for _, c := range due {
		failedTogether[c.FailedAt]++
	}
	var batches [][]string
	for i, c := range due {
		size := cve.EPSSBatchSize
		if c.FailedBefore() {
			size = min(size, 1+(failedTogether[c.FailedAt]-1)/smallerBatches)
		}
		last := len(batches) - 1
		if i > 0 && c.FailedAt == due[i-1].FailedAt && len(batches[last]) < size {
			batches[last] = append(batches[last], c.ID)
		} else {
			batches = append(batches, []string{c.ID})
		}
	}
	return batches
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
	progress := &r.stats.Records
	progress.Due = len(due)
	for len(due) > 0 {
		next := due[0]
		due = due[1:]
		needsBreak, err := r.refreshRecord(ctx, source, catalog, next.ID)
		if err != nil || needsBreak {
			return err
		}
		if progress.inARow < failuresInARow {
			continue
		}
		if !next.FailedBefore() {
			return nil
		}
		due = slices.DeleteFunc(due, store.DueCVE.FailedBefore)
		progress.inARow = 0
	}
	return nil
}

func (r *run) refreshRecord(ctx context.Context, source cve.CVESource, catalog cve.KEVCatalog, id string) (needsBreak bool, err error) {
	record, err := source.Fetch(ctx, id)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		r.stats.Records.fail(err)
		return cve.NeedsBreak(err), r.st.MarkLookupFailed(id, r.now)
	}
	if err := r.saveRecord(id, record); err != nil {
		return false, err
	}
	r.stats.Records.answer(1)
	switch _, listed := catalog.Lookup(id); {
	case !record.Found:
		r.stats.NotFound++
	case listed:
		r.stats.KEVHits++
	}
	return false, nil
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
		Published:    normalize.CleanLine(record.Published),
		Modified:     normalize.CleanLine(record.Modified),
		EnrichedAt:   r.now,
	})
}
