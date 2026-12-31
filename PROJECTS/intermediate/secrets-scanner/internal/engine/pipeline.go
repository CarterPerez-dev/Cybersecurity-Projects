/*
©AngelaMos | 2026
pipeline.go

Concurrent scan pipeline coordinating source ingestion and detection workers

Runs the source in one goroutine and fans chunks out to N worker goroutines
(one per CPU, min 2, max 16) that each call Detector.Detect. Findings are
collected into a single slice, deduplicated by rule+file+secret, and returned
as a ScanResult. Uses errgroup for structured concurrency and propagates
context cancellation. Verbose mode lists each file on stderr.

The workers finish in a different order each time, so the findings are sorted
by commit, file, and line before the duplicates are dropped. What stays is the
first line of the commit that added the secret, and two scans of the same files
give the same report. The date only decides between commits that their source
did not number with CommitIndex.

Key exports:
  Pipeline - orchestrates source ingestion and parallel detection
  NewPipeline - creates a Pipeline with CPU-scaled worker count

Connects to:
  source/source.go - calls src.Chunks() to begin content ingestion
  engine/detector.go - creates one Detector that the workers share for all chunks
  cli/scan.go - calls Pipeline.Run() for both directory and git scans
*/

package engine

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	"golang.org/x/sync/errgroup"

	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/internal/source"
	"github.com/CarterPerez-dev/portia/internal/ui"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

type Pipeline struct {
	registry *rules.Registry
	detector *Detector
	workers  int
	verbose  bool
}

func NewPipeline(reg *rules.Registry) *Pipeline {
	workers := runtime.NumCPU()
	if workers < 2 {
		workers = 2
	}
	if workers > 16 {
		workers = 16
	}

	return &Pipeline{
		registry: reg,
		detector: NewDetector(reg),
		workers:  workers,
	}
}

func (p *Pipeline) SetVerbose(v bool) {
	p.verbose = v
}

func (p *Pipeline) Run( //nolint:gocognit
	ctx context.Context, src source.Source,
) (*types.ScanResult, error) {
	chunks := make(chan types.Chunk, p.workers*4)
	findingsCh := make(chan types.Finding, p.workers*4)

	g, gctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		defer close(chunks)
		return src.Chunks(gctx, chunks)
	})

	var detectWg sync.WaitGroup
	var seenFiles sync.Map
	var filesScanned atomic.Int64

	for range p.workers {
		detectWg.Add(1)
		g.Go(func() error {
			defer detectWg.Done()
			for chunk := range chunks {
				if gctx.Err() != nil {
					return gctx.Err()
				}

				if _, loaded := seenFiles.LoadOrStore(
					chunk.FilePath,
					true,
				); !loaded {
					filesScanned.Add(1)
					if p.verbose {
						fmt.Fprintf(os.Stderr, "  %s %s\n",
							ui.Dim("scanning"),
							ui.Dim(ui.Printable(chunk.FilePath)))
					}
				}

				results := p.detector.Detect(chunk)
				for _, f := range results {
					select {
					case <-gctx.Done():
						return gctx.Err()
					case findingsCh <- f:
					}
				}
			}
			return nil
		})
	}

	go func() {
		detectWg.Wait()
		close(findingsCh)
	}()

	var mu sync.Mutex
	var allFindings []types.Finding

	g.Go(func() error {
		for f := range findingsCh {
			mu.Lock()
			allFindings = append(allFindings, f)
			mu.Unlock()
		}
		return nil
	})

	if err := g.Wait(); err != nil {
		return nil, err
	}

	totalFiles := int(filesScanned.Load())

	result := &types.ScanResult{
		Findings:      dedup(allFindings),
		TotalFiles:    totalFiles,
		TotalRules:    p.registry.Len(),
		TotalFindings: len(allFindings),
	}

	return result, nil
}

func dedup(findings []types.Finding) []types.Finding {
	slices.SortStableFunc(findings, compareFindings)

	type key struct{ rule, file, secret string }
	seen := make(map[key]bool)
	var unique []types.Finding

	for _, f := range findings {
		k := key{f.RuleID, f.FilePath, f.Secret}
		if seen[k] {
			continue
		}
		seen[k] = true
		unique = append(unique, f)
	}

	return unique
}

func compareFindings(a, b types.Finding) int {
	return cmp.Or(
		cmp.Compare(a.CommitIndex, b.CommitIndex),
		a.CommitDate.Compare(b.CommitDate),
		cmp.Compare(a.CommitSHA, b.CommitSHA),
		cmp.Compare(a.FilePath, b.FilePath),
		cmp.Compare(a.LineNumber, b.LineNumber),
		cmp.Compare(a.RuleID, b.RuleID),
		cmp.Compare(a.Secret, b.Secret),
	)
}
