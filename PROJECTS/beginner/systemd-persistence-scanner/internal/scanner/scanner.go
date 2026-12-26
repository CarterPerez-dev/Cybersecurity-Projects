/*
©AngelaMos | 2026
scanner.go

Scanner registry that collects and runs all persistence scanners

Maintains an ordered slice of scanners registered at init time.
RunAll iterates each scanner in parallel using errgroup, collects
findings under a mutex, and returns the merged result set, worst
findings first. The scanners finish in a different order every time. So
the result is sorted by every field, and two baselines of an unchanged
system are the same line by line. Each scanner module calls Register in
its init function to add itself.
*/

package scanner

import (
	"cmp"
	"log/slog"
	"slices"
	"sync"

	"golang.org/x/sync/errgroup"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

type Scanner interface {
	Name() string
	Scan(root *Root) []types.Finding
}

var registry []Scanner

func Register(s Scanner) {
	registry = append(registry, s)
}

func All() []Scanner {
	return registry
}

func RunAll(root *Root) []types.Finding {
	var (
		mu  sync.Mutex
		all []types.Finding
		g   errgroup.Group
	)

	slog.Debug(
		"starting scan",
		"root", root.dir,
		"scanners", len(registry),
	)
	if !root.FileExists("/etc") {
		root.skip("/etc", errNoEtc)
	}

	for _, s := range registry {
		g.Go(func() error {
			slog.Debug(
				"scanner started", "name", s.Name(),
			)
			results := s.Scan(root)
			slog.Debug(
				"scanner finished",
				"name", s.Name(),
				"findings", len(results),
			)
			mu.Lock()
			all = append(all, results...)
			mu.Unlock()
			return nil
		})
	}

	_ = g.Wait() //nolint:errcheck

	slices.SortFunc(all, compareFindings)
	slog.Debug(
		"scan complete", "total_findings", len(all),
	)
	return all
}

func compareFindings(a, b types.Finding) int {
	return cmp.Or(
		cmp.Compare(b.Severity, a.Severity),
		cmp.Compare(a.Scanner, b.Scanner),
		cmp.Compare(a.Path, b.Path),
		cmp.Compare(a.Title, b.Title),
		cmp.Compare(a.Evidence, b.Evidence),
		cmp.Compare(a.MITRE, b.MITRE),
	)
}
