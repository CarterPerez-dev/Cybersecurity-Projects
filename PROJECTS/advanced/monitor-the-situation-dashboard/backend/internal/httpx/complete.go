/*
©AngelaMos | 2026
complete.go

Filter for entries that lack a field which the dashboard needs

Complete leaves out the incomplete entries and logs how many there were. If all
of them are incomplete, the provider has probably changed its format, so that is
an error. An empty list is fine, but a missing one is an error too.

Connects to:
  client.go - in cfradar, kev and usgs, filters the answers
  nvd_client.go - checks that not all ratings in an answer are incomplete
*/

package httpx

import (
	"errors"
	"fmt"
	"log/slog"
)

func Complete[T any](
	name string,
	entries []T,
	isComplete func(T) bool,
) ([]T, error) {
	if entries == nil {
		return nil, errors.New("no list of entries")
	}
	complete := make([]T, 0, len(entries))
	for _, entry := range entries {
		if isComplete(entry) {
			complete = append(complete, entry)
		}
	}
	skipped := len(entries) - len(complete)
	if skipped > 0 && len(complete) == 0 {
		return nil, fmt.Errorf("all %d entries are incomplete: %.200s",
			skipped, fmt.Sprintf("%+v", entries[0]))
	}
	if skipped > 0 {
		slog.Warn("incomplete entries skipped", "name", name, "count", skipped)
	}
	return complete, nil
}
