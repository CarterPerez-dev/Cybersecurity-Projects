// ©AngelaMos | 2026
// complete.go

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
