/*
©AngelaMos | 2026
cursor.go

The place in the list of events behind which the next page begins

The list is sorted by time, and the ID decides between events of the same moment.
So a cursor needs both. It says where the last event of a page stands, and works
even if that event has been pruned in the meantime. As text it is the time in
microseconds, which is all that Postgres keeps of it, and the ID.

Key exports:
  Cursor - Time and ID of the last event of a page, all zero for the first page
  Cursor.String, ParseCursor - The form it has in a URL

Connects to:
  repository.go - ListByToken() starts behind it and returns the next one
  handler.go (token) - reads it from the query and writes it into the answer
*/

package event

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	cursorSeparator = "-"
	bitsOfPositive  = 63
)

type Cursor struct {
	TriggeredAt time.Time
	ID          int64
}

func (c Cursor) String() string {
	return strconv.FormatInt(c.TriggeredAt.UnixMicro(), 10) +
		cursorSeparator + strconv.FormatInt(c.ID, 10)
}

func ParseCursor(raw string) (Cursor, error) {
	micros, id, _ := strings.Cut(raw, cursorSeparator)
	triggeredAt, timeErr := strconv.ParseUint(micros, 10, bitsOfPositive)
	eventID, idErr := strconv.ParseUint(id, 10, bitsOfPositive)
	if timeErr != nil || idErr != nil || eventID == 0 {
		return Cursor{}, fmt.Errorf("invalid cursor: %q", raw)
	}
	return Cursor{
		TriggeredAt: time.UnixMicro(int64(triggeredAt)).UTC(),
		ID:          int64(eventID),
	}, nil
}
