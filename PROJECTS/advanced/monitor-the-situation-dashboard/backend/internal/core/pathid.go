/*
©AngelaMos | 2026
pathid.go

Reads an ID out of the path of a request

All IDs in the paths of the API are UUIDs. Postgres refuses a query with
anything else, which would look like a failure of the server. So PathID returns
ErrNotFound for it, as if nothing had that ID.

Key exports:
  PathID - The ID, in the form in which Postgres writes it

Connects to:
  handler.go - every route with an ID uses it, in alerts, auth, notifications
    and user
*/

package core

import (
	"fmt"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

func PathID(r *http.Request, param string) (string, error) {
	id, err := uuid.Parse(chi.URLParam(r, param))
	if err != nil {
		return "", fmt.Errorf("%s in the path: %w", param, ErrNotFound)
	}
	return id.String(), nil
}
