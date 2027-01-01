/*
©AngelaMos | 2026
response_test.go

Tests for the answers of the API, and for what is read from a request

Tests:
  A list has its numbers, also if they are zero
  A failure is a 500 without its reason, except for text that nobody can store
  A Postgres or Redis that does not answer in time is a 503
  A field is called by its name in the JSON, and the text says what is allowed
  An ID in a path is a UUID, or there is nothing with that ID

Connects to:
  response.go, storable.go, validation.go, pathid.go - the code under test
*/

package core_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
)

func TestPaginated_AlwaysHasTheTotals(t *testing.T) {
	for total, meta := range map[int]string{
		0:  `{"page":1,"page_size":20,"total":0,"total_pages":0}`,
		20: `{"page":1,"page_size":20,"total":20,"total_pages":1}`,
		41: `{"page":1,"page_size":20,"total":41,"total_pages":3}`,
	} {
		w := httptest.NewRecorder()
		core.Paginated(w, []string{}, 1, 20, total)
		require.Equal(t, http.StatusOK, w.Code)
		require.JSONEq(t,
			`{"success":true,"data":[],"meta":`+meta+`}`, w.Body.String())
	}
}

func TestInternalServerError_KnowsTextThatCannotBeStored(t *testing.T) {
	const invalidByteSequence, checkViolation = "22021", "23514"
	for code, status := range map[string]int{
		invalidByteSequence: http.StatusBadRequest,
		checkViolation:      http.StatusInternalServerError,
	} {
		w := httptest.NewRecorder()
		core.InternalServerError(w,
			fmt.Errorf("create rule: %w", &pgconn.PgError{Code: code}))
		require.Equal(t, status, w.Code)
		require.NotContains(t, w.Body.String(), "create rule")
	}
}

func TestInternalServerError_TellsATimeoutFromAFailure(t *testing.T) {
	for reason, want := range map[error]struct {
		status int
		code   string
	}{
		context.DeadlineExceeded: {http.StatusServiceUnavailable, "TIMEOUT"},
		&net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}: {
			http.StatusServiceUnavailable, "TIMEOUT",
		},
		context.Canceled: {
			http.StatusInternalServerError, "INTERNAL_ERROR",
		},
		&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}: {
			http.StatusInternalServerError, "INTERNAL_ERROR",
		},
	} {
		w := httptest.NewRecorder()
		core.InternalServerError(w, fmt.Errorf("list rules: %w", reason))
		require.Equal(t, want.status, w.Code)
		require.Contains(t, w.Body.String(), `"code":"`+want.code+`"`)
		require.NotContains(t, w.Body.String(), "list rules")
	}
}

func TestStorableText_ReplacesOnlyWhatCannotBeStored(t *testing.T) {
	for text, want := range map[string]string{
		"Mozilla/5.0 (Zürich)": "Mozilla/5.0 (Zürich)",
		"caf\xe9 browser":      "caf\uFFFD browser",
		"zero\x00byte":         "zero\uFFFDbyte",
	} {
		require.Equal(t, want, core.StorableText(text))
	}
}

func TestFormatValidationError_NamesTheFieldsAsTheClientDoes(t *testing.T) {
	type request struct {
		Password string  `json:"current_password"       validate:"required"`
		Email    string  `json:"new_email"              validate:"email"`
		Webhook  string  `json:"webhook_url"            validate:"url"`
		Name     string  `json:"name"                   validate:"min=2"`
		Label    string  `json:"label"                  validate:"max=3"`
		Cooldown *int    `json:"cooldown_sec,omitempty" validate:"gte=0,lte=86400"`
		Count    int     `json:"count"                  validate:"gte=1"`
		Role     string  `json:"role"                   validate:"oneof=user admin"`
		Version  float64 `json:"version"                validate:"eq=2"`
		Unnamed  string  `                              validate:"required"`
	}
	tooLong := 86401
	err := core.NewValidator().Struct(request{
		Email: "me", Webhook: "here", Name: "x", Label: "long",
		Cooldown: &tooLong, Role: "boss",
	})
	require.Equal(t, "current_password is required; "+
		"new_email must be a valid email; "+
		"webhook_url must be a valid URL; "+
		"name must be at least 2 characters; "+
		"label must be at most 3 characters; "+
		"cooldown_sec must be at most 86400; "+
		"count must be at least 1; "+
		"role must be one of: user admin; "+
		"version is invalid; "+
		"Unnamed is required", core.FormatValidationError(err))
	require.Equal(t, "validation failed",
		core.FormatValidationError(errors.New("something else")))
}

func TestPathID_TakesOnlyUUIDs(t *testing.T) {
	const id = "7a8e1e8c-3f3b-4b0e-9f59-0f2f3c9d1a5b"
	for path, want := range map[string]string{
		"/" + id:                  id,
		"/" + strings.ToUpper(id): id,
		"/1":                      "",
		"/" + id[1:]:              "",
		"/undefined":              "",
		"/%00":                    "",
	} {
		var got string
		var err error
		router := chi.NewRouter()
		router.Get("/{id}", func(_ http.ResponseWriter, r *http.Request) {
			got, err = core.PathID(r, "id")
		})
		router.ServeHTTP(httptest.NewRecorder(),
			httptest.NewRequest(http.MethodGet, path, nil))
		require.Equal(t, want, got, path)
		require.Equal(t, want == "", errors.Is(err, core.ErrNotFound), path)
	}
}
