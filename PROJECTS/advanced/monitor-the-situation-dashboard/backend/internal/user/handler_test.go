/*
©AngelaMos | 2026
handler_test.go

Tests for the API of the accounts, without a database

directory takes the place of the database. It has one account, which it finds
under every ID, and stores nothing. With a refusal, that is its answer to every
question.

Tests:
  Nobody but an admin gets into any of the routes for admins
  An account is shown to its owner and to admins, also after a change, but not
    its password hash
  An account that nobody has is a 404, and a database that fails is a 500
    without the reason
  An ID that is no UUID is answered with 404, on every route that takes one
  A field that is missing is called by its name in the JSON
  A field that breaks a rule is refused by its name, such as an unknown role or
    a password with fewer than 8 characters, and so is a broken body
  A page number of any size is one that the database accepts
  A request whose time is over does not get a password checked or hashed

Connects to:
  handler.go, service.go, dto.go - the code under test
  service_test.go - uses ask() and askAs() as well, with a database
  handler_test.go (auth) - has more tests of the routes with a database
*/

package user_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/user"
)

const (
	testPassword = "correct horse"
	mePath       = "/users/me"
	emailPath    = "/users/me/email"
	accountsPath = "/admin/users/"
)

type directory struct {
	user.Repository
	account user.User
	refusal error
	listed  user.ListUsersParams
}

func (d *directory) Create(context.Context, *user.User) error {
	return d.refusal
}

func (d *directory) GetByID(context.Context, string) (*user.User, error) {
	return &d.account, d.refusal
}

func (d *directory) Update(
	context.Context,
	string,
	user.AdminUpdateUserRequest,
) (*user.User, error) {
	return &d.account, d.refusal
}

func (d *directory) Delete(context.Context, string) error {
	return d.refusal
}

func (d *directory) List(
	_ context.Context,
	params user.ListUsersParams,
) ([]user.User, int, error) {
	d.listed = params
	return []user.User{d.account}, 1, d.refusal
}

func ask(
	repo user.Repository,
	method, path string,
) *httptest.ResponseRecorder {
	return askAs("", repo, method, path, "{}")
}

func signedInAs(userID, role string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				ctx := context.WithValue(
					r.Context(), middleware.UserIDKey, userID)
				ctx = context.WithValue(ctx, middleware.UserRoleKey, role)
				next.ServeHTTP(w, r.WithContext(ctx))
			},
		)
	}
}

func askAs(
	userID string,
	repo user.Repository,
	method, path, body string,
) *httptest.ResponseRecorder {
	anybody := func(next http.Handler) http.Handler { return next }
	signedIn := signedInAs(userID, "")
	api := chi.NewRouter()
	h := user.NewHandler(user.NewService(repo))
	h.RegisterRoutes(api, signedIn)
	h.RegisterAdminRoutes(api, signedIn, anybody)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w
}

func TestHandler_OnlyAdminsUseTheRoutesForAdmins(t *testing.T) {
	ownID := uuid.NewString()
	for role, isRefused := range map[string]bool{
		user.RoleUser: true, user.RoleAdmin: false,
	} {
		api, routes := chi.NewRouter(), 0
		user.NewHandler(user.NewService(&directory{})).RegisterAdminRoutes(
			api, signedInAs(ownID, role), middleware.RequireAdmin)
		require.NoError(t, chi.Walk(api, func(
			method, route string,
			_ http.Handler,
			_ ...func(http.Handler) http.Handler,
		) error {
			routes++
			w := httptest.NewRecorder()
			api.ServeHTTP(w, httptest.NewRequest(method,
				strings.Replace(route, "{userID}", ownID, 1),
				strings.NewReader("{}")))
			require.Equal(t, isRefused, w.Code == http.StatusForbidden,
				"%s %s for the role %s", method, route, role)
			return nil
		}))
		require.Equal(t, 5, routes)
	}
}

func TestHandler_ShowsAnAccountWithoutItsPasswordHash(t *testing.T) {
	id := uuid.NewString()
	d := &directory{account: user.User{
		ID: id, Email: "me@example.com", PasswordHash: "a hash", Name: "Me",
		Role: user.RoleUser, Tier: user.TierPro, TokenVersion: 7,
		CreatedAt: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC),
		UpdatedAt: time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC),
	}}
	account := `{"id":"` + id + `","email":"me@example.com","name":"Me",
		"role":"user","tier":"pro","created_at":"2026-03-04T05:06:07Z",
		"updated_at":"2026-04-05T06:07:08Z"}`
	for _, tc := range []struct{ method, path, data string }{
		{http.MethodGet, mePath, account},
		{http.MethodPut, mePath, account},
		{http.MethodGet, accountsPath + id, account},
		{http.MethodPut, accountsPath + id, account},
		{http.MethodGet, accountsPath, `[` + account + `],"meta":{"page":1,
			"page_size":20,"total":1,"total_pages":1}`},
	} {
		w := askAs(id, d, tc.method, tc.path, "{}")
		require.JSONEq(t, `{"success":true,"data":`+tc.data+`}`,
			w.Body.String(), "%s %s", tc.method, tc.path)
	}
}

func TestHandler_TellsAnUnknownAccountFromAFailure(t *testing.T) {
	const fields = `{"name":"New","email":"new@example.com",
		"password":"correct horse","current_password":"correct horse",
		"new_email":"new@example.com"}`
	account := accountsPath + uuid.NewString()
	aboutOne := [][2]string{
		{http.MethodGet, mePath},
		{http.MethodPut, mePath},
		{http.MethodPut, emailPath},
		{http.MethodDelete, mePath},
		{http.MethodGet, account},
		{http.MethodPut, account},
		{http.MethodDelete, account},
	}
	all := append([][2]string{
		{http.MethodGet, accountsPath}, {http.MethodPost, accountsPath},
	}, aboutOne...)
	for _, tc := range []struct {
		refusal error
		routes  [][2]string
		status  int
		code    string
	}{
		{core.ErrNotFound, aboutOne, http.StatusNotFound, "NOT_FOUND"},
		{
			errors.New("connection refused"), all,
			http.StatusInternalServerError, "INTERNAL_ERROR",
		},
	} {
		d := &directory{refusal: fmt.Errorf("select: %w", tc.refusal)}
		for _, route := range tc.routes {
			w := askAs(uuid.NewString(), d, route[0], route[1], fields)
			require.Equal(t, tc.status, w.Code, route)
			require.Contains(t, w.Body.String(), `"code":"`+tc.code+`"`)
			require.NotContains(t, w.Body.String(), "select", route)
		}
	}
}

func TestHandler_AnIDThatIsNoUUIDIsNotFound(t *testing.T) {
	for _, method := range []string{
		http.MethodGet, http.MethodPut, http.MethodDelete,
	} {
		w := ask(&directory{}, method, accountsPath+"1")
		require.Equal(t, http.StatusNotFound, w.Code, method)
		require.Contains(t, w.Body.String(), "user not found")
	}
}

func TestHandler_CallsAFieldAsTheClientDoes(t *testing.T) {
	w := ask(&directory{}, http.MethodPut, emailPath)
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(),
		"current_password is required; new_email is required")
}

func TestHandler_SaysWhichFieldBreaksTheRules(t *testing.T) {
	const post, put = http.MethodPost, http.MethodPut
	account := accountsPath + uuid.NewString()
	long := strings.Repeat("x", 244) + "@example.com"
	for _, tc := range []struct{ method, path, field, value, problem string }{
		{put, mePath, "name", "", "must be at least 1"},
		{put, mePath, "name", long, "must be at most 100"},
		{put, emailPath, "new_email", "nobody", "must be a valid email"},
		{put, emailPath, "new_email", long, "must be at most 255"},
		{post, accountsPath, "email", "", "is required"},
		{post, accountsPath, "email", "nobody", "must be a valid email"},
		{post, accountsPath, "email", long, "must be at most 255"},
		{post, accountsPath, "name", "", "is required"},
		{post, accountsPath, "name", long, "must be at most 100"},
		{post, accountsPath, "password", "", "is required"},
		{post, accountsPath, "password", "1234567", "must be at least 8"},
		{post, accountsPath, "password", long, "must be at most 128"},
		{post, accountsPath, "role", "owner", "must be one of: user admin"},
		{post, accountsPath, "tier", "gold", "must be one of: free pro"},
		{put, account, "name", "", "must be at least 1"},
		{put, account, "name", long, "must be at most 100"},
		{put, account, "role", "owner", "must be one of: user admin"},
		{put, account, "tier", "gold", "must be one of: free pro"},
	} {
		fields := map[string]string{
			"name": "New", "email": "new@example.com", "password": testPassword,
			"current_password": testPassword, "new_email": "new@example.com",
		}
		fields[tc.field] = tc.value
		body, err := json.Marshal(fields)
		require.NoError(t, err)
		w := askAs("", &directory{}, tc.method, tc.path, string(body))
		require.Equal(t, http.StatusBadRequest, w.Code, tc)
		require.Contains(t, w.Body.String(),
			`"message":"`+tc.field+" "+tc.problem)

		w = askAs("", &directory{}, tc.method, tc.path, "{")
		require.Equal(t, http.StatusBadRequest, w.Code, tc.path)
		require.Contains(t, w.Body.String(), "invalid request body")
	}
}

func TestHandler_AnyPageNumberFitsIntoTheQuery(t *testing.T) {
	for page, isFirst := range map[string]bool{
		"-9223372036854775808": true,
		"9223372036854775807":  false,
		"92233720368547758070": true,
	} {
		d := &directory{}
		w := ask(d, http.MethodGet, accountsPath+"?page_size=100&page="+page)
		require.Equal(t, http.StatusOK, w.Code)
		require.GreaterOrEqual(t, d.listed.Offset(), 0, page)
		require.Equal(t, isFirst, d.listed.Page == 1, page)
	}
}

func TestService_NoPasswordIsCheckedAfterTheTimeOfARequest(t *testing.T) {
	hash, err := core.HashPassword(t.Context(), testPassword)
	require.NoError(t, err)
	service := user.NewService(&directory{
		account: user.User{PasswordHash: hash},
	})
	over, cancel := context.WithDeadline(t.Context(), time.Now())
	defer cancel()

	_, err = service.UpdateEmail(over, "", testPassword, "new@example.com")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	_, err = service.AdminCreateUser(over, user.AdminCreateUserRequest{})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
