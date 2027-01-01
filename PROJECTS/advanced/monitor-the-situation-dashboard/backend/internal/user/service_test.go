/*
©AngelaMos | 2026
service_test.go

Tests for changes to an account and for the list of all accounts

They need a Postgres in a container. interrupted lets something else happen when
a change is about to be stored.

Tests:
  The list has the accounts that match the filters, the newest first
  An account that an admin creates is an ordinary one, unless the admin says
    otherwise, and its address is stored in lower case
  Admins delete every account but that of another admin, and nobody else does
  Nobody gives themselves a role or a tier with a new name
  A new name does not bring back the role that an admin takes away meanwhile
  A role and a tier can be changed without the rest of the account. An unknown
    role is refused, and so is a change to an account that nobody has
  A new address needs a password that is still the right one when it is stored
  An address that somebody else has is refused as taken

Connects to:
  service.go, repository.go, handler.go - the code under test
  handler_test.go - has the password, ask(), askAs() and the tests without a
    database
  testdb.go - starts Postgres
*/

package user_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/user"
)

type interrupted struct {
	user.Repository
	db        *sqlx.DB
	meanwhile string
}

func (i interrupted) Update(
	ctx context.Context,
	id string,
	changes user.AdminUpdateUserRequest,
) (*user.User, error) {
	i.db.MustExec(i.meanwhile)
	return i.Repository.Update(ctx, id, changes)
}

func (i interrupted) UpdateEmail(
	ctx context.Context,
	id, email string,
	tokenVersion int,
) (*user.User, error) {
	i.db.MustExec(i.meanwhile)
	return i.Repository.UpdateEmail(ctx, id, email, tokenVersion)
}

func storedAdmin(t *testing.T, repo user.Repository) *user.User {
	t.Helper()
	hash, err := core.HashPassword(t.Context(), testPassword)
	require.NoError(t, err)
	account := &user.User{
		ID:           uuid.NewString(),
		Email:        "admin@example.com",
		PasswordHash: hash,
		Name:         "Admin",
		Role:         user.RoleAdmin,
		Tier:         user.TierFree,
	}
	require.NoError(t, repo.Create(t.Context(), account))
	return account
}

func storedNeighbor(t *testing.T, repo user.Repository) *user.User {
	t.Helper()
	neighbor := &user.User{
		ID:    uuid.NewString(),
		Email: "neighbor@example.com",
		Name:  "Next door",
		Role:  user.RoleUser,
		Tier:  user.TierPro,
	}
	require.NoError(t, repo.Create(t.Context(), neighbor))
	return neighbor
}

func TestHandler_ListsTheAccountsThatMatchNewestFirst(t *testing.T) {
	repo := user.NewRepository(testdb.New(t))
	admin, neighbor := storedAdmin(t, repo).ID, storedNeighbor(t, repo).ID
	for query, want := range map[string]struct {
		listed []string
		total  int
	}{
		"":                    {[]string{neighbor, admin}, 2},
		"role=admin":          {[]string{admin}, 1},
		"tier=pro":            {[]string{neighbor}, 1},
		"role=admin&tier=pro": {[]string{}, 0},
		"search=BOR@":         {[]string{neighbor}, 1},
		"search=next":         {[]string{neighbor}, 1},
		"search=%25":          {[]string{}, 0},
		"page=2&page_size=1":  {[]string{admin}, 2},
	} {
		w := ask(repo, http.MethodGet, accountsPath+"?"+query)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var answer struct {
			Data []user.UserResponse `json:"data"`
			Meta core.Meta           `json:"meta"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &answer))
		listed := []string{}
		for _, account := range answer.Data {
			listed = append(listed, account.ID)
		}
		require.Equal(t, want.listed, listed, query)
		require.Equal(t, want.total, answer.Meta.Total, query)
	}
}

func TestHandler_AnAccountIsOrdinaryUnlessTheAdminSaysOtherwise(t *testing.T) {
	repo := user.NewRepository(testdb.New(t))
	for fields, want := range map[string]user.User{
		`"email":"Anna@Example.com"`: {
			Email: "anna@example.com", Role: user.RoleUser, Tier: user.TierFree,
		},
		`"email":"berta@example.com","role":"admin","tier":"pro"`: {
			Email: "berta@example.com", Role: user.RoleAdmin, Tier: user.TierPro,
		},
	} {
		w := askAs("", repo, http.MethodPost, accountsPath,
			`{"name":"New","password":"`+testPassword+`",`+fields+`}`)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		stored, err := repo.GetByEmail(t.Context(), want.Email)
		require.NoError(t, err)
		require.Equal(t, "New", stored.Name)
		require.Equal(t, want.Role, stored.Role)
		require.Equal(t, want.Tier, stored.Tier)
		fits, err := core.VerifyPassword(
			t.Context(), testPassword, stored.PasswordHash)
		require.NoError(t, err)
		require.True(t, fits)
	}
}

func TestHandler_AnAdminDeletesEveryAccountButThatOfAnotherAdmin(
	t *testing.T,
) {
	repo := user.NewRepository(testdb.New(t))
	one, other := storedAdmin(t, repo).ID, storedNeighbor(t, repo).ID
	service := user.NewService(repo)
	for _, tc := range []struct {
		roleOfOne, roleOfOther string
		status                 int
	}{
		{user.RoleUser, user.RoleUser, http.StatusForbidden},
		{user.RoleUser, user.RoleAdmin, http.StatusForbidden},
		{user.RoleAdmin, user.RoleAdmin, http.StatusForbidden},
		{user.RoleAdmin, user.RoleUser, http.StatusNoContent},
	} {
		require.NoError(t, service.SetRole(t.Context(), one, tc.roleOfOne))
		require.NoError(t, service.SetRole(t.Context(), other, tc.roleOfOther))
		require.Equal(t, tc.status, askAs(one, repo,
			http.MethodDelete, accountsPath+other, "").Code, tc)
	}
	_, err := repo.GetByID(t.Context(), other)
	require.ErrorIs(t, err, core.ErrNotFound)
	require.Equal(t, http.StatusNoContent, askAs(one, repo,
		http.MethodDelete, accountsPath+one, "").Code)
}

func TestHandler_NobodyGivesThemselvesARoleOrATier(t *testing.T) {
	repo := user.NewRepository(testdb.New(t))
	neighbor := storedNeighbor(t, repo)
	w := askAs(neighbor.ID, repo, http.MethodPut, mePath,
		`{"name":"New name","role":"admin","tier":"enterprise"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	stored, err := repo.GetByID(t.Context(), neighbor.ID)
	require.NoError(t, err)
	require.Equal(t, "New name", stored.Name)
	require.Equal(t, neighbor.Role, stored.Role)
	require.Equal(t, neighbor.Tier, stored.Tier)
}

func TestService_ANewNameKeepsTheRoleOfNow(t *testing.T) {
	db := testdb.New(t)
	repo := user.NewRepository(db)
	account := storedAdmin(t, repo)
	name := "New name"

	changed, err := user.NewService(interrupted{
		repo, db, `UPDATE users SET role = 'user', tier = 'pro'`,
	}).UpdateMe(t.Context(), account.ID, user.UpdateUserRequest{Name: &name})
	require.NoError(t, err)
	stored, err := repo.GetByID(t.Context(), account.ID)
	require.NoError(t, err)
	require.Equal(t, stored, changed)
	require.Equal(t, name, stored.Name)
	require.Equal(t, user.RoleUser, stored.Role)
	require.Equal(t, user.TierPro, stored.Tier)
}

func TestService_AnAdminChangesOnlyWhatIsSent(t *testing.T) {
	repo := user.NewRepository(testdb.New(t))
	service := user.NewService(repo)
	account := storedAdmin(t, repo)
	role, tier := user.RoleUser, user.TierEnterprise
	for _, tc := range []struct {
		changes user.AdminUpdateUserRequest
		role    string
		tier    string
	}{
		{user.AdminUpdateUserRequest{Tier: &tier}, user.RoleAdmin, tier},
		{user.AdminUpdateUserRequest{Role: &role}, role, tier},
		{user.AdminUpdateUserRequest{}, role, tier},
	} {
		changed, err := service.AdminUpdateUser(
			t.Context(), account.ID, tc.changes)
		require.NoError(t, err)
		require.Equal(t, account.Name, changed.Name)
		require.Equal(t, tc.role, changed.Role)
		require.Equal(t, tc.tier, changed.Tier)
	}
	require.ErrorIs(t,
		service.SetRole(t.Context(), account.ID, "owner"), core.ErrInvalidInput)

	_, err := service.AdminUpdateUser(
		t.Context(), uuid.NewString(), user.AdminUpdateUserRequest{})
	require.ErrorIs(t, err, core.ErrNotFound)
	require.ErrorIs(t,
		service.DeleteUser(t.Context(), uuid.NewString()), core.ErrNotFound)
}

func TestService_ANewAddressNeedsThePasswordOfNow(t *testing.T) {
	db := testdb.New(t)
	repo := user.NewRepository(db)
	account := storedAdmin(t, repo)
	changeEmail := func(repo user.Repository) (*user.User, error) {
		return user.NewService(repo).UpdateEmail(
			t.Context(), account.ID, testPassword, "new@example.com")
	}

	_, err := changeEmail(interrupted{
		repo, db, `UPDATE users SET token_version = token_version + 1`,
	})
	require.ErrorIs(t, err, core.ErrUnauthorized)
	stored, err := repo.GetByID(t.Context(), account.ID)
	require.NoError(t, err)
	require.Equal(t, account.Email, stored.Email)

	changed, err := changeEmail(repo)
	require.NoError(t, err)
	require.Equal(t, "new@example.com", changed.Email)
	stored, err = repo.GetByID(t.Context(), account.ID)
	require.NoError(t, err)
	require.Equal(t, stored, changed)
}

func TestHandler_AnAddressThatIsTakenIsRefused(t *testing.T) {
	repo := user.NewRepository(testdb.New(t))
	account, neighbor := storedAdmin(t, repo), storedNeighbor(t, repo)
	for path, method := range map[string]string{
		emailPath: http.MethodPut, accountsPath: http.MethodPost,
	} {
		w := askAs(account.ID, repo, method, path, `{
			"name":"New","email":"`+neighbor.Email+`",
			"password":"`+testPassword+`","new_email":"`+neighbor.Email+`",
			"current_password":"`+testPassword+`"}`)
		require.Equal(t, http.StatusConflict, w.Code, path)
		require.Contains(t, w.Body.String(), "email already exists", path)
	}
	stored, err := repo.GetByID(t.Context(), account.ID)
	require.NoError(t, err)
	require.Equal(t, account.Email, stored.Email)
}
