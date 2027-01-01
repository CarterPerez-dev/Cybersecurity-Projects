/*
©AngelaMos | 2026
service_test.go

Tests for the single use of a refresh token and for the first admin

The services work on a Postgres in a container. contested lets a second refresh
finish while the first one is about to mark the same token as used.

Tests:
  Tabs that refresh at the same moment keep the session
  A used token that turns up later ends the session
  CreateAdmin makes an admin, and a similar address does not give the role
  CreateAdmin takes over an address that somebody else has registered

Connects to:
  service.go, repository.go, entity.go - the code under test
  service.go (user) - keeps the accounts
  handler_test.go - uses newJWT() as well
  testdb.go - starts Postgres
*/

package auth_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/auth"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/user"
)

const testPassword = "correct horse"

func newJWT(t *testing.T) *auth.JWTManager {
	t.Helper()
	dir := t.TempDir()
	cfg := config.JWTConfig{
		PrivateKeyPath:     filepath.Join(dir, "private.pem"),
		PublicKeyPath:      filepath.Join(dir, "public.pem"),
		AccessTokenExpire:  15 * time.Minute,
		RefreshTokenExpire: 168 * time.Hour,
		Issuer:             "test",
		Audience:           "test",
	}
	require.NoError(
		t,
		auth.GenerateKeyPair(cfg.PrivateKeyPath, cfg.PublicKeyPath),
	)
	manager, err := auth.NewJWTManager(cfg)
	require.NoError(t, err)
	return manager
}

func newServices(t *testing.T, db *sqlx.DB) (*auth.Service, *user.Service) {
	t.Helper()
	return newServicesWith(t, db, auth.NewRepository(db))
}

func newServicesWith(
	t *testing.T,
	db *sqlx.DB,
	repo auth.Repository,
) (*auth.Service, *user.Service) {
	t.Helper()
	users := user.NewService(user.NewRepository(db))
	service := auth.NewServiceWithConfig(auth.ServiceConfig{
		Repo:         repo,
		JWT:          newJWT(t),
		UserProvider: users,
	})
	return service, users
}

func register(t *testing.T, service *auth.Service) *auth.AuthResponse {
	t.Helper()
	registered, err := service.Register(t.Context(), auth.RegisterRequest{
		Email: testEmail, Password: testPassword, Name: "User",
	}, "", "")
	require.NoError(t, err)
	return registered
}

type contested struct {
	auth.Repository
	rival func()
}

func (c *contested) MarkAsUsed(
	ctx context.Context,
	id, replacedByID string,
) error {
	if rival := c.rival; rival != nil {
		c.rival = nil
		rival()
	}
	return c.Repository.MarkAsUsed(ctx, id, replacedByID)
}

func TestService_TabsThatRefreshAtTheSameMomentKeepTheSession(t *testing.T) {
	db := testdb.New(t)
	repo := &contested{Repository: auth.NewRepository(db)}
	service, _ := newServicesWith(t, db, repo)
	shared := register(t, service).Tokens.RefreshToken
	refresh := func(token string) (*auth.AuthResponse, error) {
		return service.Refresh(t.Context(), token, "", "")
	}

	var first *auth.AuthResponse
	repo.rival = func() {
		var err error
		first, err = refresh(shared)
		require.NoError(t, err)
	}
	_, err := refresh(shared)
	require.ErrorIs(t, err, core.ErrTokenInvalid)
	_, err = refresh(shared)
	require.ErrorIs(t, err, core.ErrTokenInvalid)

	_, err = refresh(first.Tokens.RefreshToken)
	require.NoError(t, err)
}

func TestService_AUsedTokenThatTurnsUpLaterEndsTheSession(t *testing.T) {
	db := testdb.New(t)
	service, _ := newServices(t, db)
	stolen := register(t, service).Tokens.RefreshToken
	refreshed, err := service.Refresh(t.Context(), stolen, "", "")
	require.NoError(t, err)

	_, err = db.Exec(`
		UPDATE refresh_tokens SET used_at = used_at - interval '1 minute'`)
	require.NoError(t, err)
	_, err = service.Refresh(t.Context(), stolen, "", "")
	require.ErrorIs(t, err, auth.ErrTokenReuse)

	_, err = service.Refresh(
		t.Context(), refreshed.Tokens.RefreshToken, "", "")
	require.ErrorIs(t, err, core.ErrTokenRevoked)
}

func TestService_CreateAdminIsTheOnlyWayToBecomeAdmin(t *testing.T) {
	service, users := newServices(t, testdb.New(t))
	ctx := context.Background()

	const adminEmail = "boss@example.com"
	password, err := service.CreateAdmin(ctx, adminEmail)
	require.NoError(t, err)

	admin, err := service.Login(ctx, auth.LoginRequest{
		Email: adminEmail, Password: password,
	}, "", "")
	require.NoError(t, err)
	require.Equal(t, user.RoleAdmin, admin.User.Role)

	const lookalike = "bo\u017fs@example.com"
	registered, err := service.Register(ctx, auth.RegisterRequest{
		Email: lookalike, Password: testPassword, Name: "Mallory",
	}, "", "")
	require.NoError(t, err)
	require.Equal(t, user.RoleUser, registered.User.Role)

	other, err := service.Register(ctx, auth.RegisterRequest{
		Email: "other@example.com", Password: testPassword, Name: "Other",
	}, "", "")
	require.NoError(t, err)
	_, err = users.UpdateEmail(
		ctx, other.User.ID, testPassword, "bos\u017f@example.com",
	)
	require.NoError(t, err)

	for _, email := range []string{lookalike, "bos\u017f@example.com"} {
		loggedIn, err := service.Login(ctx, auth.LoginRequest{
			Email: email, Password: testPassword,
		}, "", "")
		require.NoError(t, err)
		require.Equal(t, user.RoleUser, loggedIn.User.Role)
	}
}

func TestService_CreateAdminTakesOverAnAddressSomeoneElseRegistered(
	t *testing.T,
) {
	service, _ := newServices(t, testdb.New(t))
	ctx := context.Background()

	const email = "boss@example.com"
	squatter, err := service.Register(ctx, auth.RegisterRequest{
		Email: email, Password: testPassword, Name: "Squatter",
	}, "", "")
	require.NoError(t, err)

	password, err := service.CreateAdmin(ctx, "Boss@Example.com")
	require.NoError(t, err)

	_, err = service.Login(ctx, auth.LoginRequest{
		Email: email, Password: testPassword,
	}, "", "")
	require.ErrorIs(t, err, auth.ErrInvalidCredentials)

	_, err = service.Refresh(ctx, squatter.Tokens.RefreshToken, "", "")
	require.Error(t, err)

	admin, err := service.Login(ctx, auth.LoginRequest{
		Email: email, Password: password,
	}, "", "")
	require.NoError(t, err)
	require.Equal(t, squatter.User.ID, admin.User.ID)
	require.Equal(t, user.RoleAdmin, admin.User.Role)
}
