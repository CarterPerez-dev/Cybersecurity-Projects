/*
©AngelaMos | 2026
service_test.go

Tests for the end of a session, also at a bad moment, and for the first admin

The services work on a Postgres in a container. contested lets something else
happen when a change is about to be stored. cutOff ends the time of a request
while Postgres waits for a lock. All sessions of a user end with LogoutAll and
with a new password, so the tests for that try both.

Tests:
  Tabs that refresh at the same moment keep the session, and it stays one
  A used token that turns up later ends the session
  A session that is ended during a refresh stays over
  A refresh that is cut off can be repeated with the same token
  With a new password, a login and a change with the old one come to nothing
  A login renews a hash with old parameters, but not with a wrong password
  The end of all sessions waits for a login and for a refresh, and ends them too
  If it is cut off, nothing has changed, and a refused commit is an error too
  A refresh that comes later does not get in its way
  The sessions and the password of everybody else stay as they are
  CreateAdmin makes an admin with a password that nobody can guess, and a
    similar address does not give the role
  CreateAdmin takes over an address that somebody else has registered

Connects to:
  service.go, repository.go, entity.go - the code under test
  service.go (user) - keeps the accounts
  handler_test.go, answers_test.go - use newJWT() and logIn() as well
  jwt_test.go - has newKey()
  testdb.go, locks.go - start Postgres and let it wait
*/

package auth_test

import (
	"context"
	"encoding/base64"
	"strings"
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

const (
	testPassword = "correct horse"
	newPassword  = "another password"
)

const (
	accessLifetime  = 15 * time.Minute
	refreshLifetime = 168 * time.Hour
	issuer          = "this backend"
	audience        = "its API"
)

func newJWT(
	t *testing.T,
	access, refresh time.Duration,
) *auth.JWTManager {
	t.Helper()
	keyPath, _ := newKey(t)
	return jwtWith(t, keyPath, access, refresh)
}

func jwtWith(
	t *testing.T,
	keyPath string,
	access, refresh time.Duration,
) *auth.JWTManager {
	t.Helper()
	manager, err := auth.NewJWTManager(config.JWTConfig{
		PrivateKeyPath:     keyPath,
		AccessTokenExpire:  access,
		RefreshTokenExpire: refresh,
		Issuer:             issuer,
		Audience:           audience,
	})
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
		JWT:          newJWT(t, accessLifetime, refreshLifetime),
		UserProvider: users,
	})
	return service, users
}

func registerAndLogIn(
	t *testing.T,
	service *auth.Service,
	email string,
) *auth.AuthResponse {
	t.Helper()
	_, err := service.Register(t.Context(), auth.RegisterRequest{
		Email: email, Password: testPassword, Name: "User",
	})
	require.NoError(t, err)
	loggedIn, err := service.Login(t.Context(), auth.LoginRequest{
		Email: email, Password: testPassword,
	}, "", "")
	require.NoError(t, err)
	return loggedIn
}

type contested struct {
	auth.Repository
	rival func()
}

func (c *contested) letRivalGoFirst() {
	if rival := c.rival; rival != nil {
		c.rival = nil
		rival()
	}
}

func (c *contested) Rotate(
	ctx context.Context,
	usedID string,
	next *auth.RefreshToken,
	tokenVersion int,
) error {
	c.letRivalGoFirst()
	return c.Repository.Rotate(ctx, usedID, next, tokenVersion)
}

func (c *contested) Create(
	ctx context.Context,
	token *auth.RefreshToken,
	tokenVersion int,
) error {
	c.letRivalGoFirst()
	return c.Repository.Create(ctx, token, tokenVersion)
}

func (c *contested) ReplacePassword(
	ctx context.Context,
	userID, passwordHash string,
	tokenVersion int,
) error {
	c.letRivalGoFirst()
	return c.Repository.ReplacePassword(
		ctx, userID, passwordHash, tokenVersion)
}

func (c *contested) RenewPasswordHash(
	ctx context.Context,
	userID, passwordHash string,
	tokenVersion int,
) error {
	c.letRivalGoFirst()
	return c.Repository.RenewPasswordHash(
		ctx, userID, passwordHash, tokenVersion)
}

func TestService_TabsThatRefreshAtTheSameMomentKeepTheSession(t *testing.T) {
	db := testdb.New(t)
	repo := &contested{Repository: auth.NewRepository(db)}
	service, _ := newServicesWith(t, db, repo)
	shared := registerAndLogIn(t, service, testEmail).Tokens.RefreshToken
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

	second, err := refresh(first.Tokens.RefreshToken)
	require.NoError(t, err)
	sessions, err := service.GetActiveSessions(t.Context(), second.User.ID)
	require.NoError(t, err)
	require.Len(t, sessions, 1)
}

func TestService_AUsedTokenThatTurnsUpLaterEndsTheSession(t *testing.T) {
	db := testdb.New(t)
	service, _ := newServices(t, db)
	stolen := registerAndLogIn(t, service, testEmail).Tokens.RefreshToken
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

func TestService_ASessionThatEndsDuringARefreshStaysOver(t *testing.T) {
	db := testdb.New(t)
	repo := &contested{Repository: auth.NewRepository(db)}
	service, _ := newServicesWith(t, db, repo)
	login := registerAndLogIn(t, service, testEmail)
	sessions, err := service.GetActiveSessions(t.Context(), login.User.ID)
	require.NoError(t, err)
	require.Len(t, sessions, 1)

	repo.rival = func() {
		require.NoError(t, service.RevokeSession(
			t.Context(), login.User.ID, sessions[0].ID))
	}
	refreshed, err := service.Refresh(
		t.Context(), login.Tokens.RefreshToken, "", "")
	require.NoError(t, err)

	_, err = service.Refresh(
		t.Context(), refreshed.Tokens.RefreshToken, "", "")
	require.ErrorIs(t, err, core.ErrTokenRevoked)
	isOver, err := service.IsSessionOver(t.Context(), sessions[0].ID)
	require.NoError(t, err)
	require.True(t, isOver)
	requireNoSessions(t, service, login.User.ID)
}

func requireNoSessions(t *testing.T, service *auth.Service, userID string) {
	t.Helper()
	sessions, err := service.GetActiveSessions(t.Context(), userID)
	require.NoError(t, err)
	require.Empty(t, sessions)
}

func logIn(t *testing.T, service *auth.Service, password string) error {
	t.Helper()
	_, err := service.Login(t.Context(), auth.LoginRequest{
		Email: testEmail, Password: password,
	}, "", "")
	return err
}

func weakenHash(t *testing.T, db *sqlx.DB) {
	t.Helper()
	const ofTestPassword = "$argon2id$v=19$m=8192,t=1,p=1$" +
		"c2l4dGVlbiBieXRlIHNsdA$w/QCU2YXETIhrwqs00FPR7gBmA94cAVEP/JcUi3mJBI"
	_, err := db.Exec(`UPDATE users SET password_hash = $1`, ofTestPassword)
	require.NoError(t, err)
}

func TestService_ANewPasswordStopsWhatIsUnderWayWithTheOldOne(t *testing.T) {
	db := testdb.New(t)
	repo := &contested{Repository: auth.NewRepository(db)}
	service, _ := newServicesWith(t, db, repo)
	owner := registerAndLogIn(t, service, testEmail).User.ID
	change := func(current, next string) error {
		return service.ChangePassword(t.Context(), owner, current, next)
	}
	for name, tryLate := range map[string]func() error{
		"a login": func() error {
			return logIn(t, service, testPassword)
		},
		"a login that renews the hash": func() error {
			weakenHash(t, db)
			return logIn(t, service, testPassword)
		},
		"a second new password": func() error {
			return change(testPassword, "of a thief")
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo.rival = func() {
				require.NoError(t, change(testPassword, newPassword))
			}
			require.ErrorIs(t, tryLate(), auth.ErrInvalidCredentials)
			requireNoSessions(t, service, owner)
			require.NoError(t, logIn(t, service, newPassword))
			require.NoError(t, change(newPassword, testPassword))
		})
	}
}

func TestService_ALoginRenewsAHashWithOldParameters(t *testing.T) {
	db := testdb.New(t)
	service, users := newServices(t, db)
	account := registerAndLogIn(t, service, testEmail).User
	storedHash := func() string {
		stored, err := users.GetByID(t.Context(), account.ID)
		require.NoError(t, err)
		return stored.PasswordHash
	}
	parameters := func(hash string) string {
		return strings.Split(hash, "$")[3]
	}
	current := parameters(storedHash())
	weakenHash(t, db)

	weak := storedHash()
	require.ErrorIs(t, logIn(t, service, "a wrong password"),
		auth.ErrInvalidCredentials)
	require.Equal(t, weak, storedHash())

	require.NoError(t, logIn(t, service, testPassword))
	renewed := storedHash()
	require.Equal(t, current, parameters(renewed))
	require.NoError(t, logIn(t, service, testPassword))
	require.Equal(t, renewed, storedHash())
}

type endAllSessions func(
	ctx context.Context,
	service *auth.Service,
	userID string,
) error

func waysToEndAllSessions() map[string]endAllSessions {
	return map[string]endAllSessions{
		"a new password": func(
			ctx context.Context, service *auth.Service, userID string,
		) error {
			return service.ChangePassword(
				ctx, userID, testPassword, newPassword)
		},
		"a logout on all devices": func(
			ctx context.Context, service *auth.Service, userID string,
		) error {
			return service.LogoutAll(ctx, userID)
		},
	}
}

func holdUpNewTokens(t *testing.T, db *sqlx.DB) (release func()) {
	t.Helper()
	_, err := db.Exec(`
		CREATE FUNCTION wait_for_lock() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM pg_advisory_xact_lock(1);
			RETURN NULL;
		END $$;
		CREATE TRIGGER slow_insert AFTER INSERT ON refresh_tokens
			FOR EACH ROW EXECUTE FUNCTION wait_for_lock()`)
	require.NoError(t, err)
	return testdb.HoldLock(t, db, `SELECT pg_advisory_xact_lock(1)`)
}

func TestService_TheEndOfAllSessionsEndsOneThatIsJustBeingStored(
	t *testing.T,
) {
	for begun, begin := range map[string]func(
		service *auth.Service, token string,
	) error{
		"a login": func(service *auth.Service, _ string) error {
			return logIn(t, service, testPassword)
		},
		"a refresh": func(service *auth.Service, token string) error {
			_, err := service.Refresh(t.Context(), token, "", "")
			return err
		},
	} {
		for name, end := range waysToEndAllSessions() {
			t.Run(name+" during "+begun, func(t *testing.T) {
				db := testdb.New(t)
				service, _ := newServices(t, db)
				login := registerAndLogIn(t, service, testEmail)
				storeTokens := holdUpNewTokens(t, db)

				stored, ended := make(chan error, 1), make(chan error, 1)
				go func() {
					stored <- begin(service, login.Tokens.RefreshToken)
				}()
				testdb.RequireWaiting(t, db, 1)
				go func() {
					ended <- end(t.Context(), service, login.User.ID)
				}()
				testdb.RequireWaiting(t, db, 2)

				storeTokens()
				require.NoError(t, <-stored)
				require.NoError(t, <-ended)
				requireNoSessions(t, service, login.User.ID)
			})
		}
	}
}

func cutOff(
	t *testing.T,
	db *sqlx.DB,
	lock string,
	request func(ctx context.Context) error,
) {
	t.Helper()
	release := testdb.HoldLock(t, db, lock)
	defer release()
	ctx, deadlineIsOver := context.WithCancel(t.Context())
	defer deadlineIsOver()
	ended := make(chan error, 1)
	go func() { ended <- request(ctx) }()
	testdb.RequireWaiting(t, db, 1)
	deadlineIsOver()
	require.ErrorIs(t, <-ended, context.Canceled)
}

func TestService_ARefreshThatIsCutOffCanBeRepeated(t *testing.T) {
	db := testdb.New(t)
	service, _ := newServices(t, db)
	token := registerAndLogIn(t, service, testEmail).Tokens.RefreshToken

	for _, lock := range []string{
		`SELECT FROM users FOR UPDATE`,
		`SELECT FROM refresh_tokens FOR UPDATE`,
	} {
		cutOff(t, db, lock, func(ctx context.Context) error {
			_, err := service.Refresh(ctx, token, "", "")
			return err
		})
		repeated, err := service.Refresh(t.Context(), token, "", "")
		require.NoError(t, err, lock)
		token = repeated.Tokens.RefreshToken
	}
}

func TestService_TheEndOfAllSessionsIsCompleteOrDidNotHappen(t *testing.T) {
	db := testdb.New(t)
	service, users := newServices(t, db)
	login := registerAndLogIn(t, service, testEmail)
	owner, token := login.User.ID, login.Tokens.RefreshToken
	before, err := users.GetByID(t.Context(), owner)
	require.NoError(t, err)

	for name, end := range waysToEndAllSessions() {
		cutOff(t, db, `SELECT FROM refresh_tokens FOR UPDATE`,
			func(ctx context.Context) error {
				return end(ctx, service, owner)
			})

		after, err := users.GetByID(t.Context(), owner)
		require.NoError(t, err)
		require.Equal(t, before, after, name)
		refreshed, err := service.Refresh(t.Context(), token, "", "")
		require.NoError(t, err, name)
		token = refreshed.Tokens.RefreshToken
	}
}

func TestService_TheEndOfAllSessionsIsAnErrorIfItsCommitIsRefused(
	t *testing.T,
) {
	db := testdb.New(t)
	service, _ := newServices(t, db)
	login := registerAndLogIn(t, service, testEmail)
	_, err := db.Exec(`
		CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			RAISE EXCEPTION 'commit refused';
		END $$;
		CREATE CONSTRAINT TRIGGER at_the_commit AFTER UPDATE ON users
			DEFERRABLE INITIALLY DEFERRED
			FOR EACH ROW EXECUTE FUNCTION refuse()`)
	require.NoError(t, err)

	for name, end := range waysToEndAllSessions() {
		require.ErrorContains(t,
			end(t.Context(), service, login.User.ID), "commit refused", name)
	}
	_, err = service.Refresh(t.Context(), login.Tokens.RefreshToken, "", "")
	require.NoError(t, err)
	require.NoError(t, logIn(t, service, testPassword))
}

func TestService_TheEndOfAllSessionsAndARefreshNeverWaitForEachOther(
	t *testing.T,
) {
	for name, end := range waysToEndAllSessions() {
		t.Run(name, func(t *testing.T) {
			db := testdb.New(t)
			service, _ := newServices(t, db)
			owner := registerAndLogIn(t, service, testEmail).User.ID
			phone, err := service.Login(t.Context(), auth.LoginRequest{
				Email: testEmail, Password: testPassword,
			}, "", "")
			require.NoError(t, err)
			release := testdb.HoldLock(t, db, `
				SELECT FROM refresh_tokens
				 ORDER BY created_at LIMIT 1 FOR UPDATE`)

			ended, refreshed := make(chan error, 1), make(chan error, 1)
			go func() { ended <- end(t.Context(), service, owner) }()
			testdb.RequireWaiting(t, db, 1)
			go func() {
				_, err := service.Refresh(
					t.Context(), phone.Tokens.RefreshToken, "", "")
				refreshed <- err
			}()
			testdb.RequireWaiting(t, db, 2)

			release()
			require.NoError(t, <-ended)
			require.ErrorIs(t, <-refreshed, core.ErrTokenRevoked)
			requireNoSessions(t, service, owner)
		})
	}
}

func TestService_NothingChangesForAnybodyElse(t *testing.T) {
	for name, end := range waysToEndAllSessions() {
		t.Run(name, func(t *testing.T) {
			db := testdb.New(t)
			service, users := newServices(t, db)
			owner := registerAndLogIn(t, service, testEmail).User.ID
			neighbor := registerAndLogIn(t, service, "neighbor@example.com")
			weakenHash(t, db)
			before, err := users.GetByID(t.Context(), neighbor.User.ID)
			require.NoError(t, err)

			require.NoError(t, logIn(t, service, testPassword))
			require.NoError(t, end(t.Context(), service, owner))

			after, err := users.GetByID(t.Context(), neighbor.User.ID)
			require.NoError(t, err)
			require.Equal(t, before, after)
			_, err = service.Refresh(
				t.Context(), neighbor.Tokens.RefreshToken, "", "")
			require.NoError(t, err)
		})
	}
}

func TestService_CreateAdminGivesNoRoleToASimilarAddress(t *testing.T) {
	service, users := newServices(t, testdb.New(t))
	ctx := context.Background()

	const adminEmail = "boss@example.com"
	password, err := service.CreateAdmin(ctx, adminEmail)
	require.NoError(t, err)
	require.Len(t, password, base64.URLEncoding.EncodedLen(18))

	admin, err := service.Login(ctx, auth.LoginRequest{
		Email: adminEmail, Password: password,
	}, "", "")
	require.NoError(t, err)
	require.Equal(t, user.RoleAdmin, admin.User.Role)

	const lookalike = "bo\u017fs@example.com"
	mallory := registerAndLogIn(t, service, lookalike)
	require.Equal(t, user.RoleUser, mallory.User.Role)

	other := registerAndLogIn(t, service, "other@example.com")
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
	squatter := registerAndLogIn(t, service, email)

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
