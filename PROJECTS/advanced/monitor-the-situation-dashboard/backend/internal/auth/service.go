/*
AngelaMos | 2026
service.go

Registers accounts, logs them in and out, and keeps track of their sessions

A session begins with a login, not with the registration. Login and Refresh
return an access token and a refresh token that works once. A used one that
turns up later was copied, so it ends the session. With a session, its access
tokens end as well. A new password ends all sessions. It also stops a login or
another new password that is under way with the old one. If the time of a login
ends before its password is checked, the error is the same for a known and an
unknown address. CreateAdmin is the way to the first admin.

Key exports:
  Service, NewServiceWithConfig - Does the work behind the routes
  UserProvider - What it needs from the package that has the accounts
  RuleSeeder - Offers the default alert rules at registration and every login

Connects to:
  handler.go - calls it for the routes
  repository.go, jwt.go - store the refresh tokens and create both kinds
  verifier.go - asks it whether the session of an access token is over
  service.go (user) - implements UserProvider
  main.go, create_admin.go - create it, for the server and the command line
*/

package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
)

const (
	adminRole          = "admin"
	adminName          = "Admin"
	adminPasswordBytes = 18
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrTokenReuse         = errors.New("token reuse detected")
	ErrEmailExists        = errors.New("email already exists")
)

type UserInfo struct {
	ID           string
	Email        string
	Name         string
	PasswordHash string
	Role         string
	Tier         string
	TokenVersion int
	CreatedAt    time.Time
}

type UserProvider interface {
	GetByEmail(ctx context.Context, email string) (*UserInfo, error)
	GetByID(ctx context.Context, id string) (*UserInfo, error)
	Create(
		ctx context.Context,
		email, passwordHash, name string,
	) (*UserInfo, error)
	SetRole(ctx context.Context, userID, role string) error
}

type RuleSeeder func(ctx context.Context, userID string) error

type Service struct {
	repo         Repository
	jwt          *JWTManager
	userProvider UserProvider
	ruleSeeder   RuleSeeder
}

func (s *Service) SetRuleSeeder(fn RuleSeeder) {
	s.ruleSeeder = fn
}

type ServiceConfig struct {
	Repo         Repository
	JWT          *JWTManager
	UserProvider UserProvider
}

func NewServiceWithConfig(cfg ServiceConfig) *Service {
	return &Service{
		repo:         cfg.Repo,
		jwt:          cfg.JWT,
		userProvider: cfg.UserProvider,
	}
}

func (s *Service) CreateAdmin(
	ctx context.Context,
	email string,
) (string, error) {
	password, err := core.GenerateSecureToken(adminPasswordBytes)
	if err != nil {
		return "", fmt.Errorf("create admin: %w", err)
	}
	passwordHash, err := core.HashPassword(ctx, password)
	if err != nil {
		return "", fmt.Errorf("create admin: %w", err)
	}

	user, err := s.userProvider.GetByEmail(ctx, email)
	switch {
	case errors.Is(err, core.ErrNotFound):
		user, err = s.userProvider.Create(ctx, email, passwordHash, adminName)
	case err == nil:
		err = s.repo.ReplacePassword(
			ctx, user.ID, passwordHash, user.TokenVersion)
	}
	if err != nil {
		return "", fmt.Errorf("create admin: %w", err)
	}

	if err := s.userProvider.SetRole(ctx, user.ID, adminRole); err != nil {
		return "", fmt.Errorf("create admin: %w", err)
	}
	return password, nil
}

func (s *Service) Login(
	ctx context.Context,
	req LoginRequest,
	userAgent, ipAddress string,
) (*AuthResponse, error) {
	user, err := s.userProvider.GetByEmail(ctx, req.Email)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return nil, fmt.Errorf("get user: %w", err)
	}

	var passwordHash *string
	if user != nil {
		passwordHash = &user.PasswordHash
	}

	valid, newHash, err := core.VerifyPasswordTimingSafe(
		ctx,
		req.Password,
		passwordHash,
	)
	if err != nil {
		return nil, fmt.Errorf("verify password: %w", err)
	}

	if !valid {
		return nil, ErrInvalidCredentials
	}

	if newHash != "" {
		if hashErr := s.repo.RenewPasswordHash(
			ctx,
			user.ID,
			newHash,
			user.TokenVersion,
		); hashErr != nil {
			slog.Warn("password hash not renewed",
				"user_id", user.ID, "error", hashErr)
		}
	}

	s.offerDefaultRules(ctx, user.ID)

	answer, err := s.createAuthResponse(
		ctx, user, userAgent, ipAddress, "", nil)
	if errors.Is(err, core.ErrTokenRevoked) {
		return nil, ErrInvalidCredentials
	}
	return answer, err
}

func (s *Service) Register(
	ctx context.Context,
	req RegisterRequest,
) (*UserResponse, error) {
	passwordHash, err := core.HashPassword(ctx, req.Password)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	user, err := s.userProvider.Create(ctx, req.Email, passwordHash, req.Name)
	if err != nil {
		if errors.Is(err, core.ErrDuplicateKey) {
			return nil, ErrEmailExists
		}
		return nil, fmt.Errorf("create user: %w", err)
	}

	s.offerDefaultRules(ctx, user.ID)

	response := toUserResponse(user)
	return &response, nil
}

func (s *Service) offerDefaultRules(ctx context.Context, userID string) {
	if s.ruleSeeder == nil {
		return
	}
	if err := s.ruleSeeder(ctx, userID); err != nil {
		slog.Warn("default alert rules not offered",
			"user_id", userID, "error", err)
	}
}

func (s *Service) Refresh(
	ctx context.Context,
	refreshToken, userAgent, ipAddress string,
) (*AuthResponse, error) {
	tokenHash := core.HashToken(refreshToken)

	storedToken, err := s.repo.FindByHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			return nil, fmt.Errorf("refresh: %w", core.ErrTokenInvalid)
		}
		return nil, fmt.Errorf("find token: %w", err)
	}

	if storedToken.WasJustUsed() {
		return nil, fmt.Errorf("refresh: just used: %w", core.ErrTokenInvalid)
	}
	if storedToken.IsUsed {
		return nil, s.endCopiedSession(ctx, storedToken)
	}

	if !storedToken.IsValid() {
		if storedToken.IsRevoked() {
			return nil, fmt.Errorf("refresh: %w", core.ErrTokenRevoked)
		}
		return nil, fmt.Errorf("refresh: %w", core.ErrTokenExpired)
	}

	user, err := s.userProvider.GetByID(ctx, storedToken.UserID)
	if err != nil {
		return nil, fmt.Errorf("get user: %w", err)
	}

	return s.createAuthResponse(
		ctx,
		user,
		userAgent,
		ipAddress,
		storedToken.FamilyID,
		&storedToken.ID,
	)
}

func (s *Service) endCopiedSession(
	ctx context.Context,
	reused *RefreshToken,
) error {
	if err := s.endSession(ctx, reused.UserID, reused.FamilyID); err != nil {
		return fmt.Errorf("refresh: token reused: %w", err)
	}
	slog.Warn("refresh token reused, session ended",
		"user_id", reused.UserID, "session_id", reused.FamilyID)
	return ErrTokenReuse
}

func (s *Service) endSession(
	ctx context.Context,
	userID, sessionID string,
) error {
	err := s.repo.RevokeSession(ctx, userID, sessionID)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return fmt.Errorf("end session: %w", err)
	}
	return nil
}

func (s *Service) Logout(
	ctx context.Context,
	userID, sessionID, refreshToken string,
) error {
	if err := s.endSession(ctx, userID, sessionID); err != nil {
		return err
	}

	storedToken, err := s.repo.FindByHash(ctx, core.HashToken(refreshToken))
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find token: %w", err)
	}
	return s.endSession(ctx, userID, storedToken.FamilyID)
}

func (s *Service) LogoutAll(ctx context.Context, userID string) error {
	if err := s.repo.RevokeAllForUser(ctx, userID); err != nil {
		return fmt.Errorf("revoke all tokens: %w", err)
	}

	return nil
}

func (s *Service) IsSessionOver(
	ctx context.Context,
	sessionID string,
) (bool, error) {
	return s.repo.IsSessionOver(ctx, sessionID)
}

func (s *Service) GetActiveSessions(
	ctx context.Context,
	userID string,
) ([]SessionInfo, error) {
	tokens, err := s.repo.GetActiveSessionsForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("get sessions: %w", err)
	}

	sessions := make([]SessionInfo, 0, len(tokens))
	for _, t := range tokens {
		sessions = append(sessions, SessionInfo{
			ID:        t.FamilyID,
			UserAgent: t.UserAgent,
			IPAddress: t.IPAddress,
			CreatedAt: t.CreatedAt.UTC(),
			ExpiresAt: t.ExpiresAt.UTC(),
		})
	}

	return sessions, nil
}

func (s *Service) RevokeSession(
	ctx context.Context,
	userID, sessionID string,
) error {
	return s.repo.RevokeSession(ctx, userID, sessionID)
}

func (s *Service) ChangePassword(
	ctx context.Context,
	userID, currentPassword, newPassword string,
) error {
	user, err := s.userProvider.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("get user: %w", err)
	}

	valid, err := core.VerifyPassword(ctx, currentPassword, user.PasswordHash)
	if err != nil {
		return fmt.Errorf("verify password: %w", err)
	}

	if !valid {
		return ErrInvalidCredentials
	}

	newHash, err := core.HashPassword(ctx, newPassword)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	err = s.repo.ReplacePassword(ctx, userID, newHash, user.TokenVersion)
	if errors.Is(err, core.ErrTokenRevoked) {
		return ErrInvalidCredentials
	}
	return err
}

func (s *Service) GetCurrentUser(
	ctx context.Context,
	userID string,
) (*UserResponse, error) {
	user, err := s.userProvider.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}

	response := toUserResponse(user)
	return &response, nil
}

func toUserResponse(user *UserInfo) UserResponse {
	return UserResponse{
		ID:        user.ID,
		Email:     user.Email,
		Name:      user.Name,
		Role:      user.Role,
		Tier:      user.Tier,
		CreatedAt: user.CreatedAt.UTC(),
	}
}

func (s *Service) createAuthResponse(
	ctx context.Context,
	user *UserInfo,
	userAgent, ipAddress, familyID string,
	oldTokenID *string,
) (*AuthResponse, error) {
	refreshData, err := s.jwt.CreateRefreshToken(familyID)
	if err != nil {
		return nil, fmt.Errorf("create refresh token: %w", err)
	}

	accessData, err := s.jwt.CreateAccessToken(AccessTokenClaims{
		UserID:    user.ID,
		SessionID: refreshData.FamilyID,
	})
	if err != nil {
		return nil, fmt.Errorf("create access token: %w", err)
	}

	token := &RefreshToken{
		ID:        uuid.New().String(),
		UserID:    user.ID,
		TokenHash: refreshData.Hash,
		FamilyID:  refreshData.FamilyID,
		ExpiresAt: refreshData.ExpiresAt,
		UserAgent: userAgent,
		IPAddress: ipAddress,
	}

	if oldTokenID == nil {
		err = s.repo.Create(ctx, token, user.TokenVersion)
	} else {
		err = s.repo.Rotate(ctx, *oldTokenID, token, user.TokenVersion)
	}
	if err != nil {
		return nil, fmt.Errorf("store refresh token: %w", err)
	}

	return &AuthResponse{
		User: toUserResponse(user),
		Tokens: TokenResponse{
			AccessToken:      accessData.Token,
			RefreshToken:     refreshData.Token,
			RefreshExpiresAt: refreshData.ExpiresAt,
			TokenType:        "Bearer",
			ExpiresIn:        int(accessData.Lifetime / time.Second),
			ExpiresAt:        accessData.ExpiresAt,
		},
	}, nil
}
