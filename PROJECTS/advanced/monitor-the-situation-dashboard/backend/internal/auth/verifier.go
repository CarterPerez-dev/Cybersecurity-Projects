/*
©AngelaMos | 2026
verifier.go

Decides whether the access token of a request is still good

After the signature and the claims it checks what the token itself cannot know:
whether it was logged out, and whether all sessions of the account were ended
since. The role and the tier come from the account and not from the token, so a
change also applies to tokens that are already in use.

Connects to:
  auth.go (middleware) - Authenticator() calls it through TokenVerifier
  jwt.go - VerifyAccessToken() checks the signature and the claims
  service.go - IsAccessTokenBlacklisted() looks for logged out tokens in Redis
  service.go (user) - GetByID() loads the account
  main.go - creates it
*/

package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
)

type Verifier struct {
	jwt          *JWTManager
	service      *Service
	userProvider UserProvider
}

func NewVerifier(
	jwt *JWTManager,
	service *Service,
	userProvider UserProvider,
) *Verifier {
	return &Verifier{
		jwt:          jwt,
		service:      service,
		userProvider: userProvider,
	}
}

func (v *Verifier) VerifyAccessToken(
	ctx context.Context,
	tokenString string,
) (*middleware.AccessTokenClaims, error) {
	claims, err := v.jwt.VerifyAccessToken(ctx, tokenString)
	if err != nil {
		return nil, err
	}

	if claims.JTI != "" {
		blacklisted, blErr := v.service.IsAccessTokenBlacklisted(
			ctx,
			claims.JTI,
		)
		if blErr != nil {
			return nil, fmt.Errorf("verify token: blacklist lookup: %w", blErr)
		}
		if blacklisted {
			return nil, fmt.Errorf("verify token: %w", core.ErrTokenRevoked)
		}
	}

	user, err := v.userProvider.GetByID(ctx, claims.UserID)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			return nil, fmt.Errorf("verify token: %w", core.ErrTokenInvalid)
		}
		return nil, fmt.Errorf("verify token: load user: %w", err)
	}
	if claims.TokenVersion < user.TokenVersion {
		return nil, fmt.Errorf(
			"verify token: version superseded: %w",
			core.ErrTokenRevoked,
		)
	}

	claims.Role = user.Role
	claims.Tier = user.Tier
	return claims, nil
}
