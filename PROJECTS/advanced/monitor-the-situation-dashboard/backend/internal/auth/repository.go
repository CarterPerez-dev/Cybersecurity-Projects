/*
AngelaMos | 2026
repository.go

SQL for the refresh tokens, the sessions they belong to, and a new password

A session is a login: all tokens with the same family_id. It is over as soon as
one of them is revoked. So a refresh that runs while the session is ended cannot
continue it, although nobody revokes the token that it stores. Create, Rotate
and ReplacePassword return ErrTokenRevoked if all sessions of the user were
ended since the account was read, which the token version tells, and
RenewPasswordHash then changes nothing. FOR SHARE makes a change of that version
wait until the token is stored. Rotate also marks the last token as used. Of two
requests with the same token, one gets ErrTokenInvalid and stores nothing. What
takes several statements is a transaction, because the time of a request can end
between two of them. Each begins with the row of the account, or a refresh and a
new password could wait for each other. The tokens are revoked by a statement of
their own, which sees those that were stored while the one before it waited. The
active sessions of a user are the tokens that are not used, revoked or expired,
which is one for each login.

Key exports:
  Repository, NewRepository - Interface of the store and its Postgres version

Connects to:
  service.go - stores, finds and uses the tokens, and ends the sessions
  entity.go - RefreshToken is a row
  database.go - InTransaction() runs what takes several statements
  retention.go - deletes the rows a day after the tokens expire, or later if
    the session would continue without them
*/

package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/jmoiron/sqlx"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
)

const tokenColumns = `
			t.id, t.user_id, t.token_hash, t.family_id, t.expires_at,
			t.created_at, t.is_used, t.used_at, t.replaced_by_id, t.user_agent,
			t.ip_address, (
				SELECT min(revoked_at) FROM refresh_tokens
				 WHERE family_id = t.family_id
			) AS revoked_at`

type Repository interface {
	Create(ctx context.Context, token *RefreshToken, tokenVersion int) error
	Rotate(
		ctx context.Context,
		usedID string,
		next *RefreshToken,
		tokenVersion int,
	) error
	FindByHash(ctx context.Context, tokenHash string) (*RefreshToken, error)
	IsSessionOver(ctx context.Context, sessionID string) (bool, error)
	RevokeSession(ctx context.Context, userID, sessionID string) error
	RevokeAllForUser(ctx context.Context, userID string) error
	ReplacePassword(
		ctx context.Context,
		userID, passwordHash string,
		tokenVersion int,
	) error
	RenewPasswordHash(
		ctx context.Context,
		userID, passwordHash string,
		tokenVersion int,
	) error
	GetActiveSessionsForUser(
		ctx context.Context,
		userID string,
	) ([]RefreshToken, error)
}

type repository struct {
	db *sqlx.DB
}

func NewRepository(db *sqlx.DB) Repository {
	return &repository{db: db}
}

func (r *repository) Create(
	ctx context.Context,
	token *RefreshToken,
	tokenVersion int,
) error {
	return storeToken(ctx, r.db, token, tokenVersion)
}

func (r *repository) Rotate(
	ctx context.Context,
	usedID string,
	next *RefreshToken,
	tokenVersion int,
) error {
	return core.InTransaction(ctx, r.db, func(tx core.DBTX) error {
		if err := storeToken(ctx, tx, next, tokenVersion); err != nil {
			return err
		}
		return markAsUsed(ctx, tx, usedID, next.ID)
	})
}

func storeToken(
	ctx context.Context,
	db core.DBTX,
	token *RefreshToken,
	tokenVersion int,
) error {
	query := `
		INSERT INTO refresh_tokens (
			id, user_id, token_hash, family_id, expires_at,
			user_agent, ip_address
		)
		SELECT $1, id, $3, $4, $5, $6, $7
		FROM users
		WHERE id = $2 AND token_version = $8
		FOR SHARE
		RETURNING created_at`

	err := db.GetContext(ctx, &token.CreatedAt, query,
		token.ID,
		token.UserID,
		token.TokenHash,
		token.FamilyID,
		token.ExpiresAt,
		token.UserAgent,
		token.IPAddress,
		tokenVersion,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("create refresh token: %w", core.ErrTokenRevoked)
	}
	if err != nil {
		return fmt.Errorf("create refresh token: %w", err)
	}

	return nil
}

func (r *repository) FindByHash(
	ctx context.Context,
	tokenHash string,
) (*RefreshToken, error) {
	query := `
		SELECT` + tokenColumns + `
		FROM refresh_tokens t
		WHERE t.token_hash = $1`

	var token RefreshToken
	err := r.db.GetContext(ctx, &token, query, tokenHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("find refresh token: %w", core.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("find refresh token: %w", err)
	}

	return &token, nil
}

func markAsUsed(
	ctx context.Context,
	tx core.DBTX,
	id, replacedByID string,
) error {
	query := `
		UPDATE refresh_tokens
		SET is_used = true, used_at = NOW(), replaced_by_id = $2
		WHERE id = $1 AND is_used = false`

	result, err := tx.ExecContext(ctx, query, id, replacedByID)
	if err != nil {
		return fmt.Errorf("mark refresh token as used: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("mark refresh token as used: %w", err)
	}

	if rows == 0 {
		return fmt.Errorf(
			"mark refresh token as used: %w", core.ErrTokenInvalid)
	}

	return nil
}

func (r *repository) IsSessionOver(
	ctx context.Context,
	sessionID string,
) (bool, error) {
	query := `
		SELECT COALESCE(bool_or(revoked_at IS NOT NULL), true)
		FROM refresh_tokens
		WHERE family_id = $1`

	var isOver bool
	if err := r.db.GetContext(ctx, &isOver, query, sessionID); err != nil {
		return false, fmt.Errorf("look up session: %w", err)
	}

	return isOver, nil
}

func (r *repository) RevokeSession(
	ctx context.Context,
	userID, sessionID string,
) error {
	query := `
		UPDATE refresh_tokens
		SET revoked_at = NOW()
		WHERE family_id = $1 AND user_id = $2 AND revoked_at IS NULL`

	result, err := r.db.ExecContext(ctx, query, sessionID, userID)
	if err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}

	if rows == 0 {
		return fmt.Errorf("revoke session: %w", core.ErrNotFound)
	}

	return nil
}

func (r *repository) RevokeAllForUser(
	ctx context.Context,
	userID string,
) error {
	query := `
		UPDATE users
		SET token_version = token_version + 1, updated_at = NOW()
		WHERE id = $1`

	return core.InTransaction(ctx, r.db, func(tx core.DBTX) error {
		if _, err := tx.ExecContext(ctx, query, userID); err != nil {
			return fmt.Errorf("raise token version: %w", err)
		}
		return revokeAll(ctx, tx, userID)
	})
}

func (r *repository) ReplacePassword(
	ctx context.Context,
	userID, passwordHash string,
	tokenVersion int,
) error {
	query := `
		UPDATE users
		SET password_hash = $2, token_version = token_version + 1,
		    updated_at = NOW()
		WHERE id = $1 AND token_version = $3`

	return core.InTransaction(ctx, r.db, func(tx core.DBTX) error {
		result, err := tx.ExecContext(
			ctx, query, userID, passwordHash, tokenVersion)
		if err != nil {
			return fmt.Errorf("replace password: %w", err)
		}

		rows, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("replace password: %w", err)
		}

		if rows == 0 {
			return fmt.Errorf("replace password: %w", core.ErrTokenRevoked)
		}

		return revokeAll(ctx, tx, userID)
	})
}

func revokeAll(ctx context.Context, tx core.DBTX, userID string) error {
	query := `
		UPDATE refresh_tokens
		SET revoked_at = NOW()
		WHERE user_id = $1 AND revoked_at IS NULL`

	if _, err := tx.ExecContext(ctx, query, userID); err != nil {
		return fmt.Errorf("revoke all user tokens: %w", err)
	}

	return nil
}

func (r *repository) RenewPasswordHash(
	ctx context.Context,
	userID, passwordHash string,
	tokenVersion int,
) error {
	query := `
		UPDATE users
		SET password_hash = $2, updated_at = NOW()
		WHERE id = $1 AND token_version = $3`

	if _, err := r.db.ExecContext(
		ctx, query, userID, passwordHash, tokenVersion,
	); err != nil {
		return fmt.Errorf("renew password hash: %w", err)
	}

	return nil
}

func (r *repository) GetActiveSessionsForUser(
	ctx context.Context,
	userID string,
) ([]RefreshToken, error) {
	query := `
		SELECT * FROM (
			SELECT` + tokenColumns + `
			FROM refresh_tokens t
			WHERE t.user_id = $1
				AND t.is_used = false
				AND t.expires_at > NOW()
		) AS newest
		WHERE revoked_at IS NULL
		ORDER BY created_at DESC`

	var tokens []RefreshToken
	err := r.db.SelectContext(ctx, &tokens, query, userID)
	if err != nil {
		return nil, fmt.Errorf("get active sessions: %w", err)
	}

	return tokens, nil
}
