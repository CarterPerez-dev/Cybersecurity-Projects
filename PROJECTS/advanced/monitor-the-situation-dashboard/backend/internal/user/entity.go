/*
AngelaMos | 2026
entity.go

Account as the database stores it, and the names of the roles and tiers

TokenVersion goes up when all sessions of the account are ended. A login, a
refresh or a change that has read the account before is refused from then on.

Key exports:
  User - Row of users
  RoleUser, RoleAdmin - The roles, of which RoleAdmin opens the admin routes
  TierFree, TierPro, TierEnterprise - The tiers

Connects to:
  repository.go - reads and writes the rows
  service.go - creates accounts and checks roles and tiers
*/

package user

import (
	"time"
)

type User struct {
	ID           string    `db:"id"`
	Email        string    `db:"email"`
	PasswordHash string    `db:"password_hash"`
	Name         string    `db:"name"`
	Role         string    `db:"role"`
	Tier         string    `db:"tier"`
	TokenVersion int       `db:"token_version"`
	CreatedAt    time.Time `db:"created_at"`
	UpdatedAt    time.Time `db:"updated_at"`
}

func (u *User) IsAdmin() bool {
	return u.Role == RoleAdmin
}

const (
	RoleUser  = "user"
	RoleAdmin = "admin"
)

const (
	TierFree       = "free"
	TierPro        = "pro"
	TierEnterprise = "enterprise"
)
