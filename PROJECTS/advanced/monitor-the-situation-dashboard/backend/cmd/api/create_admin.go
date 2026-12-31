/*
©AngelaMos | 2026
create_admin.go

Command that gives an account the admin role and a new password

It runs instead of the server when the binary gets -create-admin with an email
address, and creates the account if there is none. The password is generated
and printed once, because the database only keeps its hash. An account that
exists already is logged out everywhere.

Connects to:
  main.go - calls createAdmin() for the flag -create-admin
  service.go (auth) - CreateAdmin() does the work
  service.go (user) - finds or creates the account and sets its role
  database.go - NewDatabase() opens the database
  Justfile - create-admin and dev-create-admin run it in the backend container
*/

package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/go-playground/validator/v10"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/auth"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/user"
)

func createAdmin(configPath, email string) error {
	email = strings.TrimSpace(email)
	if err := validator.New().Var(email, "email,max=255"); err != nil {
		return fmt.Errorf("create admin: %q is not an email address", email)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	db, err := core.NewDatabase(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	service := auth.NewServiceWithConfig(auth.ServiceConfig{
		Repo:         auth.NewRepository(db.DB),
		UserProvider: user.NewService(user.NewRepository(db.DB)),
	})
	password, err := service.CreateAdmin(ctx, email)
	if err != nil {
		return err
	}
	fmt.Printf("email:    %s\npassword: %s\n", email, password)
	return nil
}
