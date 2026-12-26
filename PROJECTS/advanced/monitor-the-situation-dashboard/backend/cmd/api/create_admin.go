// ©AngelaMos | 2026
// create_admin.go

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
