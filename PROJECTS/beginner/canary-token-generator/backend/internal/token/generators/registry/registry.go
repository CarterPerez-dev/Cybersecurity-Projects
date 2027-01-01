/*
©AngelaMos | 2026
registry.go

Map from each token type to its generator

Build creates all seven. Only the one for mysql takes settings: the host and the
port that go into its connection strings. If one of them is missing, both are
replaced by localhost:3306.

Key exports:
  Build, Registry - Creates the map, and its type
  Config - Has the host and the port for mysql

Connects to:
  main.go (canary) - calls Build() and passes the map to the token service
  generator.go - every generator is in a file of this name
*/

package registry

import (
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/docx"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/envfile"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/kubeconfig"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/mysql"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/pdf"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/slowredirect"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/webbug"
)

type Config struct {
	BaseURL         string
	MySQLPublicHost string
	MySQLPublicPort int
}

type Registry map[token.Type]generators.Generator

func Build(cfg Config) Registry {
	host := cfg.MySQLPublicHost
	port := cfg.MySQLPublicPort
	var mysqlGen *mysql.Generator
	if host == "" || port == 0 {
		mysqlGen = mysql.New()
	} else {
		mysqlGen = mysql.NewWithAddress(host, port)
	}
	return Registry{
		token.TypeWebbug:       webbug.New(),
		token.TypeSlowRedirect: slowredirect.New(),
		token.TypeDocx:         docx.New(),
		token.TypePDF:          pdf.New(),
		token.TypeKubeconfig:   kubeconfig.New(),
		token.TypeEnvfile:      envfile.New(),
		token.TypeMySQL:        mysqlGen,
	}
}
