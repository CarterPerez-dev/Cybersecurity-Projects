/*
©AngelaMos | 2026
registry.go

Map from each token type to its generator, and the types that cannot be made

Build creates all seven. Only the one for mysql takes settings: the host and the
port that go into its connection strings, exactly as they are. Disabled names
the types that these settings make impossible. A token of theirs would never
report a hit, or could not be made in the first place.

Key exports:
  Build, Registry - Creates the map, and its type
  Disabled - The reason for each type that cannot be made
  Config - The settings that both look at

Connects to:
  main.go (canary) - passes the map to the token service and the reasons to its
    handler
  config.go - makes sure that the host and the port can work
  generator.go - every generator is in a file of this name
  types.go (token) - lists a type with the reason
*/

package registry

import (
	"fmt"
	"strings"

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

const (
	reasonNoListener  = "Needs the MySQL listener (MYSQL_FAKE_ENABLED=true) and a TCP port attackers can reach. Cloudflare Tunnel does not carry raw TCP."
	reasonLongBaseURL = "Needs a PUBLIC_BASE_URL of at most %d characters, because the address in a PDF has to fit into a gap of fixed length."
)

type Config struct {
	BaseURL         string
	MySQLEnabled    bool
	MySQLPublicHost string
	MySQLPublicPort int
}

type Registry map[token.Type]generators.Generator

func Build(cfg Config) Registry {
	return Registry{
		token.TypeWebbug:       webbug.New(),
		token.TypeSlowRedirect: slowredirect.New(),
		token.TypeDocx:         docx.New(),
		token.TypePDF:          pdf.New(),
		token.TypeKubeconfig:   kubeconfig.New(),
		token.TypeEnvfile:      envfile.New(),
		token.TypeMySQL: mysql.New(
			cfg.MySQLPublicHost, cfg.MySQLPublicPort,
		),
	}
}

func Disabled(cfg Config) map[token.Type]string {
	reasons := map[token.Type]string{}
	if !cfg.MySQLEnabled {
		reasons[token.TypeMySQL] = reasonNoListener
	}
	if len(strings.TrimRight(cfg.BaseURL, "/")) > pdf.MaxBaseURLLength {
		reasons[token.TypePDF] = fmt.Sprintf(
			reasonLongBaseURL, pdf.MaxBaseURLLength,
		)
	}
	return reasons
}
