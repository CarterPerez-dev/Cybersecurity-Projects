/*
©AngelaMos | 2026
main.go

Entry point of khaos-range, the program behind every service of the range

The first argument is the role that it plays. Settings come from KHAOS_RANGE_
variables, and a number or a duration that cannot be used is an error at the
start. healthcheck and alivecheck ask the server in their own container, always
on port 8080. The default for an address where khaos itself listens has port 0,
so that a missing setting is noticed. The time limit for request headers is
long, because khaos's proxy can hold a request back for as long as --delay says.

Connects to:
  compose.yml, Dockerfile - build the image and give each container its role
  idp.go, gateway.go and the others here - have the handler for one role each
  resolver.go - serveResolver() plays the one role without HTTP
  names.go - transportFor() decides how often the gateway looks up a name
  rangelab.go - fills in the variables when khaos starts the range
*/

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/pki"
	"github.com/CarterPerez-dev/khaos/internal/tlsclient"
	"github.com/CarterPerez-dev/khaos/internal/verifier"
)

const (
	roleIDP      = "idp"
	roleGateway  = "gateway"
	roleVerifier = "verifier"
	roleTLS      = "tls"
	roleRogue    = "rogue"
	roleResolver = "resolver"
	roleDB       = "db"
	roleSecret   = "secret"
	roleAuthz    = "authz"
	roleControl  = "control"
	roleControld = "controld"
	roleHealth   = "healthcheck"
	roleAlive    = "alivecheck"

	envListen   = "KHAOS_RANGE_LISTEN"
	envUpstream = "KHAOS_RANGE_UPSTREAM"

	envDNSMode  = "KHAOS_RANGE_DNS_MODE"
	envFailMode = "KHAOS_RANGE_FAIL_MODE"

	envDBHost     = "KHAOS_RANGE_DB_HOST"
	envDBUser     = "KHAOS_RANGE_DB_USER"
	envDBPassword = "KHAOS_RANGE_DB_PASSWORD"
	envDBName     = "KHAOS_RANGE_DB_NAME"
	envPoolMode   = "KHAOS_RANGE_POOL_MODE"

	defaultDBHost = "postgres:5432"
	defaultDBUser = "appuser"
	defaultDBName = "appdb"

	envSecretPath = "KHAOS_RANGE_SECRET_PATH"
	envSecretMode = "KHAOS_RANGE_SECRET_MODE"

	envSecretVar = "KHAOS_RANGE_SECRET_VAR"

	envAuthzMode = "KHAOS_RANGE_AUTHZ_MODE"

	envLimitStore  = "KHAOS_RANGE_LIMIT_STORE"
	envPolicyStore = "KHAOS_RANGE_POLICY_STORE"
	envRulesStore  = "KHAOS_RANGE_RULES_STORE"
	envLimit       = "KHAOS_RANGE_LIMIT"

	envControlSecret = "KHAOS_RANGE_CONTROL_SECRET"

	defaultLimitStore  = "127.0.0.1:0"
	defaultPolicyStore = "http://host.docker.internal:0"
	defaultRulesStore  = "http://host.docker.internal:0"

	defaultLimit = 1000

	envAuthzBase = "KHAOS_RANGE_AUTHZ_BASE"

	defaultSecretPath = "/run/khaos-secrets/hmac"
	envCacheTTL       = "KHAOS_RANGE_CACHE_TTL"

	defaultListen   = ":8080"
	defaultUpstream = "http://idp:8080"

	defaultDependency    = "https://host.docker.internal:0"
	defaultAuthorityBase = "http://host.docker.internal:0"
	defaultAuthzBase     = "http://host.docker.internal:0"

	shutdownGrace = 2 * time.Second

	readHeaderTimeout = 120 * time.Second

	usage          = "usage: khaos-range <idp|gateway|verifier|tls|rogue|resolver|db|secret|authz|control|controld|healthcheck|alivecheck>"
	selfBase       = "http://127.0.0.1:8080"
	selfHealthPath = "/health"
	selfAlivePath  = "/alive"
	healthWait     = 2 * time.Second
	errorFormat    = "khaos-range: %v\n"
	exitError      = 1

	errSetting   = "%s is %q, and it has to be %s"
	wantCount    = "a whole number, zero or above"
	wantLifetime = "a duration above zero, such as 2s"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, errorFormat, err)
		os.Exit(exitError)
	}
}

func run() error {
	if len(os.Args) < 2 {
		return errors.New(usage)
	}

	if os.Args[1] == roleHealth {
		return selfCheck(selfHealthPath)
	}

	if os.Args[1] == roleAlive {
		return selfCheck(selfAlivePath)
	}

	if os.Args[1] == roleResolver {
		return serveResolver(os.Args[2:])
	}

	handler, err := roleHandler(os.Args[1])
	if err != nil {
		return err
	}

	server := &http.Server{
		Addr:              envOr(envListen, defaultListen),
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(
			context.Background(),
			shutdownGrace,
		)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()

	if err := server.ListenAndServe(); err != nil &&
		!errors.Is(err, http.ErrServerClosed) {
		return err
	}

	return nil
}

func roleHandler(role string) (http.Handler, error) {
	switch role {
	case roleIDP:
		return newIdentityProvider().routes(), nil
	case roleGateway:
		transport, err := transportFor(os.Getenv(envDNSMode))
		if err != nil {
			return nil, err
		}
		cacheTTL, err := durationOr(envCacheTTL, defaultCacheTTL)
		if err != nil {
			return nil, err
		}

		return newGateway(
			envOr(envUpstream, defaultUpstream),
			envOr(envFailMode, FailClosed),
			cacheTTL,
			transport,
		).routes(), nil
	case roleVerifier:
		keyTTL, keyErr := durationOr(envKeyTTL, verifier.DefaultKeyTTL)
		cacheTTL, err := durationOr(envCacheTTL, verifier.DefaultDecisionTTL)
		if err := errors.Join(keyErr, err); err != nil {
			return nil, err
		}

		return newVerifierGateway(
			envOr(envIssuer, defaultIssuer),
			envOr(envFailMode, string(verifier.Correct)),
			keyTTL,
			cacheTTL,
		).routes(), nil
	case roleRogue:
		return newRogueProvider().routes(), nil
	case roleAuthz:
		return newAuthzGateway(
			envOr(envAuthzBase, defaultAuthzBase),
			envOr(envAuthzMode, AuthzDistinguishes),
		).routes(), nil
	case roleControl:
		limit, err := int64Or(envLimit, defaultLimit)
		if err != nil {
			return nil, err
		}

		return newControlGateway(
			envOr(envLimitStore, defaultLimitStore),
			envOr(envPolicyStore, defaultPolicyStore),
			envOr(envRulesStore, defaultRulesStore),
			envOr(envFailMode, FailClosed),
			os.Getenv(envControlSecret),
			limit,
		).routes(), nil
	case roleControld:
		return newControlBackend().routes(), nil
	case roleSecret:
		return newSecretGateway(
			envOr(envSecretPath, defaultSecretPath),
			envOr(envSecretMode, SecretUnchecked),
			os.Getenv(envSecretVar),
		).routes(), nil
	case roleDB:
		return newDBGateway(
			databaseDSN(),
			envOr(envPoolMode, PoolUnbounded),
			envOr(envUpstream, defaultUpstream),
			envOr(envFailMode, FailClosed),
		).routes(), nil
	case roleTLS:
		cacheTTL, err := durationOr(envCacheTTL, defaultCacheTTL)
		if err != nil {
			return nil, err
		}

		return newTLSGateway(
			envOr(envUpstream, defaultUpstream),
			envOr(envDependency, defaultDependency),
			envOr(envAuthorityBase, defaultAuthorityBase),
			envOr(envCertHost, pki.DefaultHost),
			envOr(envFailMode, FailClosed),
			envOr(envTLSMode, string(tlsclient.Correct)),
			cacheTTL,
		).routes(), nil
	default:
		return nil, errors.New(usage)
	}
}

func databaseDSN() string {
	target := url.URL{
		Scheme: "postgres",
		User: url.UserPassword(
			envOr(envDBUser, defaultDBUser),
			os.Getenv(envDBPassword),
		),
		Host:     envOr(envDBHost, defaultDBHost),
		Path:     "/" + envOr(envDBName, defaultDBName),
		RawQuery: "sslmode=disable&connect_timeout=3",
	}

	return target.String()
}

func selfCheck(path string) error {
	client := &http.Client{Timeout: healthWait}

	response, err := client.Get(selfBase + path)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("health returned %d", response.StatusCode)
	}

	return nil
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func int64Or(name string, fallback int64) (int64, error) {
	given := os.Getenv(name)
	if given == "" {
		return fallback, nil
	}

	value, err := strconv.ParseInt(given, 10, 64)
	if err != nil || value < 0 {
		return 0, fmt.Errorf(errSetting, name, given, wantCount)
	}

	return value, nil
}

func durationOr(name string, fallback time.Duration) (time.Duration, error) {
	given := os.Getenv(name)
	if given == "" {
		return fallback, nil
	}

	value, err := time.ParseDuration(given)
	if err != nil || value <= 0 {
		return 0, fmt.Errorf(errSetting, name, given, wantLifetime)
	}

	return value, nil
}
