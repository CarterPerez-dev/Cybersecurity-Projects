/*
©AngelaMos | 2026
deployment_test.go

Tests for the settings with which the backend and nginx are deployed

They read the compose files and the configuration of nginx, so a mistake in one
of those is noticed. setBackendEnv gives Load the environment of a stack.

Tests:
  Load knows whether a stack is production, and refuses an unknown environment
  Radar runs only with a token, IODA only without one, and prices can be off
  ransomware.live and CelesTrak are not asked more often than they allow
  The stacks publish their ports on 127.0.0.1 only
  nginx sends the security headers with every page, and serves the public keys
  It limits visitors by their address, which only the tunnel may tell it
  It waits longer for an answer than the backend may take

Connects to:
  config.go - Load() is under test
  compose.yml, dev.compose.yml, cloudflared.compose.yml - the stacks
  prod.nginx, nginx.prod.conf, dev.nginx, security-headers.conf - for nginx
*/

package config_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
)

const (
	projectDir = "../../.."
	configPath = "../../config.yaml"
	prodStack  = "compose.yml"
	devStack   = "dev.compose.yml"
	tunnel     = "cloudflared.compose.yml"
)

func readStack(t *testing.T, name string) *koanf.Koanf {
	t.Helper()
	k := koanf.New(".")
	require.NoError(t, k.Load(
		file.Provider(filepath.Join(projectDir, name)), yaml.Parser()))
	return k
}

func setBackendEnv(t *testing.T, stack string) {
	t.Helper()
	entries := readStack(t, stack).Strings("services.backend.environment")
	require.NotEmpty(t, entries)
	for _, entry := range entries {
		name, value, _ := strings.Cut(entry, "=")
		t.Setenv(name, os.Expand(value, func(variable string) string {
			_, fallback, _ := strings.Cut(variable, ":-")
			return fallback
		}))
	}
}

func TestLoad_KnowsTheEnvironmentOfEachStack(t *testing.T) {
	for stack, isProduction := range map[string]bool{
		prodStack: true, devStack: false,
	} {
		t.Run(stack, func(t *testing.T) {
			setBackendEnv(t, stack)
			cfg, err := config.Load(configPath)
			require.NoError(t, err)
			require.Equal(t, isProduction, cfg.IsProduction())
		})
	}
}

func TestLoad_RejectsAnUnknownEnvironment(t *testing.T) {
	setBackendEnv(t, prodStack)
	t.Setenv("APP_ENVIRONMENT", "prod")
	_, err := config.Load(configPath)
	require.ErrorContains(t, err, "APP_ENVIRONMENT")
}

func TestLoad_TakesOutagesFromRadarOnlyWithAToken(t *testing.T) {
	setBackendEnv(t, prodStack)
	for token, hasRadar := range map[string]bool{"": false, "token": true} {
		t.Setenv("CF_RADAR_TOKEN", token)
		cfg, err := config.Load(configPath)
		require.NoError(t, err)
		require.Equal(t, hasRadar, cfg.Collectors.CFRadar.Enabled)
		require.Equal(t, !hasRadar, cfg.Collectors.IODA.Enabled)
	}
}

func TestLoad_CanTurnThePricesOff(t *testing.T) {
	setBackendEnv(t, prodStack)
	for _, isEnabled := range []bool{true, false} {
		t.Setenv("COINBASE_ENABLED", strconv.FormatBool(isEnabled))
		cfg, err := config.Load(configPath)
		require.NoError(t, err)
		require.Equal(t, isEnabled, cfg.Collectors.Coinbase.Enabled)
	}
}

func TestLoad_PollsNoProviderMoreOftenThanItAllows(t *testing.T) {
	for _, stack := range []string{prodStack, devStack} {
		setBackendEnv(t, stack)
		cfg, err := config.Load(configPath)
		require.NoError(t, err)
		collectors := cfg.Collectors
		require.GreaterOrEqual(t, collectors.Ransomware.Interval,
			30*time.Minute, "https://www.ransomware.live/t&c, section 4")
		require.GreaterOrEqual(t, collectors.ISS.TLEInterval,
			2*time.Hour, "https://celestrak.org/usage-policy.php")
	}
}

func TestStacks_PublishPortsOnLoopbackOnly(t *testing.T) {
	for _, stack := range []string{prodStack, devStack, tunnel} {
		k := readStack(t, stack)
		for _, service := range k.MapKeys("services") {
			for _, port := range k.Strings("services." + service + ".ports") {
				require.True(t, strings.HasPrefix(port, "127.0.0.1:"),
					"%s: %s publishes %s", stack, service, port)
			}
		}
	}
}

func readConf(t *testing.T, name string) string {
	t.Helper()
	conf, err := os.ReadFile(filepath.Join(projectDir, "conf", name))
	require.NoError(t, err)
	return string(conf)
}

func TestNginx_SendsTheSecurityHeadersWithEveryPage(t *testing.T) {
	const headers = "security-headers.conf"
	server, locations, _ := strings.Cut(
		readConf(t, "nginx/prod.nginx"), "location ")
	require.NotContains(t, server, "add_header",
		"a location with a header of its own does not inherit these")
	pages := 0
	for location := range strings.SplitSeq(locations, "location ") {
		if strings.Contains(location, "proxy_pass") ||
			strings.Contains(location, "deny all") {
			continue
		}
		pages++
		require.Contains(t, location, "include /etc/nginx/"+headers+";")
	}
	require.Equal(t, 4, pages)

	require.Contains(t, readConf(t, "docker/prod/vite.dockerfile"),
		"COPY conf/nginx/"+headers+" /etc/nginx/"+headers)
	for _, name := range []string{
		"X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy",
		"Permissions-Policy",
	} {
		require.Regexp(t, `add_header `+name+` .* always;`,
			readConf(t, "nginx/"+headers))
	}
}

func TestNginx_CountsAndNamesVisitorsByTheAddressItSees(t *testing.T) {
	site := readConf(t, "nginx/prod.nginx")
	require.NotContains(t, site, "$proxy_add_x_forwarded_for",
		"keeps what the visitor sent")
	require.Len(t, regexp.MustCompile(
		`proxy_set_header X-Forwarded-For +\$remote_addr;`).
		FindAllString(site, -1), strings.Count(site, "proxy_pass "))
	require.Len(t, regexp.MustCompile(
		`limit_(req|conn)_zone +\$visitor_network `).
		FindAllString(readConf(t, "nginx/nginx.prod.conf"), -1), 2)
}

func TestNginx_WaitsLongerThanAnAnswerMayTake(t *testing.T) {
	setBackendEnv(t, prodStack)
	cfg, err := config.Load(configPath)
	require.NoError(t, err)
	timeout := regexp.MustCompile(
		`location /api/ \{[^}]*proxy_read_timeout +(\w+);`)
	for _, site := range []string{"nginx/prod.nginx", "nginx/dev.nginx"} {
		found := timeout.FindStringSubmatch(readConf(t, site))
		require.Len(t, found, 2, site)
		patience, err := time.ParseDuration(found[1])
		require.NoError(t, err)
		require.Greater(t, patience, cfg.Server.RequestTimeout,
			"the visitor would get a page of nginx and no answer of the API")
	}
}

func TestNginx_ServesThePublicKeys(t *testing.T) {
	for _, site := range []string{"nginx/prod.nginx", "nginx/dev.nginx"} {
		require.Contains(t, readConf(t, site),
			"location = /.well-known/jwks.json {", site)
	}
}

func TestStacks_NginxTakesTheVisitorAddressFromTheTunnel(t *testing.T) {
	const (
		network  = "backend"
		networks = "services.cloudflared.networks"
	)
	stack := readStack(t, tunnel)
	require.Equal(t, []string{network}, stack.MapKeys(networks))
	address, err := netip.ParseAddr(
		stack.String(networks + "." + network + ".ipv4_address"))
	require.NoError(t, err)
	subnets := readStack(t, prodStack).
		Slices("networks." + network + ".ipam.config")
	require.Len(t, subnets, 1)
	subnet, err := netip.ParsePrefix(subnets[0].String("subnet"))
	require.NoError(t, err)
	require.True(t, subnet.Contains(address))

	directives := regexp.MustCompile(`(?m)^\s*(\w*real_ip\w*) (\S+);`).
		FindAllStringSubmatch(readConf(t, "nginx/nginx.prod.conf"), -1)
	realIP := map[string]string{}
	for _, directive := range directives {
		realIP[directive[1]] = directive[2]
	}
	require.Equal(t, map[string]string{
		"set_real_ip_from": address.String(),
		"real_ip_header":   "CF-Connecting-IP",
	}, realIP)
}
