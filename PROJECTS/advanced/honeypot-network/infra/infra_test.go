/*
©AngelaMos | 2026
infra_test.go

Checks the deployment files against each other and against the code

configured fills in each ${NAME:-default} of a Compose file, with the default
or with the value that a test chooses. Nothing is built or started.

Tests:
  Every setting in .env.example reaches production, and none the dev stack
  Only the honeypots can be opened to the network, and each can be switched off
  Host keys, recordings and GeoIP files are kept in volumes
  The backend has time to store its last events, and a limit for its memory
  The documents name the ports and versions that are in use
  The images have a Go that is new enough for go.mod

Connects to:
  compose.yml, dev.compose.yml, cloudflared.compose.yml - the stacks
  .env.example, hive.conf - the settings and the proxy of production
  go.prod.dockerfile, go.dev.dockerfile - the images of the backend
  config.go, constants.go - have the defaults and time limits to compare with
  README.md, 00-OVERVIEW.md, 02-ARCHITECTURE.md - name the ports and versions
*/

package infra

import (
	"go/version"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/CarterPerez-dev/hive/internal/config"
)

const (
	devCompose    = "dev.compose.yml"
	prodCompose   = "compose.yml"
	tunnelCompose = "cloudflared.compose.yml"
	loopback      = "127.0.0.1"
)

type stack struct {
	Name     string             `yaml:"name"`
	Services map[string]service `yaml:"services"`
}

type service struct {
	Image           string            `yaml:"image"`
	Ports           []string          `yaml:"ports"`
	Environment     map[string]string `yaml:"environment"`
	Volumes         []string          `yaml:"volumes"`
	StopGracePeriod string            `yaml:"stop_grace_period"`
	Healthcheck     struct {
		Test []string `yaml:"test"`
	} `yaml:"healthcheck"`
	Deploy struct {
		Resources struct {
			Limits struct {
				CPUs   string `yaml:"cpus"`
				Memory string `yaml:"memory"`
			} `yaml:"limits"`
		} `yaml:"resources"`
	} `yaml:"deploy"`
}

type mapping struct {
	address   string
	published string
}

var interpolation = regexp.MustCompile(`\$\{(\w+):-([^}]*)\}`)

func read(t *testing.T, name string) string {
	t.Helper()

	content, err := os.ReadFile(filepath.Join("..", name))
	require.NoError(t, err)
	return string(content)
}

func services(t *testing.T, name string) map[string]service {
	t.Helper()
	return configured(t, name, nil).Services
}

func configured(
	t *testing.T, name string, env map[string]string,
) stack {
	t.Helper()

	resolved := interpolation.ReplaceAllStringFunc(
		read(t, name), func(variable string) string {
			parts := interpolation.FindStringSubmatch(variable)
			if value, set := env[parts[1]]; set {
				return value
			}
			return parts[2]
		},
	)

	var compose stack
	require.NoError(t, yaml.Unmarshal([]byte(resolved), &compose))
	return compose
}

func mappings(t *testing.T, name string) map[string]mapping {
	t.Helper()
	return configured(t, name, nil).mappings()
}

func (s stack) mappings() map[string]mapping {
	byTarget := make(map[string]mapping)
	for _, svc := range s.Services {
		for _, port := range svc.Ports {
			parts := strings.Split(port, ":")
			last := len(parts) - 1
			byTarget[parts[last]] = mapping{
				address:   strings.Join(parts[:last-1], ":"),
				published: parts[last-1],
			}
		}
	}
	return byTarget
}

func TestStacksAreSeparateProjects(t *testing.T) {
	dev := configured(t, devCompose, nil).Name
	prod := configured(t, prodCompose, nil).Name

	assert.NotEmpty(t, dev)
	assert.NotEmpty(t, prod)
	assert.NotEqual(t, dev, prod, "they would share images and containers")
}

func TestDatabaseIsHealthyOnceItAcceptsConnections(t *testing.T) {
	for _, name := range []string{devCompose, prodCompose} {
		assert.Contains(t,
			strings.Join(services(t, name)["postgres"].Healthcheck.Test, " "),
			"pg_isready -h "+loopback+" ", name,
		)
	}
}

func TestDevStackListensOnLoopbackOnly(t *testing.T) {
	for target, port := range mappings(t, devCompose) {
		assert.Equal(t, loopback, port.address, "container port %s", target)
	}
}

func TestOnlyTheHoneypotsCanBeOpenedToTheNetwork(t *testing.T) {
	const everywhere = "0.0.0.0"
	infrastructure := []string{"5432", "6379", "8000", "5173"}

	opened := configured(
		t, devCompose, map[string]string{"HONEYPOT_ADDRESS": everywhere},
	).mappings()
	require.Subset(t, slices.Collect(maps.Keys(opened)), infrastructure)
	for target, port := range opened {
		expected := everywhere
		if slices.Contains(infrastructure, target) {
			expected = loopback
		}
		assert.Equal(t, expected, port.address, "container port %s", target)
	}
}

func TestProductionNeedsNoFileOfTheHost(t *testing.T) {
	for name, svc := range services(t, prodCompose) {
		for _, volume := range svc.Volumes {
			assert.NotRegexp(t, `^[./~]`, volume,
				"%s: a Docker context for another machine lacks it", name,
			)
		}
	}
}

func TestProductionPublishesNoDatabase(t *testing.T) {
	ports := mappings(t, prodCompose)

	for _, target := range []string{"5432", "6379", "8000"} {
		assert.NotContains(t, ports, target)
	}
}

func TestDashboardIsNotPublishedToTheNetwork(t *testing.T) {
	assert.Equal(t, loopback, mappings(t, prodCompose)["80"].address)
}

func TestDashboardReachesTheAPIContainer(t *testing.T) {
	for _, name := range []string{devCompose, prodCompose} {
		backend := services(t, name)["backend"]
		assert.Equal(t,
			"0.0.0.0", backend.Environment["HIVE_API_HOST"], name,
		)
	}
}

func TestProxyKeepsThePortTheBrowserUsed(t *testing.T) {
	conf := read(t, "infra/nginx/hive.conf")

	assert.Equal(t,
		strings.Count(conf, "proxy_pass "),
		strings.Count(conf, "proxy_set_header Host $http_host;"),
	)
}

func TestSettingsOfferedToTheOperatorReachTheStack(t *testing.T) {
	used := make(map[string]bool)
	for _, variable := range regexp.MustCompile(`\$\{(\w+)`).
		FindAllStringSubmatch(
			read(t, prodCompose)+read(t, tunnelCompose), -1,
		) {
		used[variable[1]] = true
	}

	for _, setting := range offeredSettings(t) {
		assert.True(t, used[setting], "%s has no effect", setting)
	}
}

func offeredSettings(t *testing.T) []string {
	t.Helper()

	var names []string
	for _, setting := range regexp.MustCompile(`(?m)^(\w+)=`).
		FindAllStringSubmatch(read(t, ".env.example"), -1) {
		names = append(names, setting[1])
	}
	require.NotEmpty(t, names)
	return names
}

func TestDevStackIgnoresTheSettingsOfProduction(t *testing.T) {
	production := make(map[string]string)
	for _, setting := range offeredSettings(t) {
		production[setting] = "production"
	}

	assert.Equal(t,
		configured(t, devCompose, nil),
		configured(t, devCompose, production),
		"Compose reads .env for the dev stack, too",
	)
}

func TestServicesCanBeSwitchedOff(t *testing.T) {
	for name, prefix := range map[string]string{
		devCompose: "", prodCompose: "HIVE_",
	} {
		t.Run(name, func(t *testing.T) {
			off := make(map[string]string)
			for _, service := range config.Default().EnabledServices() {
				off[prefix+strings.ToUpper(service)+"_ENABLED"] = "false"
			}
			backend := configured(t, name, off).Services["backend"]
			for key, value := range backend.Environment {
				t.Setenv(key, value)
			}

			cfg, err := config.Load(filepath.Join(t.TempDir(), "none"))
			require.NoError(t, err)
			assert.Empty(t, cfg.EnabledServices())
		})
	}
}

func TestPassivePortsAreTheSameOnBothSides(t *testing.T) {
	const ports = "40000-40009"

	for name, setting := range map[string]string{
		devCompose:  "FTP_PASSIVE_PORTS",
		prodCompose: "HIVE_FTP_PASSIVE_PORTS",
	} {
		t.Run(name, func(t *testing.T) {
			compose := configured(
				t, name, map[string]string{setting: ports},
			)
			assert.Equal(t, ports, compose.mappings()[ports].published)
			assert.Equal(t,
				ports, compose.Services["backend"].
					Environment["HIVE_FTP_PASSIVE_PORTS"],
			)
		})
	}
}

func TestPassivePortsStayBelowThoseOfKubernetes(t *testing.T) {
	const firstNodePort = 30000

	assert.Less(t, config.Default().FTP.PassivePorts.Last, firstNodePort)
	for _, name := range []string{devCompose, prodCompose} {
		var ports config.PortRange
		require.NoError(t, ports.UnmarshalText([]byte(
			services(t, name)["backend"].
				Environment["HIVE_FTP_PASSIVE_PORTS"],
		)))
		assert.Less(t, ports.Last, firstNodePort, name)
	}
}

func TestStackWaitsForTheLastEventsToBeStored(t *testing.T) {
	grace, err := time.ParseDuration(
		services(t, prodCompose)["backend"].StopGracePeriod,
	)
	require.NoError(t, err)
	assert.Greater(t, grace,
		config.DefaultAPIDrainTimeout+config.DefaultShutdownTimeout+
			config.DefaultStreamDrainTimeout+config.DefaultDBCloseTimeout,
	)
}

func TestDefaultsReachTheDevStack(t *testing.T) {
	ports := mappings(t, devCompose)

	cfg := config.Default()
	for target, address := range map[string]string{
		"5432": cfg.Database.DSN,
		"6379": cfg.Stream.URL,
	} {
		parsed, err := url.Parse(address)
		require.NoError(t, err)
		assert.Equal(t, ports[target].published, parsed.Port())
	}
}

func TestQuickStartsNameThePublishedPorts(t *testing.T) {
	published := make(map[string]bool)
	for _, name := range []string{devCompose, prodCompose} {
		for _, port := range mappings(t, name) {
			published[port.published] = true
		}
	}

	documented := regexp.MustCompile(
		`localhost:(\d+)|localhost -p (\d+)|port (\d+)`,
	)
	for file, heading := range map[string]string{
		"README.md":            "## Quick Start",
		"learn/00-OVERVIEW.md": "### With Docker",
	} {
		_, section, found := strings.Cut(read(t, file), heading+"\n")
		require.True(t, found, file)
		section, _, _ = strings.Cut(section, "\n##")

		ports := documented.FindAllStringSubmatch(section, -1)
		require.NotEmpty(t, ports, file)
		for _, port := range ports {
			assert.True(t, published[port[1]+port[2]+port[3]],
				"%s: nothing listens at %q", file, port[0],
			)
		}
	}
}

func TestFilesOfTheBackendAreKeptInVolumes(t *testing.T) {
	dev := services(t, devCompose)["backend"]
	assert.Subset(t, dev.Volumes, []string{
		"dev-hostkeys:" + path.Dir(
			dev.Environment["HIVE_SSH_HOSTKEY_PATH"],
		),
		"dev-replays:" + dev.Environment["HIVE_REPLAY_DIR"],
		"dev-geoipdata:" + dev.Environment["HIVE_GEOIP_DIR"],
	})

	const imageWorkdir = "/"
	cfg := config.Default()
	assert.Subset(t,
		services(t, prodCompose)["backend"].Volumes,
		[]string{
			"hostkeys:" + path.Dir(
				path.Join(imageWorkdir, cfg.SSH.HostKeyPath),
			),
			"replays:" + path.Join(imageWorkdir, cfg.Log.ReplayDir),
			"geoipdata:" + path.Join(imageWorkdir, cfg.GeoIP.Dir),
		},
	)
}

func TestProductionImageCanDownloadOverHTTPS(t *testing.T) {
	_, image, found := strings.Cut(
		read(t, "infra/docker/go.prod.dockerfile"), "\nFROM scratch\n",
	)
	require.True(t, found)
	assert.Contains(t, image,
		" /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/",
		"without certificates, no GeoIP database can be downloaded",
	)
}

func TestBackendCannotExhaustTheHost(t *testing.T) {
	backend := services(t, prodCompose)["backend"]
	limits := backend.Deploy.Resources.Limits

	cpus, err := strconv.ParseFloat(limits.CPUs, 64)
	require.NoError(t, err)
	assert.LessOrEqual(t, cpus, 1.0,
		"Docker refuses a limit above the host's CPU count",
	)

	memory, err := strconv.Atoi(strings.TrimSuffix(limits.Memory, "M"))
	require.NoError(t, err)
	collect, err := strconv.Atoi(strings.TrimSuffix(
		backend.Environment["GOMEMLIMIT"], "MiB",
	))
	require.NoError(t, err)
	assert.Less(t, collect, memory)
}

func TestImageContextLeavesOutSecretsAndLocalData(t *testing.T) {
	assert.Subset(t,
		strings.Split(read(t, ".dockerignore"), "\n"),
		[]string{
			".env", ".env.*", "data/", "tmp/", "bin/",
			"frontend/node_modules/", "frontend/dist/",
		},
	)
}

func versionIn(t *testing.T, text, pattern string) string {
	t.Helper()
	found := regexp.MustCompile(pattern).FindStringSubmatch(text)
	require.NotNil(t, found, pattern)
	return found[1]
}

func TestDocumentsNameTheVersionsInUse(t *testing.T) {
	compose := services(t, prodCompose)
	golang := versionIn(t, read(t, "go.mod"), `(?m)^go (\d+\.\d+)`)
	postgres := versionIn(t, compose["postgres"].Image, `^postgres:([\d.]+)`)
	redis := versionIn(
		t, read(t, "infra/docker/redis.dockerfile"), `FROM redis:([\d.]+)`,
	)

	for file, statements := range map[string][]string{
		"README.md": {
			"Go " + golang + "+,", "PostgreSQL " + postgres + ",",
			"Redis " + redis + ",",
		},
		"learn/00-OVERVIEW.md":     {"Go " + golang + "+"},
		"learn/02-ARCHITECTURE.md": {compose["postgres"].Image},
	} {
		for _, statement := range statements {
			assert.Contains(t, read(t, file), statement, file)
		}
	}
}

func TestImagesHaveAGoThatCanBuildTheModule(t *testing.T) {
	needed := versionIn(t, read(t, "go.mod"), `(?m)^go ([\d.]+)`)
	for _, file := range []string{
		"infra/docker/go.dev.dockerfile", "infra/docker/go.prod.dockerfile",
	} {
		inImage := versionIn(t, read(t, file), `(?m)^FROM golang:([\d.]+)-`)
		assert.LessOrEqual(t,
			version.Compare(version.Lang("go"+needed), "go"+inImage), 0, file,
		)
	}
}

func TestBuildsAreNotTiedToOneArchitecture(t *testing.T) {
	for _, name := range []string{
		"Justfile",
		"infra/docker/go.dev.dockerfile",
		"infra/docker/go.prod.dockerfile",
	} {
		assert.NotContains(t, read(t, name), "amd64", name)
	}
}
