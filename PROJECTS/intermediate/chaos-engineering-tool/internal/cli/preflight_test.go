/*
©AngelaMos | 2026
preflight_test.go

Tests for what plan and run refuse before the target gets a single request

Tests:
  A window of zero or less is refused by the name of its flag
  dns.refused and dns.timeout end as unsupported, which --fail-on can hide
  An issuer that is not plain http with a port is refused
  A fault that would change nothing, could not be undone, or would also hit a
    service without consent is refused

Connects to:
  experiment.go - has preflight(), portOf() and neverRuns()
  refuse_fault.go, secretfault.go - have the reasons that the errors name
  daemon.go - stands in for Docker and records the calls it gets
  recovery_test.go - has onDaemon(), khaos() and the names of the shop
*/

package cli

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"

	"github.com/CarterPerez-dev/khaos/internal/dockertest"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/experiment"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const secretVolume = "shop-secrets"

func readsSecrets(destination string) func(*container.InspectResponse) {
	return func(c *container.InspectResponse) {
		c.Mounts = []container.MountPoint{{
			Type: mount.TypeVolume, Name: secretVolume,
			Source:      "/var/lib/docker/volumes/" + secretVolume + "/_data",
			Destination: destination,
		}}
	}
}

func startedAs(user string) func(*container.InspectResponse) {
	return func(c *container.InspectResponse) { c.Config.User = user }
}

func withoutConsent(c *container.InspectResponse) { c.Config.Labels = nil }

func removedWhenStopped(c *container.InspectResponse) {
	c.HostConfig.AutoRemove = true
	c.Config.Env = []string{"SECRET=x"}
}

func TestAWindowWithoutALengthIsRefusedByName(t *testing.T) {
	for _, window := range []string{
		flagBaselineFor, flagFaultFor, flagRecoverFor, flagSampleEvery,
	} {
		for _, length := range []string{"0s", "-5s"} {
			t.Run(window+"="+length, func(t *testing.T) {
				daemon := &dockertest.Daemon{}
				onDaemon(t, daemon)

				_, err := khaos(
					t, "run", experiment.NameDependencyOutage,
					"--"+window+"="+length,
				)
				if err == nil || !strings.Contains(
					err.Error(), "--"+window+" "+length,
				) {
					t.Errorf("err = %v, want the window refused", err)
				}
				if calls := daemon.Calls(""); len(calls) != 0 {
					t.Errorf("khaos went to the daemon with it: %v", calls)
				}
			})
		}
	}
}

func TestAFaultNoTargetCanBeGivenIsUnsupportedBeforeAnythingIsAsked(
	t *testing.T,
) {
	for _, name := range []string{
		experiment.NameDNSRefused, experiment.NameDNSTimeout,
	} {
		for gate, want := range map[string]int{
			FailOnAny:                  CodeUnsupported,
			string(OutcomeUnsupported): CodeUnsupported,
			string(OutcomeDefect):      CodeOK,
			FailOnNever:                CodeOK,
		} {
			t.Run(name+"/"+gate, func(t *testing.T) {
				daemon := &dockertest.Daemon{}
				onDaemon(t, daemon)

				said, err := khaos(t, "run", name, "--"+flagFailOn, gate)
				if got := ExitCode(err); got != want {
					t.Errorf("exit %d (%v), want %d", got, err, want)
				}
				if err != nil {
					said += err.Error()
				}
				if !strings.Contains(said, "embedded resolver") {
					t.Errorf("khaos does not say why:\n%s", said)
				}
				if calls := daemon.Calls(""); len(calls) != 0 {
					t.Errorf("khaos went to the daemon first: %v", calls)
				}
			})
		}
	}
}

func TestAnIssuerKhaosCannotServeIsRefusedBeforeAnythingIsMeasured(
	t *testing.T,
) {
	for issuer, says := range map[string]string{
		"https://host.docker.internal:45000/realms/dev": "HTTP",
		"http://host.docker.internal/realms/dev":        "port",
		"host.docker.internal:45000":                    "http://",
	} {
		for _, verb := range []string{"plan", "run"} {
			t.Run(issuer+"/"+verb, func(t *testing.T) {
				var asked atomic.Int64
				service := httptest.NewServer(http.HandlerFunc(
					func(http.ResponseWriter, *http.Request) {
						asked.Add(1)
					},
				))
				defer service.Close()

				daemon := &dockertest.Daemon{}
				daemon.Add(dockertest.Container(
					dockertest.ContainerID("a"), shopAPI,
				))
				onDaemon(t, daemon)

				said, err := khaos(t,
					verb, experiment.NameAlgNone,
					"--"+experiment.ParamTarget, shopAPI,
					"--"+experiment.ParamURL, service.URL,
					"--"+experiment.ParamIssuer, issuer,
				)

				if !errors.Is(err, ErrUnusableIssuer) ||
					!strings.Contains(err.Error(), says) {
					t.Errorf(
						"err = %v, want the issuer refused over its %s\n%s",
						err, says, said,
					)
				}
				if asked.Load() != 0 {
					t.Errorf(
						"khaos measured a baseline first, %d requests",
						asked.Load(),
					)
				}
			})
		}
	}
}

func TestATargetTheFaultCannotUseIsRefusedBeforeAnythingIsMeasured(
	t *testing.T,
) {
	secret := []string{"--secret-path", heldSecret}
	api := dockertest.ContainerID("a")

	for name, each := range map[string]struct {
		experiment string
		flags      []string
		containers []*container.InspectResponse
		says       string
	}{
		"a secret that a service without consent reads too": {
			experiment: experiment.NameSecretMissing, flags: secret,
			containers: []*container.InspectResponse{
				dockertest.Container(
					api, shopAPI, startedAs("10001"),
					readsSecrets("/run/secrets"),
				),
				dockertest.Container(
					dockertest.ContainerID("b"), shopDB, withoutConsent,
					readsSecrets("/run/secrets"),
				),
			},
			says: shopDB,
		},
		"an unreadable secret for a service that starts as root": {
			experiment: experiment.NameSecretUnreadable, flags: secret,
			containers: []*container.InspectResponse{dockertest.Container(
				api, shopAPI, startedAs(""), readsSecrets("/run/secrets"),
			)},
			says: dockerx.PredicateStartsAsRoot,
		},
		"a secret that is the mount point": {
			experiment: experiment.NameSecretEmpty, flags: secret,
			containers: []*container.InspectResponse{dockertest.Container(
				api, shopAPI, startedAs("10001"), readsSecrets(heldSecret),
			)},
			says: "mount point",
		},
		"a secret that is the mount point under another spelling": {
			experiment: experiment.NameSecretEmpty,
			flags:      []string{"--secret-path", "/run/../run/secrets//db_password"},
			containers: []*container.InspectResponse{dockertest.Container(
				api, shopAPI, startedAs("10001"), readsSecrets(heldSecret),
			)},
			says: "mount point",
		},
		"a replacement for a container the daemon would delete": {
			experiment: experiment.NameEnvUnset,
			flags:      []string{"--variable", "SECRET"},
			containers: []*container.InspectResponse{
				dockertest.Container(api, shopAPI, removedWhenStopped),
			},
			says: dockerx.PredicateAutoRemove,
		},
		"a restart of a container the daemon would delete": {
			experiment: experiment.NamePolicyStoreColdStart,
			flags: []string{
				"--proxy-listen", "127.0.0.1:0",
				"--proxy-upstream", "127.0.0.1:1",
				"--refused-from", "http://127.0.0.1:1/refused",
			},
			containers: []*container.InspectResponse{
				dockertest.Container(api, shopAPI, removedWhenStopped),
			},
			says: dockerx.PredicateAutoRemove,
		},
	} {
		for _, verb := range []string{"plan", "run"} {
			t.Run(name+"/"+verb, func(t *testing.T) {
				var asked atomic.Int64
				service := httptest.NewServer(http.HandlerFunc(
					func(http.ResponseWriter, *http.Request) {
						asked.Add(1)
					},
				))
				defer service.Close()

				daemon := &dockertest.Daemon{}
				daemon.Add(each.containers...)
				daemon.Stat(
					heldSecret, container.PathStat{Size: 28, Mode: 0o444},
				)
				log := onDaemon(t, daemon)

				said, err := khaos(t, append([]string{
					verb, each.experiment, "--target", shopAPI,
					"--url", service.URL, "--token", "a-token",
				}, each.flags...)...)

				if err == nil {
					t.Fatalf("khaos accepted it:\n%s", said)
				}
				refusal := err.Error()
				var typed *dockerx.Refusal
				if errors.As(err, &typed) {
					refusal += typed.Predicate
				}
				if !strings.Contains(refusal, each.says) {
					t.Errorf("the refusal does not say %q: %v", each.says, err)
				}
				if asked.Load() != 0 {
					t.Errorf(
						"khaos measured a baseline first, %d requests",
						asked.Load(),
					)
				}
				if records, err := journal.Replay(
					log.Path(),
				); err != nil || len(records) != 0 {
					t.Errorf("something was journaled: %v %v", records, err)
				}
			})
		}
	}
}
