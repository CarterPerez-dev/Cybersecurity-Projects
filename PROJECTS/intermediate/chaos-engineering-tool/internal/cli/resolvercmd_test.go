// ©AngelaMos | 2026
// resolvercmd_test.go

package cli

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
	"github.com/CarterPerez-dev/khaos/internal/dockertest"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/experiment"
)

const (
	shopName    = "api.internal"
	shopAddress = "172.22.0.9"
)

func resolvingOn(network string) []string {
	return []string{
		"run", experiment.NameDNSNXDomain,
		"--" + experiment.ParamTarget, shopAPI,
		"--" + experiment.ParamURL, "http://127.0.0.1:1",
		"--" + experiment.ParamToken, "good",
		"--" + experiment.ParamDNSHost, shopName,
		"--" + experiment.ParamResolverNetwork, network,
	}
}

// Docker answers names for containers only on a network somebody created. A
// resolver on any other one answers its own zone and nothing else.
func TestNoResolverIsStartedOrOfferedWhereDockerAnswersNoNames(t *testing.T) {
	for _, network := range []string{"bridge", "host", "none"} {
		for name, args := range map[string][]string{
			"starting one": {
				"resolver", "up", "--" + FlagNetwork, network,
				"--" + FlagZone, shopName + "=" + shopAddress,
			},
			"running an experiment": resolvingOn(network),
		} {
			t.Run(network+"/"+name, func(t *testing.T) {
				daemon := &dockertest.Daemon{}
				daemon.Add(dockertest.Container(
					dockertest.ContainerID("a"), shopAPI,
				))
				onDaemon(t, daemon)

				said, err := khaos(t, args...)

				if !errors.Is(err, dockerx.ErrNoEmbeddedDNS) {
					t.Fatalf(
						"err = %v, want the network refused\n%s", err, said,
					)
				}
				if !strings.Contains(err.Error(), "docker network create") ||
					strings.Contains(err.Error(), "khaos resolver up") {
					t.Errorf("%q does not say what to do instead", err)
				}
				if created := daemon.Calls("/create"); len(created) != 0 {
					t.Errorf("khaos created %v", created)
				}
			})
		}
	}
}

func TestTheAdviceToStartAResolverIsACommandKhaosTakes(t *testing.T) {
	daemon := &dockertest.Daemon{}
	daemon.Add(dockertest.Container(dockertest.ContainerID("a"), shopAPI))
	onDaemon(t, daemon)

	_, err := khaos(t, resolvingOn(dockertest.Network)...)
	if !errors.Is(err, dockerx.ErrResolverNotFound) {
		t.Fatalf("err = %v, want a missing resolver", err)
	}

	printed := regexp.MustCompile("`khaos (resolver up [^`]*)`").
		FindStringSubmatch(err.Error())
	if printed == nil {
		t.Fatalf("%q prints no command", err)
	}
	command := strings.Fields(regexp.MustCompile("<[^>]*>").
		ReplaceAllString(printed[1], shopAddress))
	if !slices.Contains(command, shopName+"="+shopAddress) {
		t.Errorf("%q does not name the dependency", printed[0])
	}

	before := len(daemon.Calls(""))
	if _, err := khaos(t, command...); len(daemon.Calls("")) == before {
		t.Fatalf("khaos refuses %v without asking the daemon: %v", command, err)
	}
}

// The container that serves the zone checks it as well, and all an operator
// sees of a refusal in there is a resolver that never becomes ready.
func TestAZoneNoResolverCanServeIsRefusedBeforeAContainerIsStarted(
	t *testing.T,
) {
	for name, each := range map[string]struct {
		args []string
		want error
	}{
		"an IPv6 address": {
			args: []string{"--zone", "api.internal=fd00::5"},
			want: dnsrv.ErrZoneAddress,
		},
		"an IPv6 address among others": {
			args: []string{
				"--zone", "api.internal=10.0.0.5",
				"--zone", "db.internal=fd00::5",
			},
			want: dnsrv.ErrZoneAddress,
		},
		"a control name that is not in it": {
			args: []string{
				"--zone", "api.internal=10.0.0.5",
				"--control", "elsewhere.internal",
			},
			want: dnsrv.ErrNoControl,
		},
	} {
		t.Run(name, func(t *testing.T) {
			daemon := &dockertest.Daemon{}
			onDaemon(t, daemon)

			_, err := khaos(t, append(
				[]string{
					"resolver", "up", "--" + FlagNetwork, dockertest.Network,
				},
				each.args...,
			)...)
			if !errors.Is(err, each.want) {
				t.Errorf("err = %v, want %v", err, each.want)
			}
			if calls := daemon.Calls(""); len(calls) != 0 {
				t.Errorf("khaos went to the daemon with it: %v", calls)
			}
		})
	}
}
