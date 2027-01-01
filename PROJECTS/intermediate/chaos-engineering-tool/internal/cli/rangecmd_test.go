/*
©AngelaMos | 2026
rangecmd_test.go

Tests for `khaos range up`, with a docker command that fails every start

failingToStart puts a script named docker on PATH. It writes down each start
and answers with an error. The errors are those of dockerd 28.5, word for word:
"Address already in use" with a capital A is about the address of a container,
and other host ports would not help.

Tests:
  TestTheRangePicksOtherPortsOnlyWhenOneWasTaken - never if --port names one
  TestTheRangeStartsOnlyWithACacheLifetimeItCanKeep - not 0s, not a bare 30
  TestTheRangeSaysHowLongItsDecisionsAreCached - in the summary of range up

Connects to:
  rangecmd.go - the code under test
  rangelab.go - PortTaken() looks for these errors
  recovery_test.go - has onDaemon() and khaos()
*/

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/dockertest"
	"github.com/CarterPerez-dev/khaos/internal/rangelab"
)

const anyOtherFailure = "no space left on device"

func failingToStart(t *testing.T, reason string) func() []string {
	t.Helper()

	bin := t.TempDir()
	attempts := filepath.Join(bin, "attempts")
	script := `#!/bin/sh
case " $* " in *" up "*) ;; *) exit 0 ;; esac
if [ -e "` + attempts + `" ]; then reason="` + anyOtherFailure + `"
else reason="` + reason + `"; fi
echo "$` + rangelab.EnvCacheTTL + `" >>"` + attempts + `"
echo "Error response from daemon: $reason" >&2
exit 1
`
	if err := os.WriteFile(
		filepath.Join(bin, "docker"), []byte(script), 0o755,
	); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	return func() []string {
		made, _ := os.ReadFile(attempts)
		return strings.Fields(string(made))
	}
}

func TestTheRangePicksOtherPortsOnlyWhenOneWasTaken(t *testing.T) {
	const taken = "driver failed programming external connectivity on endpoint khaos-range-gateway (4c1f): failed to bind host port for 127.0.0.1:41234:172.29.0.3:8080/tcp: address already in use"

	for name, each := range map[string]struct {
		reason string
		args   []string
		want   int
	}{
		"by another container": {
			reason: "driver failed programming external connectivity on endpoint khaos-range-gateway (4c1f): Bind for 127.0.0.1:41234 failed: port is already allocated",
			want:   2,
		},
		"by a process of the host": {reason: taken, want: 2},
		"between the bind and the listen": {
			reason: "failed to listen on TCP socket: address already in use",
			want:   2,
		},
		"and the operator asked for it": {
			reason: taken, args: []string{"--" + flagPort, "41234"}, want: 1,
		},
		"but it is an address": {reason: "Address already in use", want: 1},
		"but it is the disk":   {reason: anyOtherFailure, want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			onDaemon(t, &dockertest.Daemon{})
			attempts := failingToStart(t, each.reason)

			said, err := khaos(t, append(
				[]string{"range", "up", "--" + flagQuiet}, each.args...,
			)...)
			if err == nil {
				t.Fatalf("a range that cannot start is reported up:\n%s", said)
			}
			if got := len(attempts()); got != each.want {
				t.Fatalf(
					"khaos tried %d time(s), want %d: %v", got, each.want, err,
				)
			}
		})
	}
}

func TestTheRangeStartsOnlyWithACacheLifetimeItCanKeep(t *testing.T) {
	for given, runs := range map[string][]string{
		"30s": {"30s"}, "1m": {"1m0s"},
		"30": nil, "soon": nil, "0s": nil, "-5s": nil,
	} {
		t.Run(given, func(t *testing.T) {
			onDaemon(t, &dockertest.Daemon{})
			attempts := failingToStart(t, anyOtherFailure)

			_, err := khaos(
				t, "range", "up", "--"+flagQuiet, "--"+flagCacheTTL+"="+given,
			)
			if got := attempts(); !slices.Equal(got, runs) {
				t.Errorf("the range was started with %q, want %q", got, runs)
			}
			if runs == nil && (err == nil ||
				!strings.Contains(err.Error(), "--"+flagCacheTTL)) {
				t.Errorf("err = %v, want the flag refused by name", err)
			}
		})
	}
}

func TestTheRangeSaysHowLongItsDecisionsAreCached(t *testing.T) {
	var said strings.Builder
	sayRangeIsUp(&said, rangelab.FailModeOpen, 30*time.Second, 41234, false)
	if !strings.Contains(said.String(), "30s") {
		t.Fatalf("the summary leaves it out:\n%s", said.String())
	}
}
