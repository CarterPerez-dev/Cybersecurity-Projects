// ©AngelaMos | 2026
// rangecmd_test.go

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

// Only the first `compose up` fails for the given reason. A second one fails for
// a reason that no other port would cure, so it is always the last.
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

// The reasons are what dockerd 28.5 says, in its spelling: the capital A is a
// container address somebody has, and picking another port changes nothing.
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
