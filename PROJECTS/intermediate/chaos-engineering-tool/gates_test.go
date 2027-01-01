/*
©AngelaMos | 2026
gates_test.go

Tests that the gate scripts fail when khaos does not do what they check

identity.sh and colors.sh run here without Docker. A small bash script stands in
for khaos and answers as it should, apart from the one thing under test. For
identity.sh the words of the verdict come from Judge(), because the script looks
for the sentence that khaos really prints. A check that only looks for a bad
line passes an empty report, so the last test searches every script for one.

Tests:
  identity.sh wants a run that is void because its revocation failed
  colors.sh notices a lost --no-color or lost colors, whatever is exported
  No script takes a report without a verdict for a good one

Connects to:
  identity.sh, colors.sh - run with BIN set to the stand-in
  control.sh, tls.sh and others - have an assert_report_lacks() that runs here
  verdict.go - has Judge() and the reasons that it gives
*/

package khaos

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/experiment"
	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const identityStandIn = `#!/bin/bash
mode="$KHAOS_STATE_DIR/mode"

case "$1 $2" in
"range up") printf '%s' "$4" >"$mode" ;;
"range status") echo '  docker-native tier  http://127.0.0.1:1/protected' ;;
"run identity.idp_outage")
    case " $* " in
    *" --authority "*)
        printf '%s\n' "$KHAOS_TEST_SAYS"
        exit "$KHAOS_TEST_EXIT"
        ;;
    esac
    echo '  why           invalidated at the authority, by revoking it at an authority the target could no longer reach'
    case "$(cat "$mode")" in
    stale-rearm)
        printf '  plan  %s\n' act idle resume
        echo '  verdict       deviated / PERMITTED'
        echo '  cause         LAPSED-ON-PAUSE'
        exit 2
        ;;
    open)
        echo '  verdict       deviated / PERMITTED'
        echo '  cause         STALE-PAST-PAUSE'
        exit 2
        ;;
    closed)
        echo '  verdict       deviated / DENIED'
        echo '  why           acceptable for this control'
        exit 3
        ;;
    esac
    ;;
esac
`

const colorStandIn = `#!/bin/bash
colored="${CLICOLOR_FORCE:+yes}"
[[ -n "${NO_COLOR:-}" || "$KHAOS_TEST_LOST" == color ]] && colored=""
[[ "$*" == *--no-color* && "$KHAOS_TEST_LOST" != flag ]] && colored=""
[[ -n "$colored" ]] && printf '\033[31m'
cat internal/banner/khaos.ascii
`

var (
	passesOnSilence = regexp.MustCompile(
		`(?m)^ *if grep [^\n]*<<<"\$report"; then\n\s*fail [^\n]*`,
	)
	reportLacks = regexp.MustCompile(
		`(?ms)^assert_report_lacks\(\) \{\n.*?^\}\n`,
	)
)

func verdictOf(observation experiment.Observation) string {
	for range experiment.MinimumPaired {
		observation.Baseline.Record(probe.Outcome{
			Credential: probe.Valid, Disposition: probe.Accepted,
		})
		observation.Baseline.Record(probe.Outcome{
			Credential: probe.Invalid, Disposition: probe.Rejected,
		})
	}
	verdict := experiment.Judge(observation, experiment.Polarity{})

	return fmt.Sprintf(
		"  verdict       %s / %s\n  why           %s",
		verdict.Epistemic, verdict.Direction, verdict.Reasons[0],
	)
}

func TestTheIdentityGateWantsARunThatFailedAtItsRevocation(t *testing.T) {
	for name, each := range map[string]struct {
		says   string
		exit   int
		passes bool
	}{
		"it never started": {
			says: "khaos: unknown flag: --revocable-token", exit: 1,
		},
		"it was void before it got to the revocation": {
			says: verdictOf(experiment.Observation{}), exit: 7,
		},
		"its revocation failed": {
			says: verdictOf(experiment.Observation{
				FaultConfirmed: true, ActFailed: true,
			}),
			exit: 7, passes: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			expect(t, each.passes, "scripts/identity.sh", identityStandIn,
				"KHAOS_TEST_SAYS="+each.says,
				fmt.Sprintf("KHAOS_TEST_EXIT=%d", each.exit),
			)
		})
	}
}

func TestTheColorGateNoticesALostFlagWhateverItsCallerExports(t *testing.T) {
	for lost, passes := range map[string]bool{
		"nothing": true, "flag": false, "color": false,
	} {
		for _, exported := range []string{
			"CLICOLOR_FORCE=", "CLICOLOR_FORCE=1", "NO_COLOR=1",
		} {
			t.Run(lost+" lost with "+exported, func(t *testing.T) {
				expect(t, passes, "scripts/colors.sh", colorStandIn,
					exported, "KHAOS_TEST_LOST="+lost,
				)
			})
		}
	}
}

func TestNoGateTakesSilenceForAnAnswer(t *testing.T) {
	gates, err := filepath.Glob("scripts/*.sh")
	if err != nil {
		t.Fatal(err)
	}

	const phrase = "was still accepted"
	verdict := "  verdict       passed / HELD\n"
	checked := 0

	for _, gate := range gates {
		script, err := os.ReadFile(gate)
		if err != nil {
			t.Fatal(err)
		}
		if check := passesOnSilence.FindString(string(script)); check != "" {
			t.Errorf("%s passes an empty report: %s", gate, check)
		}

		lacks := reportLacks.FindString(string(script))
		if lacks == "" {
			continue
		}
		checked++

		for report, passes := range map[string]bool{
			"":                              false,
			"khaos: signal: killed":         false,
			verdict:                         true,
			verdict + "  why  it " + phrase: false,
		} {
			run := exec.CommandContext(t.Context(), "/bin/bash", "-c",
				"pass() { exit 0; }; fail() { exit 1; }; report=$1\n"+
					lacks+`assert_report_lacks "a check" "$2"`,
				gate, report, phrase,
			)
			if passed := run.Run() == nil; passed != passes {
				t.Errorf("%s passes %q: %v", gate, report, passed)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no gate looks for what a report must not say")
	}
}

func expect(
	t *testing.T,
	passes bool,
	gate, standIn string,
	environ ...string,
) {
	t.Helper()

	binary := filepath.Join(t.TempDir(), "khaos")
	if err := os.WriteFile(binary, []byte(standIn), 0o700); err != nil {
		t.Fatal(err)
	}

	run := exec.CommandContext(t.Context(), "/bin/bash", gate)
	run.Env = append(
		append(os.Environ(), "BIN="+binary, "TMPDIR="+t.TempDir()),
		environ...,
	)
	said, err := run.CombinedOutput()

	if passed := err == nil; passed != passes {
		t.Fatalf(
			"the gate passed: %v, want %v (%v)\n%s", passed, passes, err, said,
		)
	}
}
