#!/usr/bin/env bash
# ©AngelaMos | 2026
# colors.sh

set -euo pipefail

BIN="${BIN:-./khaos}"
ART="${ART:-internal/banner/khaos.ascii}"

# What the caller exports must not decide the result.
unset NO_COLOR CLICOLOR CLICOLOR_FORCE COLORTERM

# khaos prints no color into a pipe on its own, so a check of what takes the
# color out has to ask for it first.
FORCED="CLICOLOR_FORCE=1 TERM=xterm-256color"

failures=0

escapes() {
    eval "$1" | grep -c $'\x1b' || true
}

check_bare() {
    local label="$1" command="$2" count
    count="$(escapes "$command")"

    if [[ "$count" -ne 0 ]]; then
        echo "FAIL ${label}: ${count} line(s) with an escape sequence, want 0"
        failures=$((failures + 1))
        return
    fi

    echo "ok   ${label}"
}

if [[ "$(escapes "$FORCED $BIN banner")" -eq 0 ]]; then
    echo "FAIL forced color: no escape sequence, so the checks below prove nothing"
    failures=$((failures + 1))
else
    echo "ok   forced color"
fi

check_bare "clean env, piped"      "env -i PATH=\$PATH $BIN banner"
check_bare "NO_COLOR=1"            "NO_COLOR=1 $BIN banner"
check_bare "NO_COLOR + FORCE"      "NO_COLOR=1 $FORCED $BIN banner"
check_bare "--no-color"            "$FORCED $BIN banner --no-color"
check_bare "--no-color=true"       "$FORCED $BIN banner --no-color=true"
check_bare "--no-color=1"          "$FORCED $BIN banner --no-color=1"
check_bare "--no-color=T"          "$FORCED $BIN banner --no-color=T"
check_bare "TERM=dumb"             "env -i PATH=\$PATH TERM=dumb $BIN banner"

expected="$(grep -o $'█' "$ART" | wc -l)"
rendered="$($BIN banner --no-color | grep -o $'█' | wc -l)"

if [[ "$rendered" -ne "$expected" ]]; then
    echo "FAIL glyph survival: rendered ${rendered} full blocks, the asset has ${expected}"
    failures=$((failures + 1))
else
    echo "ok   glyph survival (${expected} full blocks, derived from the asset)"
fi

if [[ $failures -ne 0 ]]; then
    echo "${failures} color assertion(s) failed"
    exit 1
fi

echo "colors: all assertions passed"
