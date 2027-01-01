#!/bin/bash
# ©AngelaMos | 2026
# start_backends.sh
#
# Test the example launcher without touching running servers or binding fixed ports.
# The first server starts, the second exits, and a log from a previous run still
# claims the second was ready. The launcher must fail and stop the first server.

set -eu
cd "$(dirname "$0")/.."
TMPDIR=$(mktemp -d)
export TMPDIR
trap 'rm -rf "$TMPDIR"' EXIT

pkill() { :; }
python3() {
    if [[ $3 == 8001 ]]; then
        exit 1
    fi
    echo "$BASHPID" > "$TMPDIR/pid-$3"
    echo "Test backend running on http://localhost:$3"
    exec sleep 10
}
export -f pkill python3

echo "Test backend running on http://localhost:8001" > "$TMPDIR/backend-8001.log"
if bash examples/start_backends.sh > "$TMPDIR/out" 2>&1; then
    echo "The launcher reported success after a server failed" >&2
    exit 1
fi
grep -q '8001' "$TMPDIR/out"
first=$(cat "$TMPDIR/pid-8000")
if kill -0 "$first" 2>/dev/null; then
    echo "The first server is still running" >&2
    exit 1
fi
