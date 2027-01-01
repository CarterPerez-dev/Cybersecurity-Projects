#!/bin/bash
# ©AngelaMos | 2026
# start_backends.sh
#
# Start multiple test backends for load balancing testing
#
# Stops the backends of an earlier run and starts three new ones in the background, on
# ports 8000, 8001 and 8002. Wait for each server to bind before reporting success.
# A failed start stops the others. On success they run until `just kill-backends`.
# Each has a log of its own under TMPDIR, which defaults to /tmp.
#
# Connects to:
#   test_backend_multi.py - the server behind each port
#   config-loadbalancing.yaml - shares the requests among the three
#   justfile - `just backends` runs this script

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

pkill -f "test_backend_multi.py" || true

log_dir=${TMPDIR:-/tmp}
pids=()

stop_started() {
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait
}

trap stop_started EXIT
echo "Starting 3 test backends..."

for port in 8000 8001 8002; do
    log="$log_dir/backend-$port.log"
    : > "$log" || exit 1
    python3 -u "$SCRIPT_DIR/test_backend_multi.py" "$port" >> "$log" 2>&1 &
    pid=$!
    pids+=("$pid")

    for ((attempt = 0; attempt < 100; attempt++)); do
        kill -0 "$pid" 2>/dev/null || break
        if grep -qF "Test backend running on http://localhost:$port" "$log"; then
            echo "Backend ${#pids[@]} started on port $port (PID: $pid)"
            continue 2
        fi
        sleep 0.05
    done
    echo "Backend on port $port failed to start. See $log" >&2
    exit 1
done

trap - EXIT
echo ""
echo "All backends started! Logs in $log_dir/backend-*.log"
echo "Test health checks:"
echo "  curl http://localhost:8000/health"
echo "  curl http://localhost:8001/health"
echo "  curl http://localhost:8002/health"
