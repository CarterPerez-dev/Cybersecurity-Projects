#!/bin/bash
# ©AngelaMos | 2026
# start_backends.sh
#
# Start multiple test backends for load balancing testing
#
# Stops the backends of an earlier run and starts three new ones in the background, on
# ports 8000, 8001 and 8002. Each has a log of its own, /tmp/backend-<port>.log. They
# keep running after the script has ended, until `just kill-backends` stops them.
#
# Connects to:
#   test_backend_multi.py - the server behind each port
#   config-loadbalancing.yaml - shares the requests among the three
#   justfile - `just backends` runs this script

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

pkill -f "test_backend_multi.py" || true

echo "Starting 3 test backends..."

python3 -u "$SCRIPT_DIR/test_backend_multi.py" 8000 > /tmp/backend-8000.log 2>&1 &
echo "Backend 1 started on port 8000 (PID: $!)"

python3 -u "$SCRIPT_DIR/test_backend_multi.py" 8001 > /tmp/backend-8001.log 2>&1 &
echo "Backend 2 started on port 8001 (PID: $!)"

python3 -u "$SCRIPT_DIR/test_backend_multi.py" 8002 > /tmp/backend-8002.log 2>&1 &
echo "Backend 3 started on port 8002 (PID: $!)"

echo ""
echo "All backends started! Logs in /tmp/backend-*.log"
echo "Test health checks:"
echo "  curl http://localhost:8000/health"
echo "  curl http://localhost:8001/health"
echo "  curl http://localhost:8002/health"
