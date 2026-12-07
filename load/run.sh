#!/usr/bin/env bash
# Runs the k6 sign-in load test against the local Compose stack.
#   load/run.sh                         20 sign-ins/s for 5 minutes, 50 users
#   RATE=50 DURATION=10m load/run.sh    heavier run
#   RESULT_NAME=baseline load/run.sh    writes load/results/baseline.json
set -euo pipefail
cd "$(dirname "$0")/.."

# k6 sends every request from one address, so lift the per-client limits for the app only.
export LOAD_TEST_RATE_LIMIT=1000000
docker compose up -d --wait app caddy postgres >/dev/null
sleep 10  # let Caddy re-resolve the replicas

# --no-deps: otherwise Compose may recreate the app without the raised limits.
docker compose --profile load run --rm --no-deps k6
