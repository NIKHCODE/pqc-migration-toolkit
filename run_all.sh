#!/bin/bash
# Runs every profile in sequence. Usage: ./run_all.sh [iterations]
ITER=${1:-200}
for p in baseline broadband good4g congested4g rural3g smallmtu; do
  echo "=== $p ==="
  PROFILE=$p ITERATIONS=$ITER docker compose up --build --abort-on-container-exit --exit-code-from client
  docker compose down
done
python3 bench/analyze.py
