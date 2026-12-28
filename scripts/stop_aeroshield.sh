#!/usr/bin/env bash
# AeroShield clean shutdown script.
# Pass --with-dvd to also stop the Damn Vulnerable Drone Docker containers.
set -euo pipefail

WITH_DVD=0
if [[ "${1:-}" == "--with-dvd" ]]; then
  WITH_DVD=1
fi

echo "==> Stopping AeroShield live-api..."
pkill -f "[m]ain.py live-api" 2>/dev/null || true

echo "==> Stopping ephemeral AeroShield tshark capture sidecar containers..."
for cid in $(docker ps --format '{{.Names}}' | grep '^aeroshield-tshark-cap-' || true); do
  docker rm -f "$cid" >/dev/null 2>&1 || true
done

if [[ "$WITH_DVD" -eq 1 ]]; then
  echo "==> Stopping DVD Docker containers..."
  docker stop ground-control-station companion-computer flight-controller simulator >/dev/null 2>&1 || true
fi

echo "==> Shutdown complete."
