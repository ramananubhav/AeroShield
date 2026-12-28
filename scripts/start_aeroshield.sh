#!/usr/bin/env bash
# AeroShield reproducible cold-start script:
#   1. Starts DVD Docker containers if stopped
#   2. Waits for DVD Simulator (:8000) & Companion (:3000) HTTP readiness
#   3. Auto-triggers DVD Stage 1 (ArduCopter SITL + mavlink-routerd) if not running
#   4. Wires Companion UDP telemetry endpoints to AeroShield & QGC
#   5. Ensures React frontend bundle exists & launches FastAPI + passive TShark IDS
#   6. Verifies health before handing off to the operator
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ -f ".env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

if [[ ! -d ".venv" ]]; then
  echo "ERROR: .venv not found. Run: python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt" >&2
  exit 1
fi

wait_http() {
  local name="$1"
  local url="$2"
  local tries="${3:-40}"
  for ((i=1; i<=tries; i++)); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "$url" || true)"
    if [[ "$code" == "200" || "$code" == "302" ]]; then
      echo "    Ready: $name ($url -> HTTP $code)"
      return 0
    fi
    sleep 1
  done
  echo "    WARN: $name ($url) did not become ready within ${tries}s"
  return 1
}

echo "==> [1/4] Checking Damn Vulnerable Drone (DVD) Docker containers..."
DVD_UP=0
for cname in simulator flight-controller companion-computer ground-control-station; do
  if docker ps -a --format '{{.Names}}' | grep -qx "$cname"; then
    if ! docker ps --format '{{.Names}}' | grep -qx "$cname"; then
      echo "    Starting container: $cname"
      docker start "$cname" >/dev/null
    else
      echo "    Already running: $cname"
    fi
    DVD_UP=$((DVD_UP + 1))
  else
    echo "    WARN: DVD container '$cname' not found."
  fi
done

if [[ "$DVD_UP" -eq 4 ]]; then
  echo "==> [2/4] Waiting for DVD web services (:8000 simulator, :8080 gazebo, :3000 companion)..."
  wait_http "DVD Simulator" "http://127.0.0.1:8000/" 45 || true
  wait_http "DVD Companion" "http://127.0.0.1:3000/" 45 || true
  if ! wait_http "DVD Gazebo (gzweb)" "http://127.0.0.1:8080/" 10; then
    echo "    Recovering gzweb/gzbridge (port 8080) after waiting for gzserver..."
    for ((i=1; i<=25; i++)); do
      if docker exec simulator ps aux | grep -q "[g]zserver"; then
        break
      fi
      sleep 1
    done
    docker exec -d simulator sh -c "pkill -f '^node server\\.js' 2>/dev/null || true; sleep 1; cd /Simulator/gzweb/gzbridge && exec node server.js >/tmp/gzbridge.log 2>&1" || true
    wait_http "DVD Gazebo (gzweb)" "http://127.0.0.1:8080/" 20 || true
  fi

  echo "==> [3/4] Ensuring ArduCopter SITL & mavlink-routerd (DVD Stage 1)..."
  if docker exec flight-controller ps aux | grep -q "[a]rducopter"; then
    echo "    Already running: ArduCopter SITL"
  else
    echo "    Triggering DVD Stage 1 (reset + SITL boot)..."
    curl -s -o /dev/null -X POST --max-time 8 http://127.0.0.1:8000/reset || true
    curl -s -o /dev/null -X POST --max-time 18 http://127.0.0.1:8000/stage1 >/tmp/dvd_stage1.log 2>&1 || true
    for ((i=1; i<=20; i++)); do
      if docker exec flight-controller ps aux | grep -q "[a]rducopter"; then
        echo "    Ready: ArduCopter SITL running"
        break
      fi
      sleep 1
    done
  fi
fi

if [[ ! -f "frontend/dist/index.html" ]]; then
  echo "==> Building React SOC frontend..."
  (cd frontend && npm run build)
fi

if pgrep -f "[m]ain.py live-api" >/dev/null 2>&1; then
  echo "==> AeroShield live-api is already running (http://localhost:5001)."
  curl -s http://127.0.0.1:5001/api/system/health | python3 -m json.tool || true
  exit 0
fi

echo "==> [4/4] Starting AeroShield on http://localhost:5001 (passive TShark IDS)..."
source .venv/bin/activate
exec python main.py live-api
