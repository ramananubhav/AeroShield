#!/usr/bin/env bash
set -e

BASE="$(cd "$(dirname "$0")/.." && pwd)"
if [ -f "$BASE/main.py" ]; then
    PROJECT="$BASE"
    ARDUPILOT_DIR="$(cd "$BASE/.." && pwd)/ardupilot"
else
    PROJECT="$BASE/aero-shield"
    ARDUPILOT_DIR="$BASE/ardupilot"
fi

echo "=============================================="
echo " AERO-SHIELD PORTABLE RESTORE"
echo "=============================================="

echo
echo "[1/5] Checking Python..."
python3 --version

echo
echo "[2/5] Creating virtual environment..."
cd "$PROJECT"

if [ ! -d ".venv" ]; then
    python3 -m venv .venv
fi

source .venv/bin/activate

echo
echo "[3/5] Installing Python dependencies..."
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

echo
echo "[4/5] Restoring ArduPilot location configuration..."

mkdir -p "$HOME/.config/ardupilot"

if [ -f "$BASE/environment/ardupilot-locations.txt" ]; then
    cp "$BASE/environment/ardupilot-locations.txt" \
       "$HOME/.config/ardupilot/locations.txt"
fi

echo
echo "[5/5] Restore complete."

echo
echo "Project:"
echo "$PROJECT"

echo
echo "Next:"
echo "  cd $PROJECT"
echo "  source .venv/bin/activate"
echo "  python -m pytest tests/ -q"

echo
echo "ArduPilot source:"
echo "$ARDUPILOT_DIR"
