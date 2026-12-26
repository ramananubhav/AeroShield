#!/usr/bin/env bash
set -e
BASE="$(cd "$(dirname "$0")/.." && pwd)"
if [ -f "$BASE/main.py" ]; then PROJECT="$BASE"; else PROJECT="$BASE/aero-shield"; fi
cd "$PROJECT"
source .venv/bin/activate
python main.py live-api -c udp:127.0.0.1:14552
