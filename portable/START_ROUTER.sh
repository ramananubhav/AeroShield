#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/../aero-shield"
source .venv/bin/activate
python scripts/mavlink_router.py
