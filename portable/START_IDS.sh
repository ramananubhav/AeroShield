#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/../aero-shield"
source .venv/bin/activate
python main.py live-api -c udp:127.0.0.1:14552
