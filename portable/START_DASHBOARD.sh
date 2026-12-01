#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/../aero-shield"
source .venv/bin/activate
python main.py dashboard
