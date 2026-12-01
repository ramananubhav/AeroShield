#!/usr/bin/env bash
set -e

cd "$(dirname "$0")/../ardupilot"

# sim_vehicle.py needs the pinned pymavlink/waf tooling from the AERO-SHIELD
# virtualenv when it is present; fall back to the system interpreter otherwise.
if [ -f ../aero-shield/.venv/bin/activate ]; then
  # shellcheck disable=SC1091
  source ../aero-shield/.venv/bin/activate
  PY=python
else
  PY=python3
fi

# --no-mavproxy is required: the MAVProxy in this environment cannot hold a
# session with this SITL build. scripts/mavlink_router.py is the single MAVLink
# client and negotiates the telemetry streams for every consumer.
# NOTE: --out=udp:... is accepted by start_mavproxy() only, so with
# --no-mavproxy it never reaches ArduCopter; the router owns the fan-out.
# Extra arguments are passed through, e.g. START_SITL.sh -w for a clean
# parameter wipe (factory defaults) before a demo.
"$PY" Tools/autotest/sim_vehicle.py \
  -v ArduCopter \
  -L AERO_SHIELD \
  --speedup 1 \
  --no-mavproxy \
  "$@"
