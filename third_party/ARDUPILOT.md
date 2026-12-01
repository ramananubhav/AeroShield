# ArduPilot — external dependency (NOT vendored)

ArduPilot source (≈3 GB with build outputs) is intentionally **not** part of
this repository. It is an external dependency used only to run the
software-in-the-loop simulator.

## Validated pin

- ArduPilot commit `6784e2ff` — ArduCopter **V4.8.0-dev** SITL, quad `+`.
- Upstream: https://github.com/ArduPilot/ardupilot

## Exact SITL invocation (Stage-1)

```bash
Tools/autotest/sim_vehicle.py -v ArduCopter -L AERO_SHIELD --speedup 1 --no-mavproxy
```

`--no-mavproxy` is required in the validated setup:
`scripts/mavlink_router.py` is the single MAVLink client (TCP 5760) and
negotiates telemetry streams for every consumer. See
`portable/START_SITL.sh` and `docs/deployment/INSTALL.md`.

## Excluded outputs

ArduPilot `build/`, `logs/`, and `terrain/` outputs are never committed
(see `.gitignore`). A clean ArduPilot checkout plus the invocation above
reproduces the SITL side of Stage-1 validation.
