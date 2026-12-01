# Windows Setup

## Mission Planner

Install Mission Planner on Windows.

Executable normally:

C:\Program Files (x86)\Mission Planner\MissionPlanner.exe

## Connection

Connection type:

UDP

Port:

14551

## Expected topology

WSL ArduCopter SITL (TCP 5760, serial0)
    |
    v
MAVLink Router (scripts/mavlink_router.py, WSL)
    |
    +<-> Windows Host UDP 14551  (bidirectional)
    |        |
    |        v
    |   Mission Planner
    |
    +--> AERO-SHIELD UDP 127.0.0.1:14552 inside WSL (downlink only, passive)

The router sends to the WSL default gateway (the Windows host address on the
WSL NAT network, e.g. 172.29.32.1). It is detected automatically; override with
AERO_GCS_HOST=<ip> if needed. Mission Planner replies to the address it hears
telemetry from, and the router forwards those replies (arm, mode, parameter
reads/writes) to the vehicle.

In Mission Planner: select UDP, click Connect, enter port 14551. Start the
WSL stack (SITL, router, IDS) first; if Mission Planner was connected before
the router started, disconnect and connect again so it downloads parameters.

## Windows Firewall

Mission Planner must be allowed to receive inbound UDP on the Public profile
(the WSL virtual adapter is Public). Mission Planner normally creates an
"Allow" rule on first launch. Check from PowerShell:

    Get-NetFirewallApplicationFilter -Program "C:\Program Files (x86)\Mission Planner\MissionPlanner.exe" | Get-NetFirewallRule | Select DisplayName,Enabled,Direction,Action,Profile

## WSL clock note

On some Hyper-V/WSL2 hosts the guest clock runs fast and is pulled back by host
time sync every ~30 s (seen on this machine: +4%, ~1.3 s step every ~32 s).
AERO-SHIELD's live listener uses a non-decreasing receive clock, so these steps
do not raise R010 alerts. SITL itself runs on the guest clock, so simulated
time may run slightly faster than wall time; this is harmless for the demo.

## Dashboard

Open:

http://localhost:8501

## API

Open:

http://localhost:5000

Swagger:

http://localhost:5000/docs
