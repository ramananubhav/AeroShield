# AeroShield End-to-End DVD Demonstration Runbook

All commands assume execution against the isolated local Damn Vulnerable Drone lab only.

## 1. Launch the Complete Platform

```bash
cd /workspaces/AeroShield
./scripts/start_aeroshield.sh
```

Open `http://localhost:5001`.

If ArduCopter SITL is not yet running after a fresh Docker start, open **Drone Simulator (8000)** (or trigger Stage 1 in DVD's simulator console at `http://127.0.0.1:8000`).

## 2. Verify Health & Connectivity

```bash
curl -s http://localhost:5001/api/system/health | python3 -m json.tool
```

Confirm:
- `api.ok: true`
- `database.ok: true`
- `capture.running: true` (`mode: "docker-bridge"`)
- `dvd.network_available: true` (`13/13` ports online when DVD is fully up)
- `uav_link.connected: true`

## 3. Run Live Vulnerability Assessment

In the UI, open **Vuln Assessment → Run DVD Scan** (or via CLI):

```bash
curl -s -X POST http://localhost:5001/api/assessment/scan \
  -H "Content-Type: application/json" \
  -H "X-Analyst: demo-analyst" \
  -d '{"probe_params": true}' | python3 -m json.tool
```

Expected live observations on default DVD:
- `CONFIRMED`: `VA-MAV-001` (unsigned/unencrypted MAVLink, CVSS `8.8`), `VA-COMP-002` (companion HTTP `:3000`, CVSS `8.1`), `VA-FC-006` (e.g. `FENCE_ENABLE=0`).
- `POTENTIAL`: `VA-SSH-003` (`:2223`), `VA-RTSP-004` (`:554`), `VA-API-009` (if running `AEROSHIELD_AUTH_MODE=optional`).
- `INFORMATIONAL`: `VA-SIM-005` (`:8000/:8080`), `VA-NET-008` (Docker bridge isolation).

## 4. Execute an Authorized DVD Test Scenario

In **Attack Simulator**, click **Run** on `dvd-rogue-node` (or run via API):

```bash
curl -s -X POST http://localhost:5001/api/ids/dvd/attack/dvd-rogue-node \
  -H "X-Analyst: demo-analyst" | python3 -m json.tool
```

Observe:
- Alert emitted in **Threat Detection** and **Telemetry Logs** with source IP (`10.13.0.3` / `10.13.0.4`).
- Auditable risk score updated at `GET /api/risk/explain` (burst-deduplicated).
- Evidence auto-recorded in **Digital Forensics**.

## 5. Investigate Incident & Link Evidence

1. Open **Incident Investigation**, select the incident (`INC-UAV-01-R004`).
2. Or via API:
   ```bash
   curl -s -X POST http://localhost:5001/api/incidents/INC-UAV-01-R004/link \
     -H "Content-Type: application/json" -d '{"finding_id":"VA-MAV-001"}'
   curl -s -X POST http://localhost:5001/api/forensics/snapshot \
     -H "Content-Type: application/json" \
     -d '{"summary":"Demo snapshot","incident_id":"INC-UAV-01-R004","finding_id":"VA-MAV-001"}'
   curl -s -X POST http://localhost:5001/api/incidents/INC-UAV-01-R004/transition \
     -H "Content-Type: application/json" \
     -d '{"status":"RESOLVED","note":"Verified in DVD lab","resolution_summary":"Authorized test complete"}'
   ```

## 6. Verify Forensic Integrity & Export

Open **Digital Forensics → Verify Integrity** (or CLI):

```bash
curl -s -X POST http://localhost:5001/api/forensics/verify | python3 -m json.tool
curl -s "http://localhost:5001/api/forensics/export?format=json" -o /tmp/aeroshield-bundle.json
```

Confirm `"verified": true` and `"issues": []`.

## 7. Optional: Mission Planning & DVD Autopilot Flight

Open **Mission Planner → DVD & Saved**:
- Click **Show Exact DVD** to view `waypoints_circle.txt` at literal DVD coordinates (`37.241861, -115.796917`).
- Click **Load at Drone** to recenter WP1 onto the Gazebo iris spawn (`~710 m NE`).
- Click **Pull DVD FC** to download the mission currently stored on ArduCopter.
- Click **Autopilot Fly** (`SysID 1 (Authorized)` for clean flight or `SysID 255 (GCS)` to also exercise IDS alerts).

## 8. Clean Shutdown

```bash
./scripts/stop_aeroshield.sh
# Add --with-dvd to stop DVD Docker containers as well
```
