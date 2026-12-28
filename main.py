"""
AERO-SHIELD CLI Entry Point
Command-line interface for running the IDS.
"""

import sys
import time
import logging
import argparse
from pathlib import Path

from src.engine import IDSEngine
from src.config import config
from src.scenarios import ScenarioGenerator, ScenarioConfig, benchmark_scenarios
from src.benchmark import BenchmarkRunner

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    datefmt='%H:%M:%S',
)
logger = logging.getLogger("aero-shield")


def run_demo():
    """Run a demo with synthetic scenarios."""
    print("=" * 60)
    print("  AERO-SHIELD — Drone IDS Demo")
    print("  PUSHPAK Grand Challenge 2026")
    print("=" * 60)
    print()
    
    # Initialize IDS
    ids = IDSEngine()
    
    # Set up alert callback
    def on_alert(alert):
        print(f"\n  🔴 ALERT [{alert.severity}] {alert.title}")
        print(f"     {alert.description}")
        print(f"     Confidence: {alert.confidence:.0%}")
        print(f"     Indicators: {', '.join(alert.indicators[:3])}")
        print()
    
    ids.on_alert = on_alert
    
    # Create scenario generator
    scenario = ScenarioGenerator()
    
    # Run normal flight
    print("  [1] Running normal flight (5 seconds)...")
    normal_events = list(scenario.generate_normal_flight(duration=5.0))
    for event in normal_events:
        ids.process_event(event)
    
    status = ids.get_status()
    print(f"      Events: {status['event_count']}, Alerts: {status['alert_count']}")
    print(f"      Risk: {status['current_risk']:.1f} ({status['risk_level']})")
    print()
    
    # Reset for next scenario
    ids.reset()
    
    # Run GPS spoofing attack
    print("  [2] Running GPS spoofing attack (10 seconds)...")
    ids.reset()
    spoof_events = list(scenario.generate_gps_spoofing_abrupt(
        duration=10.0, attack_start=3.0, attack_duration=3.0, position_jump=200.0
    ))
    for event in spoof_events:
        ids.process_event(event)
    
    status = ids.get_status()
    print(f"      Events: {status['event_count']}, Alerts: {status['alert_count']}")
    print(f"      Risk: {status['current_risk']:.1f} ({status['risk_level']})")
    print()
    
    # Reset for next scenario
    ids.reset()
    
    # Run command injection attack
    print("  [3] Running command injection attack (10 seconds)...")
    ids.reset()
    cmd_events = list(scenario.generate_command_injection_mode(
        duration=10.0, attack_start=3.0
    ))
    for event in cmd_events:
        ids.process_event(event)
    
    status = ids.get_status()
    print(f"      Events: {status['event_count']}, Alerts: {status['alert_count']}")
    print(f"      Risk: {status['current_risk']:.1f} ({status['risk_level']})")
    print()
    
    # Reset for next scenario
    ids.reset()
    
    # Run MAVLink anomaly
    print("  [4] Running MAVLink anomaly (10 seconds)...")
    ids.reset()
    mavlink_events = list(scenario.generate_mavlink_anomaly(
        duration=10.0, attack_start=3.0, attack_duration=3.0
    ))
    for event in mavlink_events:
        ids.process_event(event)
    
    status = ids.get_status()
    print(f"      Events: {status['event_count']}, Alerts: {status['alert_count']}")
    print(f"      Risk: {status['current_risk']:.1f} ({status['risk_level']})")
    print()
    
    # Final summary
    print("=" * 60)
    print("  Demo Complete")
    print("=" * 60)


def run_benchmark():
    """Run benchmark scenarios."""
    print("=" * 60)
    print("  AERO-SHIELD — Benchmark")
    print("=" * 60)
    print()

    # Initialize IDS (throttling disabled for event-level benchmark processing)
    ids = IDSEngine()
    ids.throttle_disabled = True
    benchmark = BenchmarkRunner()

    scenarios = benchmark_scenarios()

    # Run benchmarks
    for scenario_config, event_gen_factory in scenarios:
        logger.info(f"Running scenario: {scenario_config.scenario_id}")

        # Reset IDS for each scenario
        ids.reset()
        benchmark.run_scenario(scenario_config, event_gen_factory, ids.process_event)

    # Generate report
    report = benchmark.generate_report()
    print(report)


def run_live(connection_string: str = None):
    """Run IDS with live MAVLink connection."""
    from src.ingestion.mavlink_listener import MAVLinkListener
    
    print("=" * 60)
    print("  AERO-SHIELD — Live Mode")
    print("=" * 60)
    print()
    
    # Initialize IDS
    ids = IDSEngine()
    
    # Set up alert callback
    def on_alert(alert):
        print(f"\n  🔴 ALERT [{alert.severity}] {alert.title}")
        print(f"     {alert.description}")
        print(f"     Confidence: {alert.confidence:.0%}")
        print()
    
    ids.on_alert = on_alert
    
    # Connect to MAVLink
    conn = connection_string or config.ingestion.get("mavlink", {}).get("connection", "udp:127.0.0.1:14550")
    listener = MAVLinkListener(connection_string=conn)
    
    print(f"  Connecting to: {conn}")
    if not listener.start():
        print("  ERROR: Could not start MAVLink listener")
        return
    
    print("  Waiting for heartbeat...")
    deadline = time.time() + 5.0
    while time.time() < deadline:
        stats = listener.get_stats()
        if stats["heartbeat_count"] > 0:
            break
        time.sleep(0.2)
    if listener.get_stats()["heartbeat_count"] == 0:
        print("  ERROR: No heartbeat received")
        listener.stop()
        return
    
    print("  Heartbeat received. Monitoring...")
    print("  Press Ctrl+C to stop")
    print()
    
    try:
        for event in listener.events():
            ids.process_event(event)
            status = ids.get_status()
            print(f"\r  Events: {status['event_count']}, Risk: {status['current_risk']:.1f} ({status['risk_level']})", end="")
    except KeyboardInterrupt:
        print("\n  Stopping...")
    finally:
        listener.stop()
        print("  Disconnected")


def run_replay(bin_path: str):
    """Replay an ArduPilot DataFlash .bin file through the IDS as live telemetry."""
    from src.ingestion import ArduPilotLogParser

    print("=" * 60)
    print("  AERO-SHIELD — Replay Mode")
    print("=" * 60)
    print(f"  File: {bin_path}")
    print()

    path = Path(bin_path)
    if not path.exists():
        print(f"  ERROR: File not found: {bin_path}")
        return

    print("  Parsing DataFlash log...")
    parsed = ArduPilotLogParser(flight_id=f"replay-{path.stem}").parse_file(str(path))
    events = parsed.events
    print(f"  Events parsed: {len(events)}")
    print(f"  Firmware: {parsed.parameters.get('FIRMWARE_VERSION', 'unknown')}")
    if parsed.start_time:
        print(f"  Start time: {parsed.start_time.isoformat()}")
    print()

    # Initialize IDS
    ids = IDSEngine()

    def on_alert(alert):
        print(f"\n  ALERT [{alert.severity}] {alert.title}")
        print(f"     {alert.description}")
        print(f"     Confidence: {alert.confidence:.0%}")
        print(f"     Rule: {alert.rule_id} | Detector: {alert.detector}")
        print(f"     Indicators: {', '.join(alert.indicators[:3])}")
        print()

    ids.on_alert = on_alert
    rules_hit = set()
    for alert_batch in ids.process_stream(iter(events)):
        for alert in alert_batch:
            rules_hit.add(alert.rule_id)

    status = ids.get_status()
    print("=" * 60)
    print("  Replay Complete")
    print("=" * 60)
    print(f"  Events: {status['event_count']}")
    print(f"  Alerts: {status['alert_count']}")
    print(f"  Rules fired: {', '.join(sorted(rules_hit)) if rules_hit else '(none)'}")
    print(f"  Risk:   {status['current_risk']:.1f} ({status['risk_level']})")


def run_live_api(connection_string: str = None):
    """Run the FastAPI server with live monitoring pre-configured."""
    import uvicorn
    from src.api.routes import set_service
    from src.core.ids_service import IDSService

    print("=" * 60)
    print("  AERO-SHIELD — Live API Server")
    print("=" * 60)
    print()

    # Initialize service
    service = IDSService()
    set_service(service)

    # Start live wire-level TShark capture against independent DVD (Docker bridge + UDP fallback)
    wire_res = service.wire_dvd_telemetry()
    print(f"  DVD feed wired: {wire_res.get('status')}")
    if connection_string and not str(connection_string).startswith("tshark:"):
        print(f"  Starting explicit MAVLink monitoring on: {connection_string}")
        result = service.start_monitoring(connection_string)
        print(f"  Status: {result['status']}")
        mp_res = service.start_mavproxy_tap(launch_container_mavproxy=False)
        print(f"  MAVProxy telemetry tap: {mp_res.get('listen_conn')} (running={mp_res.get('is_running')})")
    else:
        cap_res = service.start_tshark_capture(prefer_bridge=True)
        print(
            f"  TShark wire IDS capture: mode={cap_res.get('mode')} "
            f"bridge={cap_res.get('bridge_interface')} udp={cap_res.get('bound_udp_ports')}"
        )
    print()

    # Print wired DVD serving ports if configured
    dvd_ports = config.dvd.get("ports") or []
    if dvd_ports:
        print("  Damn Vulnerable Drone (DVD) serving ports:")
        for p in dvd_ports:
            print(f"    {p['proto']:<4} :{p['port']:<5}  {p['service']} ({p['target']})")
        print()

    # Start FastAPI
    print("  API endpoints:")
    print("    GET  /health")
    print("    GET  /api/ids/status")
    print("    GET  /api/ids/telemetry")
    print("    GET  /api/ids/events")
    print("    GET  /api/ids/alerts")
    print("    GET  /api/ids/risk_score/{drone_id}")
    print("    POST /api/ids/start")
    print("    POST /api/ids/stop")
    print()
    print("  Web UI:    http://localhost:5001")
    print("  API docs:  http://localhost:5001/docs")
    print()
    print("  Press Ctrl+C to stop")
    print()

    try:
        uvicorn.run("src.main:app", host="0.0.0.0", port=5001, reload=False)
    except KeyboardInterrupt:
        print("\n  Stopping...")
    finally:
        service.stop_mavproxy_tap()
        service.stop_monitoring()
        print("  Disconnected")


def main():
    """Main CLI entry point."""
    # Ensure UTF-8 output on Windows consoles (box-drawing/emoji)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="AERO-SHIELD Drone IDS")
    parser.add_argument("command", choices=["demo", "benchmark", "live", "replay", "status", "dashboard", "live-api"],
                        help="Command to run")
    parser.add_argument("--connection", "-c", type=str, default=None,
                        help="MAVLink connection string (for live mode)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Enable verbose logging")
    parser.add_argument("file", nargs="?", default=None,
                        help="DataFlash .bin file to replay")
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    if args.command == "demo":
        run_demo()
    elif args.command == "benchmark":
        run_benchmark()
    elif args.command == "live":
        run_live(args.connection)
    elif args.command == "replay":
        if not args.file:
            print("ERROR: replay requires a .bin file argument: main.py replay <file.bin>")
        else:
            run_replay(args.file)
    elif args.command == "status":
        print("AERO-SHIELD Status")
        print(f"  Version: {config.system_version}")
        print(f"  Drone ID: {config.drone_id}")
        print(f"  Detection levels: L0-L3 enabled")
        print(f"  Fusion engine: Active")
    elif args.command == "dashboard":
        import subprocess
        from pathlib import Path as _Path
        print("Launching AERO-SHIELD dashboard...")
        print("Close with Ctrl+C")
        print()
        subprocess.run(
            [sys.executable, "-m", "streamlit", "run",
             str(_Path(__file__).parent / "src" / "dashboard" / "app.py")],
            cwd=_Path(__file__).parent,
        )
    elif args.command == "live-api":
        run_live_api(args.connection)


if __name__ == "__main__":
    main()
