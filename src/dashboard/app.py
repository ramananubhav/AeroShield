r"""
AERO-SHIELD Streamlit Dashboard — Real-Time IDS Operator Console
===============================================================
Professional drone cybersecurity operations console.

Modes:
  - Live Operations: polls the FastAPI live-state endpoints
  - Replay / Demo:   synthetic scenario replay (ReplayController)
  - Benchmark:       benchmark results table

Run with:
    venv\Scripts\python.exe -m streamlit run src/dashboard/app.py
    # or: venv\Scripts\python.exe main.py dashboard
"""

from __future__ import annotations

import os
import time
import json
import threading
from pathlib import Path
from typing import Generator, List, Optional, Tuple
from datetime import datetime, timezone

import streamlit as st
import folium
from streamlit_folium import st_folium
import streamlit.components.v1 as components

from src.engine import IDSEngine
from src.scenarios import ScenarioGenerator, benchmark_scenarios
from src.models import UAVEvent

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BENCHMARK_FILE = Path("runs/benchmark/v3/BENCH-V3-FULL.jsonl")
BENCHMARK_FILE_LEGACY = Path("runs/benchmark/results.jsonl")

API_BASE = os.environ.get("AERO_API_BASE", "http://localhost:5001")
POLL_INTERVAL = 1.0  # seconds

RISK_COLORS = {
    "LOW": "#00ff88",
    "ELEVATED": "#f1c40f",
    "HIGH": "#ff9900",
    "CRITICAL": "#ff3333",
}

SEVERITY_COLORS = {
    "LOW": "#3498db",
    "MEDIUM": "#f1c40f",
    "HIGH": "#ff9900",
    "CRITICAL": "#ff3333",
}

# ---------------------------------------------------------------------------
# Dark theme CSS — matches reference HTML design
# ---------------------------------------------------------------------------

DARK_CSS = """
<style>
    /* =========================================================================
       HIDE STREAMLIT CHROME — removes white header, toolbar, menu, footer
       ========================================================================= */
    /* Hide the top header bar (white strip with hamburger menu, etc.) */
    header[data-testid="stHeader"] {
        display: none !important;
        height: 0 !important;
        visibility: hidden !important;
    }
    
    /* Hide the toolbar (Deploy, etc.) */
    div[data-testid="stToolbar"] {
        display: none !important;
    }
    
    /* Hide the main menu (☰) */
    #MainMenu {
        display: none !important;
        visibility: hidden !important;
    }
    
    /* Hide footer */
    footer {
        display: none !important;
        visibility: hidden !important;
    }
    
    /* Hide the status widget */
    div[data-testid="stStatusWidget"] {
        display: none !important;
    }
    
    /* Remove ALL top padding/margin from every level */
    .stApp > div:first-child,
    .stApp > div:first-child > div,
    .stApp > div:first-child > div > div {
        padding-top: 0 !important;
        margin-top: 0 !important;
    }
    /* Hide any remaining white bar */
    div[data-testid="stHeader"] > div {
        display: none !important;
    }
    
    .stApp > header {
        display: none !important;
    }
    
    /* Ensure the main content starts at the top and uses the full width
       (stMainBlockContainer is the Streamlit >= 1.4x name of the container) */
    .main .block-container,
    [data-testid="stMainBlockContainer"] {
        padding-top: 0.5rem !important;
        max-width: 100% !important;
        padding-left: 1rem !important;
        padding-right: 1rem !important;
    }
    
    /* =========================================================================
       GLOBAL DARK THEME
       ========================================================================= */
    .stApp {
        background-color: #0a0e14;
        color: #c9d1d9;
    }
    
    /* =========================================================================
       SIDEBAR — using stable data-testid selectors
       ========================================================================= */
    [data-testid="stSidebar"] {
        background-color: #0d1117;
        border-right: 1px solid #202b3d;
    }
    
    [data-testid="stSidebar"] * {
        color: #c9d1d9;
    }
    
    [data-testid="stSidebar"] .stRadio,
    [data-testid="stSidebar"] .stSelectbox,
    [data-testid="stSidebar"] .stMultiSelect {
        color: #c9d1d9;
    }
    
    [data-testid="stSidebar"] label {
        color: #c9d1d9 !important;
    }
    
    [data-testid="stSidebar"] [data-baseweb="select"] {
        background-color: #121822;
        border: 1px solid #202b3d;
    }
    
    [data-testid="stSidebar"] [data-baseweb="radio"] {
        color: #c9d1d9;
    }
    
    /* Sidebar expander for diagnostics */
    [data-testid="stSidebar"] .streamlit-expanderHeader {
        background-color: #121822 !important;
        color: #6e7681 !important;
        border: 1px solid #202b3d !important;
    }
    
    [data-testid="stSidebar"] .streamlit-expanderContent {
        background-color: #0d1117 !important;
        border: 1px solid #202b3d !important;
        border-top: none !important;
    }
    
    /* =========================================================================
       HEADERS
       ========================================================================= */
    h1, h2, h3, h4, h5, h6 {
        color: #c9d1d9 !important;
    }
    
    /* =========================================================================
       METRIC CARDS
       ========================================================================= */
    [data-testid="stMetric"] {
        background-color: #121822;
        border: 1px solid #202b3d;
        border-radius: 4px;
        padding: 12px;
    }
    
    [data-testid="stMetric"] label {
        color: #6e7681 !important;
        font-size: 11px !important;
        text-transform: uppercase;
        letter-spacing: 1px;
    }
    
    [data-testid="stMetric"] [data-testid="stMetricValue"] {
        color: #c9d1d9 !important;
        font-size: 24px !important;
        font-weight: 600;
    }
    
    [data-testid="stMetric"] [data-testid="stMetricDelta"] {
        font-size: 12px;
    }
    
    /* =========================================================================
       DATAFRAMES & TABLES
       ========================================================================= */
    .stDataFrame {
        background-color: #121822;
    }
    
    .stTable {
        background-color: #121822;
    }
    
    /* =========================================================================
       SELECTBOX, RADIO, ETC.
       ========================================================================= */
    .stSelectbox, .stRadio {
        color: #c9d1d9;
    }
    
    /* =========================================================================
       BUTTONS
       ========================================================================= */
    .stButton button {
        background-color: #121822;
        color: #c9d1d9;
        border: 1px solid #202b3d;
        border-radius: 4px;
    }
    
    .stButton button:hover {
        background-color: #202b3d;
        border-color: #00e6e6;
    }
    
    /* =========================================================================
       INFO BOXES
       ========================================================================= */
    .stInfo {
        background-color: #121822;
        border-left: 4px solid #00e6e6;
    }
    
    .stSuccess {
        background-color: #121822;
        border-left: 4px solid #00ff88.
    }
    
    .stWarning {
        background-color: #121822;
        border-left: 4px solid #f1c40f.
    }
    
    .stError {
        background-color: #121822;
        border-left: 4px solid #ff3333.
    }
    
    /* =========================================================================
       TEXT
       ========================================================================= */
    .stText, .stMarkdown {
        color: #c9d1d9;
    }
    
    /* =========================================================================
       EXPANDER
       ========================================================================= */
    .streamlit-expanderHeader {
        background-color: #121822;
        color: #c9d1d9.
    }
    
    /* Selected segment (view switch, map height): clearly filled */
    [data-testid="stButtonGroup"] button[aria-checked="true"] {
        background-color: #00e6e6 !important;
        border-color: #00e6e6 !important;
    }
    [data-testid="stButtonGroup"] button[aria-checked="true"] * {
        color: #0a0e14 !important;
        font-weight: 700 !important;
    }

    /* =========================================================================
       TABS
       ========================================================================= */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }
    
    .stTabs [data-baseweb="tab"] {
        background-color: #121822;
        color: #6e7681;
        border-radius: 4px 4px 0 0.
    }
    
    .stTabs [aria-selected="true"] {
        background-color: #202b3d;
        color: #00e6e6;
    }
    
</style>
"""

# ---------------------------------------------------------------------------\
# Live API Client
# ---------------------------------------------------------------------------\

class LiveClient:
    """Lightweight client for polling the FastAPI live-state endpoints."""
    
    def __init__(self, base_url: str = API_BASE):
        self.base_url = base_url
        self.connected = False
        self.last_error = None
    
    def _get(self, endpoint: str) -> Optional[dict]:
        """Make a GET request to the API."""
        import httpx
        try:
            resp = httpx.get(f"{self.base_url}{endpoint}", timeout=5.0)
            if resp.status_code == 200:
                self.connected = True
                return resp.json()
            else:
                self.last_error = f"HTTP {resp.status_code}"
                return None
        except Exception as exc:
            self.connected = False
            self.last_error = str(exc)
            return None
    
    def get_status(self) -> Optional[dict]:
        return self._get("/api/ids/status")
    
    def get_telemetry(self) -> Optional[dict]:
        return self._get("/api/ids/telemetry")
    
    def get_alerts(self, limit: int = 100) -> Optional[dict]:
        return self._get(f"/api/ids/alerts?limit={limit}")
    
    def get_events(self, limit: int = 50) -> Optional[dict]:
        return self._get(f"/api/ids/events?limit={limit}")
    
    def get_risk(self, drone_id: str = "UAV-01") -> Optional[dict]:
        return self._get(f"/api/ids/risk_score/{drone_id}")
    
    def get_mission(self) -> Optional[dict]:
        return self._get("/api/ids/mission")
    
    def get_rules(self) -> Optional[dict]:
        return self._get("/api/ids/rules")
    
    def get_threats(self) -> Optional[dict]:
        return self._get("/api/ids/threats")
    
    def acknowledge(self, alert_id: str) -> Optional[dict]:
        return self._post(f"/api/ids/acknowledge/{alert_id}")

    def _post(self, endpoint: str, payload: Optional[dict] = None) -> Optional[dict]:
        import httpx
        try:
            resp = httpx.post(f"{self.base_url}{endpoint}", json=payload, timeout=5.0)
            if resp.status_code == 200:
                self.connected = True
                return resp.json()
            self.last_error = f"HTTP {resp.status_code}"
            return None
        except Exception as exc:
            self.last_error = str(exc)
            return None

    def get_soc_summary(self, drone_id: str = "UAV-01") -> Optional[dict]:
        return self._get(f"/api/ids/soc/summary?drone_id={drone_id}")

    def get_soc_incidents(self, status: Optional[str] = None, severity: Optional[str] = None) -> Optional[dict]:
        params = []
        if status and status != "ALL":
            params.append(f"status={status}")
        if severity and severity != "ALL":
            params.append(f"severity={severity}")
        qs = ("?" + "&".join(params)) if params else ""
        return self._get(f"/api/ids/soc/incidents{qs}")

    def triage_alert(self, alert_id: str, status: str, analyst: str = "soc-analyst",
                     note: str = "") -> Optional[dict]:
        return self._post(
            f"/api/ids/soc/triage/{alert_id}",
            {"status": status, "analyst": analyst, "note": note},
        )

    def switch_source(self, connection_string: str, drone_id: str = "UAV-01") -> Optional[dict]:
        return self._post(
            "/api/ids/switch_source",
            {"connection_string": connection_string, "drone_id": drone_id, "restart": True},
        )

    def export_soc_report(self, fmt: str = "json") -> Optional[str]:
        import httpx
        try:
            resp = httpx.get(f"{self.base_url}/api/ids/soc/export?fmt={fmt}", timeout=5.0)
            if resp.status_code == 200:
                return resp.text
            return None
        except Exception:
            return None

    def get_dvd_status(self) -> Optional[dict]:
        return self._get("/api/ids/dvd/ports")

    def run_dvd_attack(self, attack_id: str) -> Optional[dict]:
        return self._post(f"/api/ids/dvd/attack/{attack_id}")

    def trigger_dvd_stage(self, stage: str) -> Optional[dict]:
        return self._post(f"/api/ids/dvd/stage/{stage}")

    def launch_dvd_qgc(self) -> Optional[dict]:
        return self._post("/api/ids/dvd/qgc")

    def wire_dvd_telemetry(self) -> Optional[dict]:
        return self._post("/api/ids/dvd/wire")


def _safe_float(value, default="—"):
    """Safely convert a value to float for display, returning default if None/invalid."""
    if value is None:
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_alt(alt):
    """Safely format altitude — show '—' if unavailable."""
    if alt is None:
        return "—"
    try:
        return f"{float(alt):.1f} m"
    except (TypeError, ValueError):
        return "—"


def _safe_battery(batt):
    """Safely format battery voltage — show '—' if unavailable."""
    if not batt:
        return "—", None
    try:
        voltage = float(batt.get("voltage", 0) or 0)
        remaining = batt.get("remaining")
        return f"{voltage:.1f}V", remaining
    except (TypeError, ValueError):
        return "—", None


# ---------------------------------------------------------------------------
# Replay engine (background thread)
# ---------------------------------------------------------------------------

class ReplayController:
    """Drives a scenario or .bin file through the IDS while collecting state
    that the dashboard reads via session_state."""

    def __init__(self, ids: IDSEngine) -> None:
        self.ids = ids
        self.running = False
        self.events: List[UAVEvent] = []
        self.alerts: List[dict] = []
        self.rule_times: dict[str, float] = {}
        self.rule_hits: dict[str, int] = {}
        self.path: List[Tuple[float, float, float]] = []  # lat, lon, alt
        self.position_events: List[UAVEvent] = []
        self.total_events = 0
        self.done = False

    # -- thread-safe accumulators -----------------------------------------
    def _record_alert(self, alert, rel_t: float) -> None:
        row = {
            "severity": alert.severity,
            "rule_id": alert.rule_id,
            "category": alert.category,
            "title": alert.title,
            "confidence": alert.confidence,
            "indicators": alert.indicators,
            "timestamp": rel_t,
            "time_iso": time.strftime("%H:%M:%S", time.localtime(alert.timestamp)),
        }
        self.alerts.insert(0, row)  # newest first
        if len(self.alerts) > 500:
            self.alerts.pop()
        self.rule_hits[alert.rule_id] = self.rule_hits.get(alert.rule_id, 0) + 1
        if alert.rule_id not in self.rule_times:
            self.rule_times[alert.rule_id] = rel_t

    def _record_position(self, lat: float, lon: float, alt: float) -> None:
        self.path.append((lat, lon, alt))
        if len(self.path) > 2000:  # trim trail
            self.path = self.path[-2000:]

    # -- the worker thread -------------------------------------------------
    def run(
        self,
        factory: callable,
        start_time: float,
        record_count: int,
        event_delay: float,
    ) -> None:
        """Feed events through the IDS with a fixed inter-event delay so the
        dashboard can render each batch.  Designed to be called from a
        daemon thread."""
        self.running = True
        self.done = False
        self.total_events = 0

        generator = factory(start_time)  # type: ignore[arg-type]
        count = 0
        for event in generator:
            if not self.running:
                break
            count += 1
            self.total_events = count
            alerts = self.ids.process_event(event)
            rel_t = event.timestamp - start_time
            for a in alerts:
                self._record_alert(a, rel_t)
            if event.position and "lat" in event.position and "lon" in event.position:
                self._record_position(
                    event.position["lat"], event.position["lon"], event.position.get("alt", 0.0)
                )
            if count % 20 == 0:
                time.sleep(0)  # yield to main thread for UI render
            if record_count and count >= record_count:
                break
        self.done = True
        self.running = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_benchmark_results() -> list[dict]:
    """Read the authoritative Benchmark V3 store into dashboard row shape."""
    if BENCHMARK_FILE.exists():
        rows = [_v3_record_to_row(r) for r in _read_jsonl(BENCHMARK_FILE)]
        return [r for r in rows if r is not None]
    if BENCHMARK_FILE_LEGACY.exists():
        rows = [_v2_record_to_row(r) for r in _read_jsonl(BENCHMARK_FILE_LEGACY)]
        rows = [r for r in rows if r is not None]
        for r in rows:
            r["benchmark_version"] = "2.x"
            r["source_label"] = "HISTORICAL (Benchmark v2 — not current)"
        return rows
    return []


def _read_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def _v3_record_to_row(r: dict) -> Optional[dict]:
    """Map one Benchmark V3 record onto the dashboard benchmark row shape."""
    scenario_id = str(r.get("scenario_id") or "").strip()
    if not scenario_id or r.get("record_type") == "protocol":
        return None
    per_rule = (r.get("per_rule") or {}).values() if isinstance(r.get("per_rule"), dict) else []
    tp = sum(x.get("tp", 0) for x in per_rule) or r.get("tp", 0)
    fp = sum(x.get("fp", 0) for x in per_rule) or r.get("fp", 0)
    fn = sum(x.get("fn", 0) for x in per_rule) or r.get("fn", 0)
    precision = r.get("precision")
    recall = r.get("recall")
    f1 = r.get("f1")
    accuracy = f1 if f1 is not None else (precision if precision is not None else None)
    fpr = r.get("false_positive_rate")
    if fpr is None and (r.get("tn") is not None or r.get("fp") is not None):
        denom = (r.get("tn") or 0) + (r.get("fp") or 0)
        fpr = ((r.get("fp") or 0) / denom) if denom else None

    row = {
        "ID": r.get("scenario_id", ""),
        "Scenario": r.get("scenario_name", r.get("scenario_id", "")),
        "Expected rules": ", ".join(r.get("expected_rule_ids") or []),
        "Rules hit": ", ".join(r.get("actual_rule_ids") or []),
        "Accuracy": f"{accuracy * 100:.1f}%" if accuracy is not None else "—",
        "FPR": f"{fpr * 100:.2f}%" if fpr is not None else "—",
        "TP": tp, "FP": fp, "FN": fn,
        "Recall": f"{recall * 100:.1f}%" if recall is not None else "—",
        "Latency": (f"{r['official_detection_latency_ms']:.1f} ms"
                    if r.get("official_detection_latency_ms") is not None else "—"),
        "Throughput": (
            f"{(r.get('stream_event_count') or 0) / max(r.get('stream_duration_s') or 0.0, 1e-9):,.0f} ev/s"
            if r.get("stream_duration_s") else "—"
        ),
        "CPU%": None, "RAM MB": None,
        "accuracy": accuracy, "fpr": fpr,
        "true_positives": tp, "false_positives": fp,
        "true_negatives": r.get("tn"), "false_negatives": fn,
        "throughput_eps": (
            (r.get("stream_event_count") or 0) / max(r.get("stream_duration_s") or 0.0, 1e-9)
            if r.get("stream_duration_s") else 0.0
        ),
        "scenario_id": str(r.get("scenario_id", "")),
        "scenario_name": str(r.get("scenario_name", r.get("scenario_id", ""))),
        "expected_alerts": list(r.get("expected_rule_ids") or []),
        "rule_hits": list(r.get("actual_rule_ids") or []),
        "benchmark_version": r.get("benchmark_version", "3.x"),
        "source_label": f"Benchmark v3 · {r.get('source_type', 'deterministic-synthetic')}",
        "benchmark_class": r.get("benchmark_class"),
        "per_rule": r.get("per_rule") or {},
    }
    return row


def _v2_record_to_row(r: dict) -> Optional[dict]:
    """Map one legacy V2 BenchmarkResult onto the row shape (historical only)."""
    expected = list(r.get("expected_alerts") or [])
    hit = list(r.get("rule_hits") or [])
    tp = len(set(expected) & set(hit))
    fp = len(set(hit) - set(expected))
    fn = len(set(expected) - set(hit))
    acc = r.get("accuracy")
    return {
        "ID": str(r.get("scenario_id", "")),
        "Scenario": str(r.get("scenario_name", r.get("scenario_id", ""))),
        "Expected rules": ", ".join(expected),
        "Rules hit": ", ".join(hit),
        "Accuracy": f"{acc * 100:.1f}%" if acc is not None else "—",
        "FPR": f"{r.get('fpr', 0) * 100:.2f}%",
        "TP": tp, "FP": fp, "FN": fn,
        "Recall": "—",
        "Latency": "—",
        "Throughput": "—",
        "CPU%": r.get("cpu_percent"), "RAM MB": r.get("memory_mb"),
        "accuracy": acc, "fpr": r.get("fpr", 0.0),
        "true_positives": tp, "false_positives": fp,
        "true_negatives": r.get("true_negatives", 0), "false_negatives": fn,
        "throughput_eps": r.get("throughput_eps", 0.0),
        "scenario_id": str(r.get("scenario_id", "")),
        "benchmark_version": "2.x",
        "source_label": "HISTORICAL (Benchmark v2 — not current)",
        "benchmark_class": "legacy-v2",
        "per_rule": {},
    }


def scenario_options() -> list[str]:
    """Nice display names for every registered benchmark scenario."""
    return [c.name for c, _ in benchmark_scenarios()]


def resolve_scenario(
    name: str,
) -> Tuple[Optional["ScenarioConfig"], Optional[callable]]:
    """Return (config, factory) for a scenario by display name."""
    for c, f in benchmark_scenarios():
        if c.name == name:
            return c, f
    return None, None


def format_ts(ts: float) -> str:
    """Format a timestamp for display."""
    if ts <= 0:
        return "—"
    return time.strftime("%H:%M:%S", time.localtime(ts))


def format_age(ts: float) -> str:
    """Format age in seconds."""
    if not ts or ts <= 0:
        return "—"
    try:
        ts = float(ts)
    except (TypeError, ValueError):
        return "—"
    age = time.time() - ts
    if age < 1:
        return "<1s"
    if age < 60:
        return f"{int(age)}s"
    return f"{int(age / 60)}m {int(age % 60)}s"


# ---------------------------------------------------------------------------
# Live telemetry presentation (pure helpers; every value comes from the API)
# ---------------------------------------------------------------------------

#: MAVLink GPS_FIX_TYPE names (GPS_RAW_INT.fix_type).
GPS_FIX_NAMES = {
    0: "NO GPS", 1: "NO FIX", 2: "2D", 3: "3D", 4: "DGPS",
    5: "RTK FLOAT", 6: "RTK FIXED", 7: "STATIC", 8: "PPP",
}

#: Map heights offered to the operator (px).
MAP_HEIGHTS = [250, 350, 450, 600, 800]

VIEW_SECURITY = "SECURITY"
VIEW_MISSION = "MISSION"


def live_altitude_text(telemetry: dict) -> str:
    """Altitude above home (GLOBAL_POSITION_INT.relative_alt), as a GCS shows it.

    The AMSL altitude in ``position["alt"]`` is a different quantity and is
    never shown under this label.
    """
    rel = telemetry.get("relative_alt")
    if rel is None:
        return "—"
    try:
        return f"{float(rel):.1f} m"
    except (TypeError, ValueError):
        return "—"


def live_speed_text(telemetry: dict) -> str:
    """Ground speed exactly as reported by the vehicle (VFR_HUD.groundspeed)."""
    gs = telemetry.get("groundspeed")
    if gs is None:
        return "—"
    try:
        return f"{float(gs):.1f} m/s"
    except (TypeError, ValueError):
        return "—"


def haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in metres."""
    import math
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = p2 - p1
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def home_distance_text(telemetry: dict) -> str:
    """Distance from the vehicle to HOME_POSITION; '—' when either is unknown."""
    pos = telemetry.get("position") or {}
    home = telemetry.get("home") or {}
    if None in (pos.get("lat"), pos.get("lon"), home.get("lat"), home.get("lon")):
        return "—"
    d = haversine_m(pos["lat"], pos["lon"], home["lat"], home["lon"])
    return f"{d:.0f} m" if d < 1000 else f"{d / 1000:.2f} km"


#: A MAVLink link with no vehicle HEARTBEAT for longer than this is stale.
#: ArduPilot sends HEARTBEAT at 1 Hz.
LINK_STALE_S = 3.0

COLOR_OK = "#00ff88"
COLOR_WARN = "#f1c40f"
COLOR_BAD = "#ff3333"


def link_status(api_ok: bool, status: dict, now: Optional[float] = None,
                fetched_at: Optional[float] = None) -> Tuple[str, str, bool]:
    """(text, colour, healthy) for the IDS <-> MAVLink link.

    Green only when the IDS listener is connected/listening and the last vehicle
    HEARTBEAT is fresh (<= LINK_STALE_S). The heartbeat age is the one the API
    measured when answering (``heartbeat_age_s``) plus the age of that answer,
    so it does not depend on clock differences between processes. Independent
    of whether a GCS (Mission Planner) is connected and of message counts.
    """
    now = now if now is not None else time.time()
    if not api_ok:
        return "API UNREACHABLE", COLOR_BAD, False
    snapshot_age = max(0.0, now - fetched_at) if fetched_at else 0.0
    if snapshot_age > LINK_STALE_S:
        return f"STATUS STALE ({snapshot_age:.0f}s)", COLOR_BAD, False
    stats = status.get("listener_stats") or {}
    if not status.get("is_running") or not stats.get("listening"):
        return "IDS LISTENER STOPPED", COLOR_BAD, False
    if not stats.get("connected"):
        return "MAVLINK DISCONNECTED", COLOR_BAD, False
    if stats.get("heartbeat_age_s") is not None:
        age = float(stats["heartbeat_age_s"]) + snapshot_age
    elif stats.get("last_heartbeat_time"):
        age = now - stats["last_heartbeat_time"]
    else:
        return "NO MAVLINK HEARTBEAT", COLOR_WARN, False
    if age > LINK_STALE_S:
        return f"MAVLINK STALE ({age:.0f}s)", COLOR_BAD, False
    return "MAVLINK CONNECTED", COLOR_OK, True


def alert_summary(history_total, unacknowledged: int, security_event: bool) -> dict:
    """Header alert counts.

    history        every alert raised this IDS session (/api/ids/status alert_count)
    unacknowledged alerts not yet acknowledged (/api/ids/threats)
    active         alerts that are a current threat: the unacknowledged ones,
                   and only while the risk engine rates risk above LOW.
    """
    try:
        history = int(history_total or 0)
    except (TypeError, ValueError):
        history = 0
    return {"active": unacknowledged if security_event else 0,
            "history": history, "unacknowledged": unacknowledged}


def security_event_active(active_threats: list, risk_level: str) -> bool:
    """Red SECURITY EVENT banner only for unacknowledged alerts with risk above LOW."""
    return bool(active_threats) and (risk_level or "LOW") != "LOW"


def coord_text(value) -> str:
    try:
        return f"{float(value):.7f}"
    except (TypeError, ValueError):
        return "—"


def gps_text(telemetry: dict) -> str:
    gps = telemetry.get("gps_quality") or {}
    fix = gps.get("fix_type")
    if fix is None:
        return "—"
    return GPS_FIX_NAMES.get(fix, f"FIX {fix}")


def distinct_route(waypoints: list) -> list:
    """Planned route points, each distinct point once, in first-seen order.

    The mission API returns every MISSION_ITEM the vehicle has sent. A GCS
    reads the plan repeatedly (and re-reads HOME), so the same points arrive
    again, with ~1e-6 deg rounding differences between MISSION_ITEM and
    MISSION_ITEM_INT; repeats are not new waypoints. Points are matched at
    1e-5 deg (~1 m).
    """
    route, seen = [], set()
    for wp in waypoints or []:
        lat, lon = wp.get("lat"), wp.get("lon")
        if lat is None or lon is None:
            continue
        key = (round(float(lat), 5), round(float(lon), 5))
        if key not in seen:
            seen.add(key)
            route.append((float(lat), float(lon)))
    return route


def map_origin(live: dict, slot: str, candidates: list) -> Optional[Tuple[float, float]]:
    """Fixed centre for a map, chosen once per session.

    The base folium map must not change between polls: streamlit-folium keys
    the component on the generated Leaflet script, so a centre that follows
    the vehicle remounts (blinks) the map on every update.
    """
    if live.get(slot) is None:
        for c in candidates:
            if c and c.get("lat") is not None and c.get("lon") is not None:
                live[slot] = (float(c["lat"]), float(c["lon"]))
                break
    return live.get(slot)


def map_height_control(live: dict) -> int:
    """Discrete map-height selector; returns the height (px) to render.

    A segmented control offers only the predefined MAP_HEIGHTS. Clicking the
    selected segment again deselects it (None); the last height is kept then.
    """
    choice = st.segmented_control(
        "Map height", MAP_HEIGHTS, format_func=lambda h: f"{h} px",
        key="live_map_height", selection_mode="single",
    )
    if choice in MAP_HEIGHTS:
        live["map_height"] = choice
    return live.get("map_height", MAP_HEIGHTS[1])


def live_map_layers(telemetry: dict, trail: list) -> "folium.FeatureGroup":
    """Everything that moves on the live map, as one replaceable layer group."""
    import math
    fg = folium.FeatureGroup(name="live")
    pos = telemetry.get("position") or {}
    lat, lon = pos.get("lat"), pos.get("lon")
    if len(trail) >= 2:
        folium.PolyLine(trail, color="#ffcc00", weight=2, opacity=0.8).add_to(fg)
    home = telemetry.get("home") or {}
    if home.get("lat") is not None and home.get("lon") is not None:
        folium.CircleMarker([home["lat"], home["lon"]], radius=6, color="#00ff88",
                            fill=True, fill_opacity=0.6, tooltip="HOME").add_to(fg)
    if lat is not None and lon is not None:
        heading = telemetry.get("heading")
        if heading is not None:
            # 25 m heading vector
            dlat = 25.0 * math.cos(math.radians(heading)) / 111320.0
            dlon = 25.0 * math.sin(math.radians(heading)) / (111320.0 * max(math.cos(math.radians(lat)), 1e-6))
            folium.PolyLine([[lat, lon], [lat + dlat, lon + dlon]], color="#00e6e6", weight=3).add_to(fg)
        folium.CircleMarker(
            [lat, lon], radius=8, color="#00e6e6", fill=True, fill_color="#00e6e6", fill_opacity=0.9,
            tooltip=f"UAV {lat:.6f}, {lon:.6f} | ALT {live_altitude_text(telemetry)} | HDG {heading if heading is not None else '—'}",
        ).add_to(fg)
    return fg


# ---------------------------------------------------------------------------
# Page: Live Operations
# ---------------------------------------------------------------------------

def render_live_operations_page() -> None:
    """Live monitoring dashboard — polls the FastAPI live-state endpoints."""
    
    # Initialize session state
    if "live" not in st.session_state:
        st.session_state.live = {
            "client": LiveClient(),
            "last_poll": 0,
            "status": None,
            "telemetry": None,
            "alerts": None,
            "events": None,
            "risk": None,
            "mission": None,
            "rules": None,
            "threats": None,
            "selected_alert_id": None,
        }
    
    live = st.session_state.live
    client = live["client"]

    # Render the live content in a fragment for automatic ~1Hz refresh; the
    # fragment is the single place the API is polled.
    _render_live_fragment(live, client)


def _poll(live: dict, key: str, fetch) -> None:
    """Fetch one endpoint; on failure keep the last good payload.

    A failed poll must not be rendered as "no data" (e.g. an empty alert
    feed); ``live["poll_failed"]`` records which endpoints failed this round
    and ``live["fetched_at"][key]`` when each last succeeded.
    """
    result = fetch()
    if result is None:
        live.setdefault("poll_failed", set()).add(key)
        return
    live.setdefault("poll_failed", set()).discard(key)
    live.setdefault("fetched_at", {})[key] = time.time()
    live[key] = result


@st.fragment(run_every=POLL_INTERVAL)
def _render_live_fragment(live: dict, client: LiveClient) -> None:
    """Fragment that re-runs at POLL_INTERVAL to refresh live data."""
    # Poll API on every fragment run for continuous live sync
    now = time.time()
    if now - live.get("last_poll", 0) >= POLL_INTERVAL:
        _poll(live, "status", client.get_status)       # -> live["status"]
        _poll(live, "telemetry", client.get_telemetry)  # -> live["telemetry"]
        _poll(live, "alerts", client.get_alerts)        # -> live["alerts"]
        _poll(live, "events", client.get_events)        # -> live["events"]
        _poll(live, "risk", client.get_risk)            # -> live["risk"]
        _poll(live, "mission", client.get_mission)      # -> live["mission"]
        _poll(live, "rules", client.get_rules)          # -> live["rules"]
        _poll(live, "threats", client.get_threats)      # -> live["threats"]
        live["last_poll"] = now
    poll_failed = sorted(live.get("poll_failed") or [])

    # Extract data (never None — fallback to empty dicts)
    status = live.get("status") or {}
    telemetry = live.get("telemetry") or {}
    alerts_data = live.get("alerts") or {}
    events_data = live.get("events") or {}
    risk_data = live.get("risk") or {}
    mission_data = live.get("mission") or {}
    rules_data = live.get("rules") or {}
    threats_data = live.get("threats") or {}
    
    is_running = status.get("is_running", False)
    listener_stats = status.get("listener_stats", {})
    message_count = status.get("message_count", 0)
    alert_count = status.get("alert_count", 0)
    listener_uptime = status.get("listener_uptime", 0)
    
    # Connection state: API reachability plus the IDS listener's own link health
    connected = bool(status) and "status" not in poll_failed
    conn_text, conn_color, link_ok = link_status(
        connected, status, fetched_at=(live.get("fetched_at") or {}).get("status"))

    # Risk
    risk_score = risk_data.get("score", 0.0) if risk_data else 0.0
    risk_level = risk_data.get("level", "LOW") if risk_data else "LOW"
    risk_color = RISK_COLORS.get(risk_level, "#6e7681")

    # A security event is current only while unacknowledged alerts exist AND
    # the risk engine still rates the risk above LOW; alerts whose risk has
    # decayed are history, not a live threat.
    active_threats = [t for t in (threats_data.get("threats") or [])
                      if not t.get("acknowledged", False)]
    security_event = security_event_active(active_threats, risk_level)

    # =========================================================================
    # TOP HEADER
    # =========================================================================

    # Alert status: ACTIVE (current threat) vs HISTORY (every alert this session)
    counts = alert_summary(status.get("alert_count"), len(active_threats), security_event)
    active_color = COLOR_BAD if counts["active"] else COLOR_OK
    alert_text = (f"<span style='color:{active_color};'>ACTIVE {counts['active']}</span>"
                  f" <span style='color:#6e7681;'>| HISTORY {counts['history']}"
                  f" ({counts['unacknowledged']} unack)</span>")
    alert_color = active_color

    # Current time
    now_str = datetime.now().strftime("%H:%M:%S")

    # System ID — safe for None
    sys_id = telemetry.get("system_id")
    sys_id_str = f"SYSID {sys_id}" if sys_id else "SYSID —"

    # UAV info
    drone_id = status.get("drone_id", "UAV-01")
    autopilot = "DVD · ArduCopter"
    hb_age_s = listener_stats.get("heartbeat_age_s")
    if hb_age_s is None and listener_stats.get("last_heartbeat_time"):
        # IDS without heartbeat_age_s: fall back to the reported heartbeat time
        hb_age_s = max(0.0, time.time() - listener_stats["last_heartbeat_time"])
    hb_age = "—" if hb_age_s is None else ("<1s" if hb_age_s < 1 else f"{hb_age_s:.0f}s")
    msgs_rx = listener_stats.get("messages_received")
    try:
        link_pct = str(int(msgs_rx)) if msgs_rx is not None else "—"
    except (TypeError, ValueError):
        link_pct = "—"
    
    # Mode: LIVE only while the IDS is receiving a healthy vehicle link
    mode_str = "LIVE" if link_ok else "OFFLINE"

    st.markdown(f"""
    <div style="background:#121822;border:1px solid #202b3d;border-radius:4px;
                padding:10px 15px;margin-bottom:8px;">
        <div style="display:flex;flex-wrap:wrap;gap:6px 24px;justify-content:space-between;align-items:center;">
            <div style="font-size:1.2rem;font-weight:bold;letter-spacing:2px;color:#c9d1d9;">
                AERO-SHIELD
            </div>
            <div>
                <span style="color:{conn_color};font-weight:bold;">●</span>
                <span style="color:#00e6e6;font-family:'Courier New',monospace;">{mode_str} — {autopilot}</span>
            </div>
            <div>
                <span style="color:{conn_color};font-weight:bold;">●</span>
                <span style="color:{conn_color};font-family:'Courier New',monospace;">{conn_text}</span>
            </div>
            <div>
                <span style="color:{alert_color};font-family:'Courier New',monospace;">{alert_text}</span>
            </div>
            <div style="font-family:'Courier New',monospace;color:#6e7681;font-size:0.85rem;">
                {drone_id} | {sys_id_str} | HB {hb_age} | RX {link_pct} msgs
            </div>
        </div>
    </div>
    """, unsafe_allow_html=True)
    
    # =========================================================================
    # TELEMETRY STRIP — all values safe for None
    # =========================================================================
    
    # ARMED: only from HEARTBEAT — never overwrite with non-HEARTBEAT UNKNOWN
    armed = telemetry.get("armed")
    if armed is None or not telemetry.get("last_heartbeat_time"):
        # No HEARTBEAT received yet: the tracker's initial False is not a state.
        armed_text = "—"
        armed_color = "#6e7681"
    else:
        armed_text = "ARMED" if armed else "DISARMED"
        armed_color = "#00ff88" if armed else "#6e7681"
    
    flight_mode = telemetry.get("flight_mode") or "—"
    
    gps = telemetry.get("gps_quality") or {}
    sats = gps.get("satellites")
    sats_text = f"{sats}" if sats is not None else "—"
    gps_fix_text = gps_text(telemetry)

    # ALT = altitude above home (GLOBAL_POSITION_INT.relative_alt), the value
    # Mission Planner shows; SPEED = VFR_HUD.groundspeed. See live_*_text().
    alt_text = live_altitude_text(telemetry)
    speed_text = live_speed_text(telemetry)
    heading_val = telemetry.get("heading")
    heading_text = f"{float(heading_val):.0f}°" if heading_val is not None else "—"

    batt = telemetry.get("battery") or {}
    battery_text, batt_remaining = _safe_battery(batt)
    if batt_remaining is not None and isinstance(batt_remaining, (int, float)):
        batt_color = "#00ff88" if batt_remaining > 20 else "#ff3333"
    else:
        batt_color = "#6e7681"
    
    home_dist = home_distance_text(telemetry)

    last_hb = telemetry.get("last_heartbeat_time", 0)
    hb_age_str = format_age(last_hb) if last_hb > 0 else "—"
    link_color = conn_color  # same health rule as the header status

    # LAT/LON: vehicle position from GLOBAL_POSITION_INT (telemetry.position)
    pos_strip = telemetry.get("position") or {}
    lat_text = coord_text(pos_strip.get("lat"))
    lon_text = coord_text(pos_strip.get("lon"))

    st.markdown(f"""
    <div style="display:flex;flex-wrap:wrap;gap:6px 12px;justify-content:space-around;
                background:linear-gradient(90deg, #121822 0%, #1a2332 50%, #121822 100%);
                border:1px solid #202b3d;padding:10px;border-radius:4px;">
        <div style="text-align:center;">
            <div style="font-size:0.7rem;color:#6e7681;text-transform:uppercase;letter-spacing:1px;">ARM</div>
            <div style="font-size:1.1rem;font-weight:bold;color:{armed_color};margin-top:2px;">{armed_text}</div>
        </div>
        <div style="text-align:center;">
            <div style="font-size:0.7rem;color:#6e7681;text-transform:uppercase;letter-spacing:1px;">MODE</div>
            <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;margin-top:2px;">{flight_mode}</div>
        </div>
        <div style="text-align:center;">
            <div style="font-size:0.7rem;color:#6e7681;text-transform:uppercase;letter-spacing:1px;cursor:help;"
                 title="GPS fix reported by MAVLink GPS telemetry (GPS_RAW_INT.fix_type). Under SITL this is the simulated GPS; it does not indicate physical RTK hardware.">GPS ⓘ</div>
            <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;margin-top:2px;">{gps_fix_text}</div>
        </div>
        <div style="text-align:center;">
            <div style="font-size:0.7rem;color:#6e7681;text-transform:uppercase;letter-spacing:1px;">SAT</div>
            <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;margin-top:2px;">{sats_text}</div>
        </div>
        <div style="text-align:center;">
            <div style="font-size:0.7rem;color:#6e7681;text-transform:uppercase;letter-spacing:1px;">LAT</div>
            <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;margin-top:2px;font-family:'Courier New',monospace;">{lat_text}</div>
        </div>
        <div style="text-align:center;">
            <div style="font-size:0.7rem;color:#6e7681;text-transform:uppercase;letter-spacing:1px;">LON</div>
            <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;margin-top:2px;font-family:'Courier New',monospace;">{lon_text}</div>
        </div>
        <div style="text-align:center;">
            <div style="font-size:0.7rem;color:#6e7681;text-transform:uppercase;letter-spacing:1px;">ALT (REL HOME)</div>
            <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;margin-top:2px;">{alt_text}</div>
        </div>
        <div style="text-align:center;">
            <div style="font-size:0.7rem;color:#6e7681;text-transform:uppercase;letter-spacing:1px;">GND SPEED</div>
            <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;margin-top:2px;">{speed_text}</div>
        </div>
        <div style="text-align:center;">
            <div style="font-size:0.7rem;color:#6e7681;text-transform:uppercase;letter-spacing:1px;">HDG</div>
            <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;margin-top:2px;">{heading_text}</div>
        </div>
        <div style="text-align:center;">
            <div style="font-size:0.7rem;color:#6e7681;text-transform:uppercase;letter-spacing:1px;">BATTERY</div>
            <div style="font-size:1.1rem;font-weight:bold;color:{batt_color};margin-top:2px;">{battery_text}</div>
        </div>
        <div style="text-align:center;">
            <div style="font-size:0.7rem;color:#6e7681;text-transform:uppercase;letter-spacing:1px;">HOME</div>
            <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;margin-top:2px;">{home_dist}</div>
        </div>
        <div style="text-align:center;">
            <div style="font-size:0.7rem;color:#6e7681;text-transform:uppercase;letter-spacing:1px;">LINK</div>
            <div style="font-size:1.1rem;font-weight:bold;color:{link_color};margin-top:2px;">{hb_age_str}</div>
        </div>
    </div>
    """, unsafe_allow_html=True)
    
    # Poll health: failed endpoints keep showing their last data, flagged here.
    # Fixed container so the warning appearing never shifts the map below.
    with st.container():
        if poll_failed:
            st.warning("API poll failed for: " + ", ".join(poll_failed)
                       + " — those panels show the last data received.")

    # =========================================================================
    # MIDDLE SECTION: TABS (SECURITY / MISSION)
    # =========================================================================
    
    # Create tabs for Security and Mission views
    # Only the selected view is rendered, so exactly one map exists at a time
    # (st.tabs renders every tab, and a Leaflet map mounted in a hidden tab
    # has zero size).
    view = st.segmented_control(
        "View", [VIEW_SECURITY, VIEW_MISSION], default=VIEW_SECURITY,
        key="live_view", label_visibility="collapsed",
    ) or VIEW_SECURITY
    st.session_state.setdefault("live_map_height", MAP_HEIGHTS[1])

    # Flight trail from successive polled positions (real telemetry only).
    pos_now = telemetry.get("position") or {}
    trail = live.setdefault("trail", [])
    if pos_now.get("lat") is not None and pos_now.get("lon") is not None:
        point = [pos_now["lat"], pos_now["lon"]]
        if not trail or trail[-1] != point:
            trail.append(point)
            del trail[:-600]

    if view == VIEW_SECURITY:
        # The banner/threat section renders a varying number of elements;
        # keeping it inside one container gives the map below a fixed position
        # in the element tree, so a risk change never remounts (blinks) the map.
        with st.container():
            # SECURITY VIEW CONTENT
            try:
                _risk_num = float(risk_score) if risk_score is not None else 0.0
            except (TypeError, ValueError):
                _risk_num = 0.0

            if security_event:
                # Security event detected
                max_severity = max(active_threats, key=lambda t: ["LOW", "MEDIUM", "HIGH", "CRITICAL"].index(t.get("severity", "LOW")))
                sev = max_severity.get("severity", "HIGH")
                sev_color = SEVERITY_COLORS.get(sev, "#ff3333")
            
                st.markdown(f"""
                <div style="background-color:rgba(255,51,51,0.15);border:1px solid #ff3333;
                            border-radius:4px;padding:12px 15px;margin:8px 0;
                            display:flex;justify-content:space-between;align-items:center;">
                    <div style="font-size:1.1rem;font-weight:bold;color:#ff3333;">
                        ⚠ SECURITY EVENT DETECTED
                    </div>
                    <div style="font-size:1.1rem;font-weight:bold;color:#ff3333;font-family:'Courier New',monospace;">
                        RISK {_risk_num:.0f} — {risk_level}
                    </div>
                </div>
                """, unsafe_allow_html=True)
            
                # Detection evidence panel
                _render_detection_evidence(active_threats, telemetry)
            else:
                # Normal state
                st.markdown(f"""
                <div style="background-color:rgba(0,255,136,0.08);border:1px solid #00ff88;
                            border-radius:4px;padding:12px 15px;margin:8px 0;
                            display:flex;justify-content:space-between;align-items:center;">
                    <div style="font-size:1.1rem;font-weight:bold;color:#00ff88;">
                        ✓ SYSTEM SECURE
                    </div>
                    <div style="font-size:1.1rem;font-weight:bold;color:#00ff88;font-family:'Courier New',monospace;">
                        RISK {_risk_num:.0f} — {risk_level}
                    </div>
                </div>
                """, unsafe_allow_html=True)
        
            # Active threat panel (only show when there's actual risk)
            st.markdown(f"""
            <div style="color:#6e7681;font-family:'Courier New',monospace;
                        border-bottom:1px solid #202b3d;padding-bottom:5px;margin-bottom:10px;">
                ACTIVE THREATS ({counts['active']})
            </div>
            """, unsafe_allow_html=True)
        
            if security_event:
                for threat in active_threats[:3]:  # Show top 3
                    sev = threat.get("severity", "HIGH")
                    sev_color = SEVERITY_COLORS.get(sev, "#ff3333")
                    rule_id = threat.get("rule_id", "—")
                
                    st.markdown(f"""
                    <div style="margin-top:10px;">
                        <div style="font-size:2rem;font-weight:bold;color:{sev_color};">{rule_id}</div>
                        <div style="color:{sev_color};font-weight:bold;margin-bottom:10px;">{sev}</div>
                        <div style="font-family:'Courier New',monospace;color:#6e7681;margin-bottom:20px;">
                            {threat.get("category", "—")}
                        </div>
                        <table style="width:100%;border-collapse:collapse;font-family:'Courier New',monospace;font-size:0.85rem;">
                            <tr><td style="color:#6e7681;padding:4px 0;">First detected</td>
                                <td style="color:#c9d1d9;">{format_ts(threat.get("timestamp", 0))}</td></tr>
                            <tr><td style="color:#6e7681;padding:4px 0;">Confidence</td>
                                <td style="color:{sev_color};">{threat.get("confidence", 0) * 100:.0f}%</td></tr>
                            <tr><td style="color:#6e7681;padding:4px 0;">Age</td>
                                <td style="color:#c9d1d9;">{format_age(threat.get("timestamp", 0))}</td></tr>
                        </table>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                if counts["history"]:
                    history_note = (f"{counts['history']} alert(s) in this session's history, "
                                    f"none active (risk {risk_level}); see ALERT HISTORY below")
                else:
                    history_note = "No alerts raised in this IDS session"
                st.markdown(f"""
                <div style="margin-top:10px;color:#00ff88;font-weight:bold;">
                    NO ACTIVE THREATS
                </div>
                <div style="color:#6e7681;font-family:'Courier New',monospace;font-size:0.85rem;margin-top:10px;">
                    {history_note}
                </div>
                """, unsafe_allow_html=True)
    
        # ---------------------------------------------------------------------
        # LIVE MAP (security view) — one map, stable identity
        # ---------------------------------------------------------------------
        # The base map (fixed origin/zoom) is identical on every poll, so
        # streamlit-folium keeps the same component and never remounts it.
        # Everything that moves is sent as feature_group_to_add, which the
        # component swaps in place. User pan/zoom are preserved.
        pos = telemetry.get("position")
        heading = telemetry.get("heading")
        origin = map_origin(live, "map_origin", [pos, telemetry.get("home")])
        ctl_height, ctl_follow = st.columns([4, 1], vertical_alignment="bottom")
        with ctl_height:
            map_height = map_height_control(live)
        with ctl_follow:
            follow = st.toggle("Follow UAV", key="live_map_follow",
                               help="Re-centre the map on the UAV at each update (zoom is kept).")
        if origin and pos and "lat" in pos and "lon" in pos:
            base = folium.Map(location=list(origin), zoom_start=16, control_scale=True)
            st_folium(
                base,
                key=f"live_map_{map_height}",  # changes only on an explicit resize
                height=map_height,
                use_container_width=True,
                returned_objects=[],  # map interaction never reruns the app
                feature_group_to_add=live_map_layers(telemetry, trail),
                center=(pos["lat"], pos["lon"]) if follow else None,
            )
        else:
            st.markdown(f"""
            <div style="height:{map_height}px;background:#0d1117;border:1px solid #202b3d;
                        border-radius:4px;display:flex;align-items:center;justify-content:center;
                        color:#6e7681;">
                NO POSITION DATA (waiting for GLOBAL_POSITION_INT)
            </div>
            """, unsafe_allow_html=True)

    else:
        # MISSION VIEW — values from GET /api/ids/mission (IDS mission state)
        mission_data = live.get("mission") or {}
        if not mission_data:
            st.markdown("""
            <div style="background:#121822;border:1px solid #202b3d;border-radius:4px;
                        padding:20px;text-align:center;color:#6e7681;">
                Mission data unavailable (API not reachable)
            </div>
            """, unsafe_allow_html=True)
        else:
            mission_state = mission_data.get("mission_state") or "—"
            flight_phase = mission_data.get("flight_phase") or "—"
            current_wp = mission_data.get("current_waypoint")
            current_wp_text = str(current_wp) if current_wp is not None else "—"
            route = distinct_route(mission_data.get("waypoints"))
            plan_points = mission_data.get("planned_waypoints") or 0
            if route:
                wp_text = f"{len(route)} distinct ({plan_points} items received)"
            else:
                wp_text = "none received"
            deviation = mission_data.get("deviation_m")
            in_episode = bool(mission_data.get("in_deviation_episode"))
            deviation_text = f"{float(deviation):.1f} m" if deviation is not None else "—"

            st.markdown(f"""
            <div style="background:#121822;border:1px solid #202b3d;border-radius:4px;
                        padding:15px;margin-bottom:10px;">
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:15px;">
                    <div>
                        <div style="font-size:0.85rem;color:#6e7681;text-transform:uppercase;">Mission State (MISSION_CURRENT)</div>
                        <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;">{mission_state}</div>
                    </div>
                    <div>
                        <div style="font-size:0.85rem;color:#6e7681;text-transform:uppercase;">Flight Phase (IDS)</div>
                        <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;">{flight_phase}</div>
                    </div>
                </div>
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:15px;margin-top:10px;">
                    <div>
                        <div style="font-size:0.85rem;color:#6e7681;text-transform:uppercase;">Current Waypoint (seq)</div>
                        <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;">{current_wp_text}</div>
                    </div>
                    <div>
                        <div style="font-size:0.85rem;color:#6e7681;text-transform:uppercase;">Planned Waypoints (MISSION_ITEM)</div>
                        <div style="font-size:1.1rem;font-weight:bold;color:#c9d1d9;">{wp_text}</div>
                    </div>
                </div>
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:15px;margin-top:10px;">
                    <div>
                        <div style="font-size:0.85rem;color:#6e7681;text-transform:uppercase;">Deviation from plan (R013)</div>
                        <div style="font-size:1.1rem;font-weight:bold;color:{'#ff3333' if in_episode else '#c9d1d9'};margin-top:2px;">{deviation_text}</div>
                    </div>
                    <div>
                        <div style="font-size:0.85rem;color:#6e7681;text-transform:uppercase;">In Deviation Episode</div>
                        <div style="font-size:1.1rem;font-weight:bold;color:{'#ff3333' if in_episode else '#00ff88'};">{'YES' if in_episode else 'NO'}</div>
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)

            st.markdown("""
            <div style="color:#6e7681;font-family:'Courier New',monospace;
                        border-bottom:1px solid #202b3d;padding-bottom:5px;margin-bottom:10px;">
                MISSION MAP
            </div>
            """, unsafe_allow_html=True)
            map_height = map_height_control(live)
            if len(route) >= 2:
                # Base view fitted to the plan; it changes only when the plan changes.
                lats = [p[0] for p in route]
                lons = [p[1] for p in route]
                mission_base = folium.Map(location=[sum(lats) / len(lats), sum(lons) / len(lons)],
                                          zoom_start=15, control_scale=True)
                mission_base.fit_bounds([[min(lats), min(lons)], [max(lats), max(lons)]])
                mission_fg = folium.FeatureGroup(name="mission")
                folium.PolyLine(route, color="#00e6e6", weight=3, opacity=0.8).add_to(mission_fg)
                for i, point in enumerate(route):
                    folium.CircleMarker(point, radius=5, color="#00ff88", fill=True,
                                        tooltip=f"Plan point {i}: {point[0]:.6f}, {point[1]:.6f}").add_to(mission_fg)
                cur = mission_data.get("current_position") or {}
                if cur.get("lat") is not None and cur.get("lon") is not None:
                    folium.CircleMarker([cur["lat"], cur["lon"]], radius=8, color="#00e6e6", fill=True,
                                        fill_opacity=0.9, tooltip="UAV").add_to(mission_fg)
                st_folium(
                    mission_base,
                    key=f"mission_map_{map_height}",
                    height=map_height,
                    use_container_width=True,
                    returned_objects=[],
                    feature_group_to_add=mission_fg,
                )
            else:
                st.markdown(f"""
                <div style="height:120px;background:#0d1117;border:1px solid #202b3d;
                            border-radius:4px;display:flex;align-items:center;justify-content:center;
                            color:#6e7681;text-align:center;padding:10px;">
                    No mission plan received from the vehicle ({len(route)} distinct point(s)).<br>
                    Upload a mission and read it back in Mission Planner (Read WPs) so the IDS sees MISSION_ITEM_INT.
                </div>
                """, unsafe_allow_html=True)

    
    # =========================================================================
    # LOWER SECTION: ALERT FEED, TIMELINE, DETECTION ACTIVITY
    # =========================================================================
    
    feed_col, timeline_col, activity_col = st.columns([2, 1.5, 1])
    
    # Alert Feed
    with feed_col:
        st.markdown(f"""
        <div style="color:#6e7681;font-family:'Courier New',monospace;
                    border-bottom:1px solid #202b3d;padding-bottom:5px;margin-bottom:10px;">
            ALERT HISTORY ({counts['history']}) <span style="font-size:0.7rem;">newest first · click for details</span>
        </div>
        """, unsafe_allow_html=True)

        # API returns alerts oldest-first; show the newest 10.
        alerts_list = list(reversed(alerts_data.get("alerts", [])))
        unacked_ids = {t.get("alert_id") for t in active_threats}

        if alerts_list:
            for alert in alerts_list[:10]:
                severity = alert.get("severity", "LOW")
                rule_id = alert.get("rule_id", "—")
                timestamp = alert.get("timestamp", 0)
                alert_id = alert.get("alert_id", "")
                description = alert.get("description") or alert.get("title", "—")
                ack = "" if alert_id in unacked_ids else "  ✓ack"

                # Toggle: clicking the open alert again closes it. Only the id
                # is stored; details are re-read from each poll.
                st.button(f"{format_ts(timestamp)}  {severity}  {rule_id}  {description}{ack}",
                          key=f"alert_{alert_id}", use_container_width=True,
                          on_click=_select_alert, args=(live, alert_id))
            if len(alerts_list) > 10:
                st.caption(f"Showing newest 10 of {len(alerts_list)}.")
        elif "alerts" not in (live.get("fetched_at") or {}):
            st.warning("Alert list unavailable: the /api/ids/alerts request has not succeeded.")
        else:
            st.info("No alerts raised in this IDS session.")

        # Inline incident details (no overlay, no page-level rerun)
        selected_id = live.get("selected_alert_id")
        if selected_id:
            selected_alert = next((a for a in alerts_list if a.get("alert_id") == selected_id), None)
            if selected_alert is None:
                live["selected_alert_id"] = None
            else:
                _render_incident_details(selected_alert, client, live, link_ok)
    
    # Timeline
    with timeline_col:
        st.markdown("""
        <div style="color:#6e7681;font-family:'Courier New',monospace;
                    border-bottom:1px solid #202b3d;padding-bottom:5px;margin-bottom:10px;">
            TELEMETRY / SECURITY TIMELINE
        </div>
        """, unsafe_allow_html=True)
        
        events_list = events_data.get("events", [])
        
        if events_list:
            for ev in events_list[:15]:
                ev_type = ev.get("event_type", "—")
                timestamp = ev.get("timestamp", 0)
                severity = ev.get("severity", "INFO")
                
                if severity == "INFO":
                    icon = "✓"
                    icon_color = "#00ff88"
                elif severity == "WARNING":
                    icon = "⚠"
                    icon_color = "#f1c40f"
                else:
                    icon = "●"
                    icon_color = "#ff3333"
                
                st.markdown(f"""
                <div style="display:flex;justify-content:space-between;align-items:center;
                            padding:4px 0;border-bottom:1px solid rgba(255,255,255,0.05);
                            font-family:'Courier New',monospace;font-size:0.85rem;">
                    <span style="color:#6e7681;">{format_ts(timestamp)}</span>
                    <span style="color:#c9d1d9;">{ev_type}</span>
                    <span style="color:{icon_color};">{icon}</span>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.info("No events received yet.")
    
    # Detection Activity
    with activity_col:
        st.markdown("""
        <div style="color:#6e7681;font-family:'Courier New',monospace;
                    border-bottom:1px solid #202b3d;padding-bottom:5px;margin-bottom:10px;">
            DETECTION ACTIVITY
        </div>
        """, unsafe_allow_html=True)
        
        rules = rules_data.get("rules", [])
        
        if rules:
            for rule in rules:
                rule_id = rule.get("rule_id", "—")
                category = rule.get("category", "—")
                # API "active" = the rule has fired at least once this session.
                fired = int(rule.get("alert_count") or 0)
                status_color = COLOR_WARN if fired else COLOR_OK
                status_text = f"FIRED ×{fired}" if fired else "CLEAR"
                
                st.markdown(f"""
                <div style="display:flex;justify-content:space-between;align-items:center;
                            padding:4px 0;border-bottom:1px solid rgba(255,255,255,0.05);
                            font-family:'Courier New',monospace;font-size:0.85rem;">
                    <span style="color:#c9d1d9;">{rule_id} {category}</span>
                    <span style="color:{status_color};font-weight:bold;">{status_text}</span>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.info("No rule data available.")
    
    # =========================================================================
    # SYSTEM HEALTH FOOTER
    # =========================================================================
    
    dropped = listener_stats.get("events_dropped", 0)
    queue_size = listener_stats.get("queue_size", 0)
    queue_max = listener_stats.get("queue_maxsize", 0)
    errors = listener_stats.get("errors", 0)
    
    st.markdown(f"""
    <div style="display:flex;justify-content:space-between;
                font-family:'Courier New',monospace;font-size:0.8rem;
                color:#6e7681;padding:5px 10px;margin-top:8px;
                background:#121822;border:1px solid #202b3d;border-radius:4px;">
        <span>EVENTS {message_count}</span>
        <span>DROPPED {dropped}</span>
        <span>ERRORS {errors}</span>
        <span>QUEUE {queue_size}/{queue_max}</span>
        <span>UPTIME {format_age(listener_uptime)}</span>
    </div>
    """, unsafe_allow_html=True)
    
    # Last update
    last_update = live["last_poll"]
    if last_update > 0:
        st.caption(f"Last update: {format_age(last_update)} ago")


def _render_detection_evidence(threats: list, telemetry: dict) -> None:
    """Render detection evidence panel for active threats."""
    for threat in threats[:2]:  # Show top 2
        rule_id = threat.get("rule_id", "—")
        title = threat.get("title", "—")
        category = threat.get("category", "—")
        severity = threat.get("severity", "HIGH")
        sev_color = SEVERITY_COLORS.get(severity, "#ff3333")
        confidence = threat.get("confidence", 0.0)
        indicators = threat.get("indicators", [])
        evidence_ids = threat.get("evidence_ids", [])
        detection_latency = threat.get("detection_latency_ms", 0.0)
        
        st.markdown(f"""
        <div style="border-left:4px solid #ff3333;
                    background:linear-gradient(90deg, rgba(255,51,51,0.05) 0%, transparent 50%);
                    padding:10px 15px;margin:8px 0;">
            <div style="font-weight:bold;font-size:1.1rem;color:#c9d1d9;">{rule_id} — {title}</div>
            <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:10px 0;
                        background:rgba(0,0,0,0.3);padding:10px;border-radius:4px;
                        font-family:'Courier New',monospace;font-size:0.85rem;">
                <div><div style="color:#6e7681;">Confidence</div>
                    <div style="color:{sev_color};">{confidence * 100:.0f}%</div></div>
                <div><div style="color:#6e7681;">Category</div>
                    <div style="color:#c9d1d9;">{category}</div></div>
                <div><div style="color:#6e7681;">Severity</div>
                    <div style="color:{sev_color};">{severity}</div></div>
                <div><div style="color:#6e7681;">Latency</div>
                    <div style="color:#c9d1d9;">{detection_latency:.2f} ms</div></div>
            </div>
            <div style="color:#6e7681;font-family:'Courier New',monospace;font-size:0.85rem;">
                VERIFIED:
                {''.join(f'<span style="color:#ff3333;margin-right:15px;">✓ {ind}</span>' for ind in indicators[:3])}
            </div>
        </div>
        """, unsafe_allow_html=True)


def _select_alert(live: dict, alert_id: Optional[str]) -> None:
    """Button callback: open (or, if already open, close) an alert's details."""
    live["selected_alert_id"] = None if alert_id is None or live.get("selected_alert_id") == alert_id else alert_id


def _render_incident_details(alert: dict, client: LiveClient, live: dict, link_ok: bool) -> None:
    """Inline incident detail panel for the selected alert.

    Rendered in normal page flow with native widgets (no fixed-position
    overlay), so the rest of the dashboard stays usable and keeps updating.
    """
    alert_id = alert.get("alert_id", "")
    severity = alert.get("severity", "—")
    sev_color = SEVERITY_COLORS.get(severity, COLOR_BAD)
    confidence = alert.get("confidence") or 0.0
    acked = not any(t.get("alert_id") == alert_id
                    for t in (live.get("threats") or {}).get("threats", []))
    status_text, status_color = ("ACKNOWLEDGED", "#6e7681") if acked else ("UNACKNOWLEDGED", COLOR_BAD)
    link_text, link_color = ("CONNECTED", COLOR_OK) if link_ok else ("NOT HEALTHY", COLOR_BAD)
    supporting = alert.get("supporting_data") or {}
    risk_at_alert = supporting.get("risk_score")
    risk_at_alert_text = f"{float(risk_at_alert):.1f} ({supporting.get('risk_level', '—')})" \
        if risk_at_alert is not None else "—"
    indicators = "".join(f"<div>• {ind}</div>" for ind in (alert.get("indicators") or []))

    with st.container(border=True):
        head, close = st.columns([5, 1], vertical_alignment="center")
        with head:
            st.markdown(f"<span style='font-weight:bold;color:{sev_color};'>INCIDENT {alert_id} — "
                        f"{alert.get('rule_id', '—')} {severity}</span>", unsafe_allow_html=True)
        with close:
            # on_click runs before the rerun, so the panel is gone immediately.
            st.button("✕", key="incident_close", help="Close incident details",
                      on_click=_select_alert, args=(live, None))
        st.markdown(f"""
        <div style="display:grid;grid-template-columns:auto 1fr;gap:4px 14px;
                    font-family:'Courier New',monospace;font-size:0.85rem;">
            <div style="color:#6e7681;">Title</div><div style="color:#c9d1d9;">{alert.get('title', '—')}</div>
            <div style="color:#6e7681;">Description</div><div style="color:#c9d1d9;">{alert.get('description', '—')}</div>
            <div style="color:#6e7681;">Category</div><div style="color:#c9d1d9;">{alert.get('category', '—')}</div>
            <div style="color:#6e7681;">Detector</div><div style="color:#c9d1d9;">{alert.get('detector', '—')}</div>
            <div style="color:#6e7681;">Detected</div><div style="color:#c9d1d9;">{format_ts(alert.get('timestamp', 0))}</div>
            <div style="color:#6e7681;">Flight phase</div><div style="color:#c9d1d9;">{alert.get('flight_phase', '—')}</div>
            <div style="color:#6e7681;">Confidence</div><div style="color:#c9d1d9;">{confidence * 100:.0f}%</div>
            <div style="color:#6e7681;">Risk at alert</div><div style="color:#c9d1d9;">{risk_at_alert_text}</div>
            <div style="color:#6e7681;">Status</div><div style="color:{status_color};">{status_text}</div>
            <div style="color:#6e7681;">MAVLink (now)</div><div style="color:{link_color};">{link_text}</div>
            <div style="color:#6e7681;">Action</div><div style="color:#c9d1d9;">{alert.get('recommended_action') or '—'}</div>
        </div>
        <div style="margin-top:8px;font-family:'Courier New',monospace;font-size:0.85rem;color:#c9d1d9;">
            <div style="color:#6e7681;">Indicators</div>{indicators or '—'}
        </div>
        """, unsafe_allow_html=True)
        if not acked:
            if st.button("Acknowledge", key="incident_ack"):
                result = client.acknowledge(alert_id)
                if result and result.get("status") == "acknowledged":
                    st.caption("Acknowledged; status updates on the next poll.")
                else:
                    st.caption("Acknowledge failed (API unreachable?).")
        triage_fn = getattr(client, "triage_alert", None)
        if callable(triage_fn):
            with st.expander("SOC Triage & Analyst Note", expanded=False):
                t_col1, t_col2 = st.columns([1, 2])
                with t_col1:
                    new_status = st.selectbox(
                        "Status",
                        ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"],
                        key=f"triage_status_{alert_id}",
                    )
                with t_col2:
                    note = st.text_input("Analyst note", key=f"triage_note_{alert_id}")
                if st.button("Save Triage", key=f"triage_save_{alert_id}"):
                    res = triage_fn(alert_id, new_status, note=note)
                    if res and res.get("status") == "updated":
                        st.success(f"Alert {alert_id} set to {new_status}.")
                    else:
                        st.warning("Triage update failed (API unreachable?).")


# ---------------------------------------------------------------------------
# Page: Replay / Demo
# ---------------------------------------------------------------------------

def render_replay_page() -> None:
    """Live monitoring dashboard — scenario replay with real-time predictions."""
    st.header("Replay / Demo")

    # -- sidebar controls -------------------------------------------------
    scenario_names = scenario_options()
    chosen_name = st.selectbox("Scenario", scenario_names, index=0)
    config, factory = resolve_scenario(chosen_name)

    if config is None:
        st.error("Could not resolve scenario — check registration.")
        return

    st.caption(f"{config.scenario_id} · {config.description}")
    st.caption(f"Expected: {', '.join(config.expected_alerts) or '(none)'}")

    col_ctrl, col_info = st.columns([1, 2])
    with col_ctrl:
        record_count = st.number_input(
            "Event budget", min_value=50, value=2000, step=100, key="monitor_events"
        )
        speed = st.select_slider(
            "Replay speed",
            options=["0.5×", "1×", "2×", "4×", "Real-time"],
            value="1×",
            key="monitor_speed",
        )
        delay_map = {"0.5×": 0.20, "1×": 0.10, "2×": 0.05, "4×": 0.025, "Real-time": 0.0}
        event_delay = delay_map[speed]

        c1, c2 = st.columns(2)
        start_btn = c1.button("▶ Start replay", use_container_width=True, key="monitor_start")
        stop_btn = c2.button("■ Stop", use_container_width=True, key="monitor_stop")

    # -- state initialisation ---------------------------------------------
    if "monitor" not in st.session_state:
        st.session_state.monitor = {
            "controller": None,
            "thread": None,
            "events_processed": 0,
            "alerts": [],
            "rule_hits": {},
            "rule_times": {},
            "path": [],
            "running": False,
            "done": False,
            "engine": None,
        }

    mon = st.session_state.monitor

    # -- start / stop logic -----------------------------------------------
    if start_btn and not mon["running"]:
        ids = IDSEngine()
        controller = ReplayController(ids)
        mon["engine"] = ids
        mon["controller"] = controller
        mon["running"] = True
        mon["done"] = False
        mon["events_processed"] = 0
        mon["alerts"] = []
        mon["rule_hits"] = {}
        mon["rule_times"] = {}
        mon["path"] = []
        thread = threading.Thread(
            target=controller.run,
            args=(factory, time.time(), record_count, event_delay),
            daemon=True,
        )
        mon["thread"] = thread
        thread.start()
        st.rerun()

    if stop_btn and mon["running"]:
        mon["controller"].running = False
        mon["running"] = False
        st.rerun()

    # -- wait for thread to finish (non-blocking poll) -------------------
    if mon["running"] and mon["thread"] is not None:
        mon["thread"].join(timeout=0.05)

    if mon["done"] and mon["running"]:
        mon["running"] = False

    # -- read live state -------------------------------------------------
    ids = mon["engine"] if mon["engine"] else IDSEngine()
    if mon["controller"] is not None:
        ctrl = mon["controller"]
        events_processed = ctrl.total_events
        alerts = ctrl.alerts
        rule_hits = dict(ctrl.rule_hits)
        rule_times = dict(ctrl.rule_times)
        path = list(ctrl.path)
    else:
        events_processed = 0
        alerts = []
        rule_hits = {}
        rule_times = {}
        path = []

    mon["events_processed"] = events_processed
    mon["alerts"] = alerts
    mon["rule_hits"] = rule_hits
    mon["rule_times"] = rule_times
    mon["path"] = path

    risk = float(ids.fusion.current_risk) if ids else 0.0
    risk_level = str(ids.get_status().get("risk_level", "LOW")) if ids else "LOW"
    alert_count = int(ids.alert_count) if ids else 0

    # -- layout -----------------------------------------------------------
    status_color = RISK_COLORS.get(risk_level, "#6e7681")

    # top row: risk meter + status cards
    r1c1, r1c2, r1c3, r1c4 = st.columns(4)
    with r1c1:
        st.markdown(f"""
        <div style="background:{status_color};color:white;border-radius:12px;
                    padding:18px;text-align:center;min-height:100px;">
          <div style="font-size:11px;opacity:0.85;letter-spacing:1px;text-transform:uppercase;">
            Current Risk
          </div>
          <div style="font-size:48px;font-weight:700;line-height:1.1;margin-top:4px;">
            {risk:.0f}
          </div>
          <div style="font-size:13px;font-weight:600;margin-top:2px;">{risk_level}</div>
        </div>
        """, unsafe_allow_html=True)

    with r1c2:
        st.metric("Events processed", events_processed)
    with r1c3:
        st.metric("Alerts generated", alert_count)
    with r1c4:
        det_rate = alert_count / max(events_processed, 1)
        st.metric("Detection rate", f"{det_rate:.3f} ({det_rate*100:.1f}%)")

    # connection / scenario status bar
    state_label = "🔴 replay stopped" if (mon["done"] and not mon["running"]) else (
        "🟢 replaying" if mon["running"] else "⚪ idle"
    )
    st.markdown(
        f"""<div style="background:#1e1e2e;border-left:4px solid {status_color};
           padding:8px 12px;border-radius:4px;font-size:13px;">
          <b>Status:</b> {state_label} &nbsp;|&nbsp;
          <b>Scenario:</b> {chosen_name} &nbsp;|&nbsp;
          <b>Rules active:</b> R001–R014
        </div>""",
        unsafe_allow_html=True,
    )

    # alert feed
    st.subheader("Alert Feed (newest first)")
    if alerts:
        alert_df_cols = ["severity", "rule_id", "category", "title", "confidence", "timestamp"]
        alert_display = []
        for a in alerts[:80]:
            alert_display.append({
                "severity": a["severity"],
                "rule": a["rule_id"],
                "category": a["category"],
                "title": a["title"],
                "conf": f"{a['confidence']*100:.0f}%",
                "t": f"{a['timestamp']:.1f}s",
            })
        st.dataframe(
            alert_display,
            column_config={
                "severity": st.column_config.TextColumn("Sev.", width="small"),
                "rule": st.column_config.TextColumn("Rule", width="small"),
                "category": st.column_config.TextColumn("Category", width="medium"),
                "title": st.column_config.TextColumn("Description", width="large"),
                "conf": st.column_config.TextColumn("Conf.", width="small"),
                "t": st.column_config.TextColumn("Time", width="small"),
            },
            hide_index=True,
            use_container_width=True,
        )
        if len(alerts) > 80:
            st.caption(f"Showing 80 of {len(alerts)} alerts — full list captured on completion.")
    else:
        if mon["done"]:
            st.info("No alerts fired during this replay.")
        elif mon["running"]:
            st.info("Waiting for alerts…")
        else:
            st.info("Press ▶ Start replay to begin.")

    # rule triage
    if rule_hits:
        st.subheader("Rule Triage")
        triage = []
        for rid in sorted(rule_hits.keys()):
            first = rule_times.get(rid, 0.0)
            triage.append({
                "rule": rid,
                "hits": rule_hits[rid],
                "first_at": f"{first:.1f}s",
            })
        st.table(triage)

    # GPS flight map (only meaningful if we have path data)
    if path:
        st.subheader("Flight Path")
        lats = [p[0] for p in path]
        lons = [p[1] for p in path]
        if len(lats) >= 2:
            m = folium.Map(location=[sum(lats)/len(lats), sum(lons)/len(lons)], zoom_start=14)
            # trail
            trail_coords = [(p[0], p[1]) for p in path]
            folium.PolyLine(trail_coords, color="#00e6e6", weight=2.5, opacity=0.8).add_to(m)
            # start marker
            folium.Marker(
                trail_coords[0],
                popup="Start",
                icon=folium.Icon(color="green", icon="play", prefix="fa"),
            ).add_to(m)
            # end marker (coloured by current risk)
            end_color = RISK_COLORS.get(risk_level, "#6e7681")
            folium.Marker(
                trail_coords[-1],
                popup=f"Current · Risk {risk:.0f} ({risk_level})",
                icon=folium.Icon(color="red" if risk_level in ("HIGH","CRITICAL") else "blue",
                                  icon="circle", prefix="fa"),
            ).add_to(m)
            st_folium(m, width="100%", height=420)
        else:
            st.info("Path data arriving…")


# ---------------------------------------------------------------------------
# Page: Benchmark
# ---------------------------------------------------------------------------

def render_benchmark_page() -> None:
    """Benchmark results table loaded from runs/benchmark/results.jsonl."""
    st.header("Benchmark Results")
    rows_raw = load_benchmark_results()
    rows = [r for r in rows_raw if r is not None]
    if not rows:
        st.info(
            "No benchmark results yet. Generate them with:\n"
            "```\nvenv\\Scripts\\python.exe main.py benchmark\n```"
        )
        return

    total = len(rows)
    acc_values = [r["accuracy"] for r in rows if r.get("accuracy") is not None]
    fpr_values = [r.get("fpr") for r in rows if r.get("fpr") is not None]
    acc = sum(acc_values) / len(acc_values) if acc_values else 0.0
    fpr = sum(fpr_values) / len(fpr_values) if fpr_values else 0.0
    tp = sum(r.get("true_positives", 0) or 0 for r in rows)
    fp_ = sum(r.get("false_positives", 0) or 0 for r in rows)
    tn_ = sum(r.get("true_negatives", 0) or 0 for r in rows)
    fn_ = sum(r.get("false_negatives", 0) or 0 for r in rows)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Accuracy", f"{acc*100:.1f}%", delta="target ≥90%")
    c2.metric("False Positive Rate", f"{fpr*100:.2f}%", delta="target ≤1%")
    c3.metric("True Positives", tp)
    c4.metric("False Negatives", fn_)

    table_rows = []
    for r in rows:
        acc_val = r.get("accuracy")
        fpr_val = r.get("fpr")
        cpu_val = r.get("cpu_percent")
        ram_val = r.get("memory_mb")
        tput_val = r.get("throughput_eps")
        table_rows.append({
            "ID": r.get("scenario_id", ""),
            "Scenario": r.get("scenario_name", ""),
            "Expected rules": ", ".join(r.get("expected_alerts") or []),
            "Rules hit": ", ".join(r.get("rule_hits") or []),
            "Accuracy": f"{acc_val*100:.0f}%" if acc_val is not None else "—",
            "FPR": f"{fpr_val*100:.0f}%" if fpr_val is not None else "—",
            "TP": r.get("true_positives", 0) or 0,
            "FP": r.get("false_positives", 0) or 0,
            "FN": r.get("false_negatives", 0) or 0,
            "CPU%": f"{cpu_val:.1f}" if cpu_val is not None else "—",
            "RAM MB": f"{ram_val:.0f}" if ram_val is not None else "—",
            "Throughput": f"{tput_val:.0f} eps" if tput_val is not None else "—",
        })
    st.dataframe(
        table_rows,
        column_config={
            "ID": st.column_config.TextColumn("ID", width="small"),
            "Scenario": st.column_config.TextColumn("Scenario"),
            "Expected rules": st.column_config.TextColumn("Expected", width="medium"),
            "Rules hit": st.column_config.TextColumn("Hit", width="medium"),
            "Accuracy": st.column_config.TextColumn("Acc.", width="small"),
            "FPR": st.column_config.TextColumn("FPR", width="small"),
            "TP": st.column_config.NumberColumn("TP", width="small"),
            "FP": st.column_config.NumberColumn("FP", width="small"),
            "FN": st.column_config.NumberColumn("FN", width="small"),
            "CPU%": st.column_config.TextColumn("CPU%", width="small"),
            "RAM MB": st.column_config.TextColumn("RAM", width="small"),
            "Throughput": st.column_config.TextColumn("Throughput", width="medium"),
        },
        hide_index=True,
        use_container_width=True,
    )

    st.caption("Metrics include VAYU-X efficiency fields: CPU%, RAM MB, throughput (events/sec), and reproducibility flag.")


# ---------------------------------------------------------------------------
# Page: SOC Center
# ---------------------------------------------------------------------------

def render_soc_center_page() -> None:
    """SOC Analyst Operations Center — correlated incidents, triage, sensor switching, exports."""
    st.header("SOC Operations Center")

    live = st.session_state.setdefault("live", {"client": LiveClient(), "last_poll": 0, "selected_alert_id": None})
    client: LiveClient = live["client"]

    summary = client.get_soc_summary() or {}
    if not summary:
        st.warning(f"SOC API unreachable at {API_BASE}. Start the API server with `python main.py live-api`.")
        return

    inc_counts = summary.get("incident_status") or {}
    k1, k2, k3, k4, k5, k6 = st.columns(6)
    k1.metric("Open Incidents", inc_counts.get("OPEN", 0))
    k2.metric("Investigating", inc_counts.get("INVESTIGATING", 0))
    k3.metric("Resolved / FP", inc_counts.get("RESOLVED", 0) + inc_counts.get("FALSE_POSITIVE", 0))
    k4.metric("Event Rate", f"{summary.get('event_rate_eps', 0.0):.1f} ev/s")
    k5.metric("Avg Latency", f"{summary.get('avg_detection_latency_ms', 0.0):.2f} ms")
    k6.metric("Risk Posture", f"{summary.get('risk_score', 0.0):.0f} ({summary.get('risk_level', 'LOW')})")

    # Sensor / Target Management + Damn Vulnerable Drone quick presets
    with st.expander("Sensor Feed & Target Integration (SITL / Damn Vulnerable Drone)", expanded=True):
        s_col1, s_col2, s_col3 = st.columns([2, 2, 1])
        with s_col1:
            preset = st.selectbox(
                "Target Preset",
                [
                    "DVD SOC IDS Telemetry Tap (udp:0.0.0.0:14550)",
                    "DVD Companion MAVLink Router (tcp:127.0.0.1:5760)",
                    "DVD Flight Controller SITL (tcp:127.0.0.1:5762)",
                    "DVD GCS MAVProxy (udp:127.0.0.1:14551)",
                    "DVD QGroundControl Link (udp:127.0.0.1:14555)",
                    "DVD Companion MAVLink (udp:127.0.0.1:14540)",
                    "DVD MAVROS Bridge (udp:127.0.0.1:14560)",
                    "Custom",
                ],
            )
            preset_map = {
                "DVD SOC IDS Telemetry Tap (udp:0.0.0.0:14550)": "udp:0.0.0.0:14550",
                "DVD Companion MAVLink Router (tcp:127.0.0.1:5760)": "tcp:127.0.0.1:5760",
                "DVD Flight Controller SITL (tcp:127.0.0.1:5762)": "tcp:127.0.0.1:5762",
                "DVD GCS MAVProxy (udp:127.0.0.1:14551)": "udp:127.0.0.1:14551",
                "DVD QGroundControl Link (udp:127.0.0.1:14555)": "udp:127.0.0.1:14555",
                "DVD Companion MAVLink (udp:127.0.0.1:14540)": "udp:127.0.0.1:14540",
                "DVD MAVROS Bridge (udp:127.0.0.1:14560)": "udp:127.0.0.1:14560",
            }
            default_conn = preset_map.get(preset, summary.get("active_source") or "udp:0.0.0.0:14550")
        with s_col2:
            conn_input = st.text_input("Connection String", value=default_conn)
        with s_col3:
            st.markdown("<div style='height:26px'></div>", unsafe_allow_html=True)
            if st.button("Switch Sensor", use_container_width=True):
                res = client.switch_source(conn_input.strip(), drone_id="UAV-01")
                if res:
                    st.success(f"Switched live listener to {conn_input}")
                else:
                    st.error("Failed to switch sensor source.")
        st.caption(
            f"Active feed: `{summary.get('active_source') or 'unconfigured'}` · "
            "DVD Simulator Console: `http://localhost:8000` · DVD Companion Computer: `http://localhost:3000`"
        )

    # Wired Damn Vulnerable Drone Ports & Live Attack Execution
    with st.expander("Damn Vulnerable Drone (DVD) Serving Ports & Live Attack Scenarios", expanded=True):
        dvd_status = client.get_dvd_status() or {}
        ports = dvd_status.get("ports") or []
        if ports:
            st.dataframe(
                [
                    {
                        "Service": p["service"],
                        "Proto": p["proto"],
                        "Port": p["port"],
                        "Host Target": p["target"],
                        "Role": p.get("role", ""),
                        "Status": "ONLINE" if p["reachable"] else "OFFLINE",
                    }
                    for p in ports
                ],
                hide_index=True,
                use_container_width=True,
            )
        a_col1, a_col2 = st.columns([2, 1])
        with a_col1:
            attack_choice = st.selectbox(
                "DVD Attack Scenario (executes against live DVD containers)",
                [
                    "dvd-mode-injection",
                    "dvd-rth-override",
                    "dvd-param-tamper",
                    "dvd-gps-spoof",
                ],
            )
        with a_col2:
            st.markdown("<div style='height:26px'></div>", unsafe_allow_html=True)
            if st.button("Execute DVD Attack", use_container_width=True):
                res = client.run_dvd_attack(attack_choice)
                if res and res.get("status") == "executed":
                    st.warning(f"Executed `{attack_choice}` -> expected SOC rule `{res.get('expected_rule')}`")
                else:
                    st.error(f"Attack failed: {(res or {}).get('detail', 'check DVD stage 1 status')}")

    # Filter & Export bar
    f1, f2, f3, f4 = st.columns([1.2, 1.2, 1.2, 1.2])
    with f1:
        status_filter = st.selectbox("Status Filter", ["ALL", "OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"])
    with f2:
        sev_filter = st.selectbox("Severity Filter", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
    with f3:
        csv_data = client.export_soc_report("csv") or ""
        st.download_button(
            "Export CSV",
            data=csv_data,
            file_name="aeroshield-soc-incidents.csv",
            mime="text/csv",
            disabled=not bool(csv_data),
            use_container_width=True,
        )
    with f4:
        json_data = client.export_soc_report("json") or ""
        st.download_button(
            "Export JSON",
            data=json_data,
            file_name="aeroshield-soc-report.json",
            mime="application/json",
            disabled=not bool(json_data),
            use_container_width=True,
        )

    incidents_payload = client.get_soc_incidents(status=status_filter, severity=sev_filter) or {}
    incidents = incidents_payload.get("incidents") or []

    if not incidents:
        st.info("No correlated incidents match the current filter.")
    else:
        rows = [
            {
                "Incident": inc["incident_id"],
                "Rule": inc["rule_id"],
                "Tactic": inc["tactic"],
                "Severity": inc["highest_severity"],
                "Status": inc["status"],
                "Hits": inc["count"],
                "Avg Latency (ms)": inc["avg_latency_ms"],
                "Last Seen": format_ts(inc["last_seen"]),
                "Description": inc["latest_description"],
            }
            for inc in incidents
        ]
        st.dataframe(rows, hide_index=True, use_container_width=True)

        st.subheader("Incident Triage Workbench")
        inc_options = {f"{inc['incident_id']} — {inc['tactic']} ({inc['highest_severity']}, {inc['status']})": inc for inc in incidents}
        chosen_label = st.selectbox("Select Incident", list(inc_options.keys()))
        chosen = inc_options[chosen_label]
        st.markdown(f"**Technique:** `{chosen['technique']}`  \n**Playbook:** {chosen['playbook']}")

        w1, w2, w3 = st.columns([1, 2, 1])
        with w1:
            triage_status = st.selectbox(
                "Set Status",
                ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"],
                index=["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"].index(chosen["status"])
                if chosen["status"] in ("OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE") else 0,
                key="soc_workbench_status",
            )
        with w2:
            triage_note = st.text_input("Investigation Note", key="soc_workbench_note")
        with w3:
            st.markdown("<div style='height:26px'></div>", unsafe_allow_html=True)
            if st.button("Apply Triage", use_container_width=True):
                res = client.triage_alert(chosen["latest_alert_id"], triage_status, note=triage_note)
                if res and res.get("status") == "updated":
                    st.success(f"Updated {chosen['latest_alert_id']} -> {triage_status}")
                    st.rerun()
                else:
                    st.error("Failed to apply triage.")

        if chosen.get("notes"):
            st.markdown("**Analyst Audit Trail:**")
            for entry in chosen["notes"]:
                st.caption(f"[{format_ts(entry['timestamp'])}] {entry['analyst']}: {entry['note']}")

    # Breakdowns
    b1, b2 = st.columns(2)
    with b1:
        st.subheader("Alerts by Category")
        st.json(summary.get("alerts_by_category") or {})
    with b2:
        st.subheader("Alerts by Rule")
        st.json(summary.get("alerts_by_rule") or {})


# ---------------------------------------------------------------------------
# Page: DVD Ports & Lab
# ---------------------------------------------------------------------------

def render_dvd_ports_page() -> None:
    """Damn Vulnerable Drone Serving Ports, QGroundControl, Stages & Live Attacks."""
    st.header("Damn Vulnerable Drone (DVD) — Serving Ports & Lab")

    live = st.session_state.setdefault("live", {"client": LiveClient(), "last_poll": 0, "selected_alert_id": None})
    client: LiveClient = live["client"]

    dvd_status = client.get_dvd_status() or {}
    if not dvd_status:
        st.warning(f"AeroShield API unreachable at {API_BASE}.")
        return

    ports = dvd_status.get("ports") or []
    sim_url = dvd_status.get("simulator_url", "http://127.0.0.1:8000")
    comp_url = dvd_status.get("companion_url", "http://127.0.0.1:3000")
    active_src = dvd_status.get("active_ids_source") or "unconfigured"

    m1, m2, m3, m4, m5 = st.columns(5)
    online_cnt = sum(1 for p in ports if p.get("reachable"))
    m1.metric("DVD Ports Online", f"{online_cnt}/{len(ports)}")
    m2.metric("Active IDS Feed", active_src)
    m3.metric("Simulator Console", ":8000")
    m4.metric("Gazebo 3D (gzweb)", ":8080")
    m5.metric("Companion Web UI", ":3000")

    st.markdown(
        f"**Web Consoles:** [DVD Simulator (`{sim_url}`)]({sim_url}) · "
        f"[Gazebo 3D (`http://127.0.0.1:8080`)](http://127.0.0.1:8080) · "
        f"[DVD Companion (`{comp_url}`)]({comp_url}) · "
        f"[AeroShield API Docs (`{API_BASE}/docs`)]({API_BASE}/docs)"
    )

    st.subheader("All DVD & AeroShield Serving Ports")
    all_rows = [
        {
            "Service": p["service"],
            "Proto": p["proto"],
            "Port": p["port"],
            "Endpoint": p["target"],
            "MAVLink Feed": p.get("mavlink_conn") or "—",
            "Role": p.get("role", ""),
            "Status": "ONLINE" if p.get("reachable") else "OFFLINE",
        }
        for p in ports
    ] + [
        {
            "Service": "AeroShield SOC FastAPI",
            "Proto": "HTTP",
            "Port": 5000,
            "Endpoint": API_BASE,
            "MAVLink Feed": "—",
            "Role": "SOC IDS REST API & Triage Engine",
            "Status": "ONLINE",
        },
        {
            "Service": "AeroShield SOC Dashboard",
            "Proto": "HTTP",
            "Port": 8501,
            "Endpoint": "http://127.0.0.1:8501",
            "MAVLink Feed": "—",
            "Role": "SOC Operator Console (Streamlit)",
            "Status": "ONLINE",
        },
    ]
    st.dataframe(all_rows, hide_index=True, use_container_width=True)

    # Quick-connect to any MAVLink-capable DVD port
    mav_ports = [p for p in ports if p.get("mavlink_conn")]
    if mav_ports:
        st.subheader("Connect AeroShield IDS to DVD Port")
        p_col1, p_col2 = st.columns([3, 1])
        with p_col1:
            options = {f"{p['service']} — {p['mavlink_conn']}": p["mavlink_conn"] for p in mav_ports}
            chosen = st.selectbox("Select DVD MAVLink Port", list(options.keys()), key="dvd_port_select")
        with p_col2:
            st.markdown("<div style='height:26px'></div>", unsafe_allow_html=True)
            if st.button("Monitor Selected Port", use_container_width=True):
                res = client.switch_source(options[chosen], drone_id="UAV-01")
                if res:
                    st.success(f"IDS now monitoring {options[chosen]}")
                else:
                    st.error("Failed to switch IDS feed.")

    st.subheader("DVD Flight Stage, QGroundControl & Telemetry Wiring")
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    if c1.button("Stage 1: Boot", use_container_width=True):
        st.info((client.trigger_dvd_stage("stage1") or {}).get("message", "Triggered stage1"))
    if c2.button("Stage 2: Takeoff", use_container_width=True):
        st.info((client.trigger_dvd_stage("stage2") or {}).get("message", "Triggered stage2"))
    if c3.button("Stage 3: Auto", use_container_width=True):
        st.info((client.trigger_dvd_stage("stage3") or {}).get("message", "Triggered stage3"))
    if c4.button("Stage 4: RTL", use_container_width=True):
        st.info((client.trigger_dvd_stage("stage4") or {}).get("message", "Triggered stage4"))
    if c5.button("Launch QGC", use_container_width=True):
        res = client.launch_dvd_qgc() or {}
        st.info(res.get("message") or res.get("detail") or "QGC requested")
    if c6.button("Wire UDP Links", use_container_width=True):
        res = client.wire_dvd_telemetry() or {}
        st.success(f"Telemetry wired: {res.get('status', 'ok')}")

    st.subheader("Execute Live DVD Attack Scenario")
    a1, a2 = st.columns([3, 1])
    with a1:
        atk = st.selectbox(
            "DVD Attack Scenario",
            ["dvd-mode-injection", "dvd-rth-override", "dvd-param-tamper", "dvd-gps-spoof"],
            key="dvd_lab_attack",
        )
    with a2:
        st.markdown("<div style='height:26px'></div>", unsafe_allow_html=True)
        if st.button("Launch Attack", key="dvd_lab_launch", use_container_width=True):
            res = client.run_dvd_attack(atk) or {}
            if res.get("status") == "executed":
                st.warning(f"Attack `{atk}` executed on `{res.get('target')}` -> expect `{res.get('expected_rule')}` in SOC Center")
            else:
                st.error(res.get("detail", "Attack failed"))


# ---------------------------------------------------------------------------
# App entry
# ---------------------------------------------------------------------------

PAGES = {
    "Live Operations": render_live_operations_page,
    "SOC Center": render_soc_center_page,
    "DVD Ports & Lab": render_dvd_ports_page,
    "Replay / Demo": render_replay_page,
    "Benchmark": render_benchmark_page,
}


def main() -> None:
    st.set_page_config(page_title="AERO-SHIELD", page_icon="🛸", layout="wide")
    
    # Apply dark theme
    st.markdown(DARK_CSS, unsafe_allow_html=True)
    
    # Sidebar navigation
    st.sidebar.markdown("### AERO-SHIELD")
    st.sidebar.markdown("---")
    
    page = st.sidebar.radio("Navigation", list(PAGES.keys()))
    
    st.sidebar.markdown("---")
    mode_labels = {
        "Live Operations": "LIVE",
        "SOC Center": "SOC",
        "DVD Ports & Lab": "DVD LAB",
        "Replay / Demo": "REPLAY",
        "Benchmark": "BENCHMARK",
    }
    st.sidebar.markdown("**Mode:** " + mode_labels.get(page, "LIVE"))

    if page in ("Live Operations", "SOC Center", "DVD Ports & Lab"):
        st.sidebar.markdown("---")
        st.sidebar.markdown(f"<span style='color:#6e7681;font-size:0.7rem;'>API: {API_BASE}</span>", unsafe_allow_html=True)
        st.sidebar.markdown(f"<span style='color:#6e7681;font-size:0.7rem;'>Poll: {POLL_INTERVAL}s</span>", unsafe_allow_html=True)

    with st.sidebar.expander("🔌 DVD Serving Ports", expanded=False):
        st.markdown(
            "**Simulator:** `:8000`  \n"
            "**Gazebo 3D:** `:8080`  \n"
            "**Companion UI:** `:3000`  \n"
            "**MAVLink TCP:** `:5760`  \n"
            "**FC SITL TCP:** `:5762`  \n"
            "**IDS UDP Tap:** `:14550`  \n"
            "**GCS MAVProxy:** `:14551`  \n"
            "**QGroundControl:** `:14555`  \n"
            "**Comp MAVLink:** `:14540`  \n"
            "**MAVROS UDP:** `:14560`  \n"
            "**RTSP Camera:** `:554`  \n"
            "**Comp SSH:** `:2223`  \n"
            "**Asterix UDP:** `:45454`"
        )
    
    # Diagnostics expander (collapsed by default)
    with st.sidebar.expander("📊 System Diagnostics", expanded=False):
        # main() has no local status; read the last live poll from session
        # state (empty before the Live Operations page has polled the API).
        status = (st.session_state.get("live") or {}).get("status") or {}
        listener_stats = status.get("listener_stats") or {}
        message_count = status.get("message_count", 0)
        dropped = listener_stats.get("events_dropped", 0)
        queue_size = listener_stats.get("queue_size", 0)
        queue_max = listener_stats.get("queue_maxsize", 0)
        errors = listener_stats.get("errors", 0)
        st.markdown(f"**EVENTS:** {message_count}")
        st.markdown(f"**DROPPED:** {dropped}")
        st.markdown(f"**ERRORS:** {errors}")
        st.markdown(f"**QUEUE:** {queue_size}/{queue_max}")
    
    PAGES[page]()


if __name__ == "__main__":
    main()
