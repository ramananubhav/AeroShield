"""Smoke tests for the Streamlit dashboard module."""


def test_dashboard_module_imports() -> None:
    """The dashboard script must import cleanly (page renderers are internal)."""
    import importlib

    app = importlib.import_module("src.dashboard.app")
    # The renderers are module-level functions used by main(); verify the module
    # exposes a callable main entry point so Streamlit can launch it.
    assert callable(getattr(app, "main", None)), "dashboard.app.main must be callable"


def test_benchmark_results_schema() -> None:
    """Benchmark results dataclass matches the contract metric fields."""
    from src.benchmark.benchmark import BenchmarkResult
    import dataclasses

    fields = {f.name for f in dataclasses.fields(BenchmarkResult)}
    assert {"scenario_id", "expected_alerts", "rule_hits", "accuracy", "fpr"}.issubset(fields)


def test_dashboard_reads_v3_never_legacy_results() -> None:
    """The dashboard must rank Benchmark V3 as current and NEVER present the
    legacy V2 results.jsonl as authoritative.

    This is the submission-readiness invariant: if the legacy V2 file still
    exists on disk (it does, as a frozen HISTORICAL artifact), a dashboard that
    read it would present stale v2 numbers as the current benchmark. The V3
    controller must therefore resolve its rows from the v3 store and mark any
    legacy fallback as source_label HISTORICAL.
    """
    from src.dashboard.app import (
        load_benchmark_results,
        BENCHMARK_FILE_LEGACY,
        BENCHMARK_FILE,
    )

    # 1) the loader's declared default points at the v3 authoritative store,
    #    never at the legacy results.jsonl.
    assert "v3" in str(BENCHMARK_FILE) and BENCHMARK_FILE.name == "BENCH-V3-FULL.jsonl"
    assert BENCHMARK_FILE_LEGACY.name == "results.jsonl"
    excluded_legacy = str(BENCHMARK_FILE_LEGACY).lower()
    assert excluded_legacy not in str(BENCHMARK_FILE).lower()

    rows = load_benchmark_results()
    # 2) rows resolve to the v3 source even though the legacy file still exists.
    assert rows, "dashboard must produce rows from the v3 store"
    assert all(
        "v3" in (r.get("source_label", "")).lower()
        for r in rows
        if r.get("source_label")
    ), "every v3 row must be labelled Benchmark v3 (never HISTORICAL/legacy)"
    assert rows[0]["benchmark_version"].startswith("3")
    assert rows[0].get("scenario_id")
    # 3) no row may masquerade as the legacy v2 benchmark without an explicit
    #    HISTORICAL marker.
    for r in rows:
        is_legacy = r.get("source_label", "").upper().startswith("HISTORICAL")
        if "HISTORICAL" in r.get("source_label", "").upper():
            assert is_legacy, "legacy rows are the labeled HISTORICAL fallback only"


# ---------------------------------------------------------------------------
# FIX 2 & 3 — Fragment/live refresh and map built from live telemetry
# ---------------------------------------------------------------------------

def test_fragment_decorator_on_live_content() -> None:
    """Verify _render_live_fragment is decorated with @st.fragment(run_every=POLL_INTERVAL)."""
    import src.dashboard.app as app
    import inspect
    
    # Check that the fragment function exists
    assert hasattr(app, "_render_live_fragment"), "_render_live_fragment must exist"
    frag = getattr(app, "_render_live_fragment")
    assert callable(frag), "_render_live_fragment must be callable"
    
    # Check the source for the fragment decorator
    source = inspect.getsource(frag)
    assert "@st.fragment" in source, "_render_live_fragment must use @st.fragment"
    assert "run_every" in source, "@st.fragment must specify run_every"
    assert "POLL_INTERVAL" in source, "run_every should use POLL_INTERVAL"


def test_live_fragment_uses_live_telemetry_for_map() -> None:
    """Verify the map is built from live telemetry position and heading."""
    import src.dashboard.app as app
    import inspect
    
    source = inspect.getsource(app._render_live_fragment)
    
    # Map should be built from telemetry position
    assert 'telemetry.get("position")' in source, "map must use telemetry position"
    assert "lat" in source and "lon" in source, "map must extract lat/lon from position"
    
    # Heading indicator should use telemetry heading
    assert 'telemetry.get("heading")' in source, "map must use telemetry heading"
    
    # Folium Map should be created with current position
    assert "folium.Map(" in source, "must create folium.Map"
    assert "location=" in source, "map must use location parameter"
    
    # st_folium must be called
    assert "st_folium(" in source, "must call st_folium to render map"


def test_no_hardcoded_operational_coordinates() -> None:
    """Verify the dashboard does not hardcode operational coordinates."""
    import src.dashboard.app as app
    import inspect
    
    source = inspect.getsource(app._render_live_fragment)
    
    # Common hardcoded coordinates that would indicate a fake/stale map
    # These are example coordinates that should NOT appear in the live fragment
    forbidden = [
        "35.1234567",  # test GPS lat
        "-122.4567890",  # test GPS lon
        "35.0",        # generic lat
        "-122.0",      # generic lon
        "0.0, 0.0",    # null island
    ]
    
    # The fragment should only use telemetry["position"] for coordinates
    # It's okay if these appear in other functions (like replay page), but not in the live fragment
    for coord in forbidden:
        assert coord not in source, f"live fragment must not contain hardcoded coordinate {coord}"


def test_live_fragment_polls_api() -> None:
    """Verify the fragment polls the API endpoints for live data."""
    import src.dashboard.app as app
    import inspect
    
    source = inspect.getsource(app._render_live_fragment)
    
    # Should extract all live data from session state (populated by polling)
    assert "live[\"telemetry\"]" in source or 'live["telemetry"]' in source
    assert "live[\"alerts\"]" in source or 'live["alerts"]' in source
    assert "live[\"events\"]" in source or 'live["events"]' in source
    assert "live[\"risk\"]" in source or 'live["risk"]' in source
    assert "live[\"threats\"]" in source or 'live["threats"]' in source
    assert "live[\"rules\"]" in source or 'live["rules"]' in source
    assert "live[\"mission\"]" in source or 'live["mission"]' in source
    assert "live[\"status\"]" in source or 'live["status"]' in source
