"""
AERO-SHIELD Benchmark v3 — Step 10B canonical deterministic scenarios

The six deterministic scenarios are authored in ``src/benchmark/v3/cases.py``
(ACT-J01 R002, ACT-K01 R003, ACT-L01 R005, ACT-M01 R010, ACT-N01 R011,
ACT-O01 R014) and registered in the benchmark-local
``DETERMINISTIC_ATTACK_SCENARIOS`` registry. They mirror the harness
``ActiveScenario`` contract but are intentionally NOT added to the harness
``ALL_ACTIVE_SCENARIOS`` registry (which the harness suite iterates live).
"""

import pytest

from src.benchmark.v3 import cases
from src.harness import ALL_ACTIVE_SCENARIOS

ALL_14_RULES = {
    "R001", "R002", "R003", "R004", "R005", "R006", "R007",
    "R008", "R009", "R010", "R011", "R012", "R013", "R014",
}

EXPECTED_SCENARIOS = {
    "ACT-J01": {
        "rule_ids": ("R002",),
        "category": "NAVIGATION",
        "name": "Impossible velocity claim (R002)",
    },
    "ACT-K01": {
        "rule_ids": ("R003",),
        "category": "NAVIGATION",
        "name": "Impossible climb-rate claim (R003)",
    },
    "ACT-L01": {
        "rule_ids": ("R005",),
        "category": "COMMUNICATION",
        "name": "Telemetry message flood (R005)",
    },
    "ACT-M01": {
        "rule_ids": ("R010",),
        "category": "COMMUNICATION",
        "name": "Telemetry clock regression (R010)",
    },
    "ACT-N01": {
        "rule_ids": ("R011",),
        "category": "NAVIGATION",
        "name": "Sensor-range altitude violation (R011)",
    },
    "ACT-O01": {
        "rule_ids": ("R014",),
        "category": "COMMAND",
        "name": "Critical parameter change (R014)",
    },
}


@pytest.fixture(scope="module")
def built_scenarios():
    out = {}
    for sid in EXPECTED_SCENARIOS:
        scenario = cases.build_step10b_scenario(sid)
        steps, gt = scenario.build()
        out[sid] = (scenario, steps, gt)
    return out


class TestStep10bRegistration:
    def test_all_six_scenarios_registered(self):
        assert sorted(cases.DETERMINISTIC_ATTACK_SCENARIOS) == sorted(
            EXPECTED_SCENARIOS)

    def test_catalog_shapes(self):
        catalog = cases.step10b_scenario_catalog()
        by_id = {row["scenario_id"]: row for row in catalog}
        assert sorted(by_id) == sorted(EXPECTED_SCENARIOS)
        assert len(catalog) == 6
        for sid, meta in EXPECTED_SCENARIOS.items():
            row = by_id[sid]
            assert row["scenario_name"] == meta["name"]
            assert row["attack_category"] == meta["category"]
            assert row["expected_rule_ids"] == meta["rule_ids"]

    def test_unknown_id_raises(self):
        with pytest.raises(KeyError):
            cases.build_step10b_scenario("ACT-Z99")


class TestStep10bBuild:
    @pytest.mark.parametrize("sid", sorted(EXPECTED_SCENARIOS))
    def test_roundtrip_source_type_expected_rules(self, sid, built_scenarios):
        scenario, steps, gt = built_scenarios[sid]
        assert sid == gt.scenario_id
        assert scenario.source_type == "deterministic-synthetic"
        assert gt.attack_id == sid
        assert gt.attack_category == EXPECTED_SCENARIOS[sid]["category"]
        assert tuple(gt.expected_rule_ids) == EXPECTED_SCENARIOS[sid]["rule_ids"]
        assert tuple(gt.attack_rule_ids) == gt.expected_rule_ids
        assert len(steps) == gt.stream_event_count

    @pytest.mark.parametrize("sid", sorted(EXPECTED_SCENARIOS))
    def test_no_unrelated_rules_expected(self, sid, built_scenarios):
        _, _, gt = built_scenarios[sid]
        assert set(gt.expected_rule_ids) == set(EXPECTED_SCENARIOS[sid]["rule_ids"])

    def test_attack_window_strictly_after_baseline(self, built_scenarios):
        for sid in sorted(EXPECTED_SCENARIOS):
            _, steps, gt = built_scenarios[sid]
            t_inj = gt.injection_virtual_time
            attack_times = [s.virt_time for s in steps if s.is_attack]
            assert attack_times, sid
            assert abs(min(attack_times) - t_inj) < 1e-9, sid
            assert max(attack_times) < gt.recovery_virtual_time, sid
            # baseline strictly precedes the attack wall and carries no attack
            pre = [s for s in steps if s.virt_time < t_inj]
            assert pre and all(not s.is_attack for s in pre), sid

    def test_deterministic_repeat_build(self, built_scenarios):
        for sid in sorted(EXPECTED_SCENARIOS):
            sc_a = cases.build_step10b_scenario(sid)
            sc_b = cases.build_step10b_scenario(sid)
            steps_a, gt_a = sc_a.build()
            steps_b, gt_b = sc_b.build()
            key = lambda ss: [(s.virt_time, type(s.message).__name__,
                               s.is_attack, s.attack_id) for s in ss]
            assert key(steps_a) == key(steps_b), sid
            assert gt_a.scenario_id == gt_b.scenario_id, sid
            assert gt_a.expected_rule_ids == gt_b.expected_rule_ids, sid


class TestStep10bVectorShape:
    def test_act_l01_floods_over_one_hundred_messages(self):
        scenario = cases.build_step10b_scenario("ACT-L01")
        steps, _ = scenario.build()
        flood = [s for s in steps if s.is_attack]
        assert len(flood) > 100
        assert all(s.message.get_type() == "HEARTBEAT" for s in flood)

    def test_act_m01_regression_sequenced(self):
        scenario = cases.build_step10b_scenario("ACT-M01")
        steps, _ = scenario.build()
        boot_ms = [s.message.time_boot_ms for s in steps
                   if s.is_attack and s.message.get_type() == "GLOBAL_POSITION_INT"]
        # first attack pair regresses 800 -> 200, then clock resumes forward
        assert boot_ms[0] == 800 and boot_ms[1] == 200
        assert all(boot_ms[i] < boot_ms[i + 1] for i in range(1, len(boot_ms) - 1))


class TestStep10bCoverage:
    def test_registry_plus_harness_covers_r001_r014(self):
        covered = set()
        for sid in ALL_ACTIVE_SCENARIOS:
            rule_ids = getattr(ALL_ACTIVE_SCENARIOS[sid], "attack_rule_ids", ())
            covered.update(rule_ids)
        for sid in cases.DETERMINISTIC_ATTACK_SCENARIOS:
            covered.update(cases.DETERMINISTIC_ATTACK_SCENARIOS[sid].attack_rule_ids)
        assert covered == ALL_14_RULES, f"missing coverage: {ALL_14_RULES - covered}"

    def test_six_rules_have_scenario_rows_in_catalog(self):
        covered = set()
        for sid in cases.DETERMINISTIC_ATTACK_SCENARIOS:
            for rid in cases.DETERMINISTIC_ATTACK_SCENARIOS[sid].attack_rule_ids:
                covered.add(rid)
        assert {"R002", "R003", "R005", "R010", "R011", "R014"} <= covered

    def test_vector_coverage_map_includes_new_rules(self):
        rules = {r for _, _, rr in cases.VECTOR_COVERAGE_MAP for r in rr}
        assert {"R002", "R003", "R005", "R010", "R011", "R014"} <= rules