import json
import os
from src.benchmark.v3.runner import BenchmarkV3Suite, BenchmarkConfig

# Extend repeated_scenarios to include the six new Step 10B scenarios
new_scenarios = ('ACT-A01', 'ACT-B01', 'ACT-C01', 'ACT-D01', 'ACT-E01', 'ACT-F01', 'ACT-G01', 'ACT-H01', 'ACT-I01',
                 'ACT-J01', 'ACT-K01', 'ACT-L01', 'ACT-M01', 'ACT-N01', 'ACT-O01')

config = BenchmarkConfig(repeated_scenarios=new_scenarios)
suite = BenchmarkV3Suite(config=config)
records = suite.run_all()
print("Number of records:", len(records))

# Collect scenario IDs and rule coverage
scenario_records = {}
for rec in records:
    sid = rec.get("scenario_id", "unknown")
    exp = rec.get("expected_rules", [])
    act = rec.get("actual_rules", [])
    src = rec.get("source_type", "unknown")
    key = (sid, tuple(exp), tuple(act), src)
    if key not in scenario_records:
        scenario_records[key] = {"expected": exp, "actual": act, "src": src, "count": 0}
    scenario_records[key]["count"] += 1

# Show per-scenario breakdown for the six new scenarios
new_rule_ids = {"R002", "R003", "R005", "R010", "R011", "R014"}
print("\n--- New scenario (ACT-J01..O01) results ---")
for (sid, exp, act, src), data in sorted(scenario_records.items()):
    if sid.startswith("ACT-") and sid not in ("ACT-A01", "ACT-B01", "ACT-C01", "ACT-D01", "ACT-E01", "ACT-F01", "ACT-G01", "ACT-H01", "ACT-I01"):
        exp_set = set(exp) if exp else set()
        act_set = set(act) if act else set()
        new_found = exp_set & new_rule_ids
        new_actual = act_set & new_rule_ids
        print(f"  {sid}: expected={exp} actual={act} new_rules_in_expected={sorted(new_found)} new_rules_in_actual={sorted(new_actual)} src={src} count={data['count']}")

# Overall rule coverage across ALL records
all_expected = set()
all_actual = set()
for rec in records:
    all_expected.update(rec.get("expected_rules", []))
    all_actual.update(rec.get("actual_rules", []))

print(f"\nAll expected rules across all records: {sorted(all_expected)}")
print(f"All actual rules across all records: {sorted(all_actual)}")
print(f"Total unique expected rules: {len(all_expected)}")
print(f"Total unique actual rules: {len(all_actual)}")

# Count TP/FP/FN/TN across all records
tp = sum(1 for r in records if r.get("tp"))
fp = sum(1 for r in records if r.get("fp") and not r.get("tp"))
fn = sum(1 for r in records if r.get("fn") and not r.get("tp"))
tn = sum(1 for r in records if not r.get("tp") and not r.get("fp") and not r.get("fn"))
print(f"\nTP={tp} FP={fp} FN={fn} TN={tn}")

# Precision/Recall/F1
precision = tp / (tp + fp) if (tp + fp) > 0 else 0
recall = tp / (tp + fn) if (tp + fn) > 0 else 0
f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
fnr = fn / (fn + tp) if (fn + tp) > 0 else 0
print(f"precision={precision:.4f} recall={recall:.4f} f1={f1:.4f}")
print(f"FPR={fpr:.4f} FNR={fnr:.4f}")

# Check JSONL output
jsonl_path = os.path.join("runs", "benchmark", "v3", "BENCH-V3-FULL-R10.jsonl")
if os.path.exists(jsonl_path):
    print(f"\nJSONL file exists at: {jsonl_path}")
    with open(jsonl_path) as f:
        lines = f.readlines()
        print(f"  Records in file: {len(lines)}")
        if lines:
            rec = json.loads(lines[0])
            print(f"  Sample keys: {list(rec.keys())}")
else:
    print(f"\nJSONL file NOT found at: {jsonl_path}")
    # Search for any BENCH-V3*.jsonl
    for root, dirs, files in os.walk("runs"):
        for fn in files:
            if "BENCH-V3" in fn and fn.endswith(".jsonl"):
                p = os.path.join(root, fn)
                print(f"  Found: {p} ({os.path.getsize(p)} bytes)")

# Check coverage map extends to new rules
from src.benchmark.v3.cases import VECTOR_COVERAGE_MAP
print(f"\nVECTOR_COVERAGE_MAP entries: {len(VECTOR_COVERAGE_MAP)}")
for vec, cat, rules in VECTOR_COVERAGE_MAP:
    if any(r in new_rule_ids for r in rules):
        print(f"  vector={vec} category={cat} rules={rules}")