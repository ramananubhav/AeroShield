import json
import os

# Check the new JSONL file
jsonl_path = 'runs\\benchmark\\v3\\BENCH-V3-RUN-1789240466.jsonl'
with open(jsonl_path) as f:
    lines = f.readlines()
    # Find records for ACT-J01..O01
    for line in lines:
        rec = json.loads(line)
        sid = rec.get('scenario_id', '')
        if sid.startswith('ACT-J') or sid.startswith('ACT-K') or sid.startswith('ACT-L') or sid.startswith('ACT-M') or sid.startswith('ACT-N') or sid.startswith('ACT-O'):
            print(f'Scenario: {sid}')
            print(f'  expected_rules: {rec.get("expected_rules", [])}')
            print(f'  actual_rules: {rec.get("actual_rules", [])}')
            print(f'  source_type: {rec.get("source_type", "")}')
            print(f'  attack_id: {rec.get("attack_id", "")}')
            print(f'  attack_category: {rec.get("attack_category", "")}')
            # Show per-rule results
            per_rule = rec.get('per_rule', {})
            for r, info in per_rule.items():
                print(f'  rule {r}: expected={info.get("expected")} actual={info.get("actual")} tp={info.get("tp")} fp={info.get("fp")} fn={info.get("fn")}')
            print()