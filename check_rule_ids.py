import json
import os

# Check the new JSONL file for expected_rule_ids and actual_rule_ids
jsonl_path = 'runs\\benchmark\\v3\\BENCH-V3-RUN-1789240466.jsonl'
with open(jsonl_path) as f:
    lines = f.readlines()
    # Find records for ACT-J01..O01
    for line in lines:
        rec = json.loads(line)
        sid = rec.get('scenario_id', '')
        if sid.startswith('ACT-J') or sid.startswith('ACT-K') or sid.startswith('ACT-L') or sid.startswith('ACT-M') or sid.startswith('ACT-N') or sid.startswith('ACT-O'):
            print(f'Scenario: {sid}')
            print(f'  expected_rule_ids: {rec.get("expected_rule_ids", [])}')
            print(f'  actual_rule_ids: {rec.get("actual_rule_ids", [])}')
            print(f'  tp: {rec.get("tp")} tn: {rec.get("tn")} fp: {rec.get("fp")} fn: {rec.get("fn")}')
            print(f'  precision: {rec.get("precision")} recall: {rec.get("recall")} f1: {rec.get("f1")}')
            print()