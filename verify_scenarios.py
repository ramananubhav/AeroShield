from src.harness.scenarios import ALL_ACTIVE_SCENARIOS

print('Current ACT scenarios in harness:', sorted(ALL_ACTIVE_SCENARIOS.keys()))
for id in ['ACT-J01', 'ACT-K01', 'ACT-L01', 'ACT-M01', 'ACT-N01', 'ACT-O01']:
    present = id in ALL_ACTIVE_SCENARIOS
    status = 'PRESENT' if present else 'MISSING'
    print(f'  {id}: {status}')