# evidence/ — small frozen evidence excerpts

Documented copies for quick review. Authoritative originals live under
`reports/raw/` and `reports/final_proposal_source/evidence/raw/` and are
unchanged.

- `benchmark_aggregates.json` — TP/FP/FN/TN + benchmark SHA record
- `evidence_freeze.json` — finalized-run list + freeze timestamp
- `pytest_final_20260926.txt` — 392 passed / 5 skipped record
- `baseline_hover_run_1790358806.csv` — 252 s clean hover (0 alerts)
- `r014_evidence_run_1790358806.json` + `r014_phase_run_1790358806.csv` —
  controlled live R014 attack + risk-recovery phases
- `ids_final_status_run_1790366357.json` — shutdown counters (0 drops)
- `benchmark-sha256.txt` — SHA provenance record from the portable bundle

No `runs/` event logs are copied here (they are hundreds of megabytes and
git-ignored by design).
