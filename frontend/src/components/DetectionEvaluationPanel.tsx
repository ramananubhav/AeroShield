import React, { useCallback, useEffect, useState } from "react";
import { Play, RefreshCw } from "lucide-react";
import { apiFetch } from "../utils/api";

interface EvalRuleRow {
  rule_id: string;
  variants: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: number;
  recall: number;
  f1_score: number;
  fpr: number;
  avg_processing_ms: number | null;
  p50_processing_ms?: number | null;
  p95_processing_ms?: number | null;
  p99_processing_ms?: number | null;
  mitre_ics: { mapped: boolean; technique_id: string | null; technique_name: string };
}

interface EvalReport {
  generated_at: string;
  methodology_note: string;
  controlled_synthetic: {
    benign_runs: number;
    benign_simulated_seconds: number;
    benign_events_total: number;
    attack_cases_total: number;
    tp: number;
    fp: number;
    fn: number;
    tn: number;
    precision: number;
    recall: number;
    f1_score: number;
    fpr: number;
    latency_p50_ms?: number | null;
    latency_p95_ms?: number | null;
    latency_p99_ms?: number | null;
    per_rule: EvalRuleRow[];
  };
  live_dvd_benign_baseline: {
    measured: boolean;
    duration_s?: number;
    capture_mode?: string;
    events_observed?: number;
    total_alerts?: number;
    fp_per_min?: number;
    fp_per_1000_events?: number;
    alerts_by_rule?: Record<string, number>;
    note?: string;
  };
}

export const DetectionEvaluationPanel: React.FC = () => {
  const [report, setReport] = useState<EvalReport | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const res = await apiFetch("/api/evaluation/latest");
    if (res.ok) {
      const data = await res.json();
      setReport(data.report || null);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const runEval = async () => {
    setBusy(true);
    try {
      const res = await apiFetch("/api/evaluation/run", { method: "POST" });
      if (res.ok) {
        const data = await res.json();
        setReport(data.report || null);
      }
    } finally {
      setBusy(false);
    }
  };

  const cs = report?.controlled_synthetic;
  const live = report?.live_dvd_benign_baseline;

  return (
    <div className="soc-surface space-y-4 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-bold text-white">Detection Accuracy &amp; False-Positive Evaluation</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            {report?.methodology_note || "Dataset A (synthetic multi-variant corpus) and Dataset B (live DVD benign wire baseline) are strictly separated."}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => void load()} className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:border-sky-400">
            <RefreshCw size={12} /> Refresh
          </button>
          <button disabled={busy} onClick={() => void runEval()} className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-bold text-slate-950 hover:bg-emerald-400 disabled:opacity-50">
            <Play size={12} /> {busy ? "Evaluating..." : "Run Evaluation"}
          </button>
        </div>
      </div>

      {!report ? (
        <div className="soc-surface-muted p-6 text-center text-xs text-slate-400">
          No evaluation report loaded yet. Click <strong>Run Evaluation</strong>.
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-6 text-xs">
            <div className="soc-surface-muted p-3">
              <div className="text-[11px] text-slate-400">Precision (Synthetic)</div>
              <div className="mt-1 font-mono text-lg font-bold text-white">{(cs!.precision * 100).toFixed(1)}%</div>
            </div>
            <div className="soc-surface-muted p-3">
              <div className="text-[11px] text-slate-400">Recall (Synthetic)</div>
              <div className="mt-1 font-mono text-lg font-bold text-emerald-300">{(cs!.recall * 100).toFixed(1)}%</div>
            </div>
            <div className="soc-surface-muted p-3">
              <div className="text-[11px] text-slate-400">F1-Score (Synthetic)</div>
              <div className="mt-1 font-mono text-lg font-bold text-sky-300">{(cs!.f1_score * 100).toFixed(1)}%</div>
            </div>
            <div className="soc-surface-muted p-3">
              <div className="text-[11px] text-slate-400">FPR (Synthetic)</div>
              <div className="mt-1 font-mono text-lg font-bold text-amber-300">{(cs!.fpr * 100).toFixed(1)}%</div>
            </div>
            <div className="soc-surface-muted p-3">
              <div className="text-[11px] text-slate-400">Live DVD FP / min</div>
              <div className="mt-1 font-mono text-lg font-bold text-white">
                {live?.measured ? live.fp_per_min : "—"}
              </div>
            </div>
            <div className="soc-surface-muted p-3">
              <div className="text-[11px] text-slate-400">Live DVD FP / 1k ev</div>
              <div className="mt-1 font-mono text-lg font-bold text-white">
                {live?.measured ? live.fp_per_1000_events : "—"}
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#070c18] px-3 py-2 font-mono text-[11px] text-slate-300">
            Dataset A: TP={cs!.tp} FP={cs!.fp} FN={cs!.fn} TN={cs!.tn} ({cs!.attack_cases_total} attack variants, {cs!.benign_events_total} benign events)
            {cs!.latency_p50_ms != null && (
              <> · Latency p50/p95/p99: {cs!.latency_p50_ms}/{cs!.latency_p95_ms}/{cs!.latency_p99_ms} ms</>
            )}
            {live?.measured && (
              <>
                {" · "}Dataset B (Live DVD {live.duration_s}s): {live.events_observed} events, {live.total_alerts} alert(s), by_rule={JSON.stringify(live.alerts_by_rule)}
              </>
            )}
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-800/80">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#080f1e] text-[11px] font-semibold text-slate-400">
                <tr>
                  <th className="px-3 py-2">Rule</th>
                  <th className="px-3 py-2">TP/FP/FN/TN</th>
                  <th className="px-3 py-2">Precision</th>
                  <th className="px-3 py-2">Recall</th>
                  <th className="px-3 py-2">F1</th>
                  <th className="px-3 py-2">FPR</th>
                  <th className="px-3 py-2">p50/p95 ms</th>
                  <th className="px-3 py-2">MITRE ATT&amp;CK (ICS)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono text-[11px]">
                {cs!.per_rule.map((r) => (
                  <tr key={r.rule_id} className="hover:bg-slate-800/40">
                    <td className="px-3 py-2 font-bold text-white">{r.rule_id}</td>
                    <td className="px-3 py-2 text-slate-300">{r.tp}/{r.fp}/{r.fn}/{r.tn}</td>
                    <td className="px-3 py-2 text-slate-200">{r.precision.toFixed(2)}</td>
                    <td className="px-3 py-2 text-emerald-300">{r.recall.toFixed(2)}</td>
                    <td className="px-3 py-2 text-sky-300">{r.f1_score.toFixed(2)}</td>
                    <td className={`px-3 py-2 ${r.fpr > 0 ? "text-amber-300" : "text-slate-400"}`}>{r.fpr.toFixed(2)}</td>
                    <td className="px-3 py-2 text-slate-300">
                      {r.p50_processing_ms != null ? `${r.p50_processing_ms}/${r.p95_processing_ms}` : "—"}
                    </td>
                    <td className="px-3 py-2 font-sans text-slate-300">
                      {r.mitre_ics?.mapped ? `${r.mitre_ics.technique_id} · ${r.mitre_ics.technique_name}` : "Unmapped"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
};
