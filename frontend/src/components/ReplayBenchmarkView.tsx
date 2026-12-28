import React, { useEffect, useState } from "react";
import { BarChart3, Play, RefreshCw } from "lucide-react";
import { DetectionEvaluationPanel } from "./DetectionEvaluationPanel";
import type { BenchmarkPayload, ReplayResult, ReplayScenarioItem } from "../types/soc";

export const ReplayBenchmarkView: React.FC = () => {
  const [scenarios, setScenarios] = useState<ReplayScenarioItem[]>([]);
  const [selectedScenario, setSelectedScenario] = useState<string>("S01");
  const [replay, setReplay] = useState<ReplayResult | null>(null);
  const [runningReplay, setRunningReplay] = useState<boolean>(false);
  const [benchmark, setBenchmark] = useState<BenchmarkPayload | null>(null);
  const [loadingBench, setLoadingBench] = useState<boolean>(false);

  const loadMetadata = async () => {
    setLoadingBench(true);
    try {
      const [scenR, benchR] = await Promise.all([
        fetch("/api/ids/scenarios").then((r) => r.json()),
        fetch("/api/ids/benchmark").then((r) => r.json()),
      ]);
      setScenarios(scenR.scenarios || []);
      setBenchmark(benchR);
    } finally {
      setLoadingBench(false);
    }
  };

  useEffect(() => {
    void loadMetadata();
  }, []);

  const handleRunReplay = async () => {
    setRunningReplay(true);
    try {
      const res = await fetch("/api/ids/replay", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario: selectedScenario, drone_id: "UAV-01" }),
      });
      const json = (await res.json()) as ReplayResult;
      setReplay(json);
    } finally {
      setRunningReplay(false);
    }
  };

  return (
    <div className="space-y-4">
      <DetectionEvaluationPanel />
      {/* Scenario Replay Panel (inherited from :8501 Replay / Demo) */}
      <div className="rounded-lg border border-slate-800 bg-[#0b1222] p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold text-white">Scenario Replay Studio (Isolated from Live Feed)</h2>
            <p className="text-xs text-slate-400">
              Test built-in flight scenarios (S00–S11) cleanly without interrupting your live drone monitoring.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={selectedScenario}
              onChange={(e) => setSelectedScenario(e.target.value)}
              className="rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200"
            >
              {scenarios.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id} · {s.name} ({s.type})
                </option>
              ))}
            </select>
            <button
              disabled={runningReplay}
              onClick={() => void handleRunReplay()}
              className="inline-flex items-center gap-1.5 rounded-md bg-sky-500 px-3.5 py-1.5 text-xs font-bold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              <Play size={13} /> {runningReplay ? "Running Replay..." : "Run Scenario Replay"}
            </button>
          </div>
        </div>

        {replay ? (
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-lg border border-slate-800 bg-[#070c18] p-3">
                <div className="text-xs text-slate-400">Events Replayed</div>
                <div className="mt-0.5 text-xl font-bold text-white">{replay.events_processed}</div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#070c18] p-3">
                <div className="text-xs text-slate-400">Alerts Generated</div>
                <div className="mt-0.5 text-xl font-bold text-amber-300">{replay.alerts_generated}</div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#070c18] p-3">
                <div className="text-xs text-slate-400">Scenario Risk Score</div>
                <div className="mt-0.5 text-xl font-bold text-sky-300">
                  {replay.risk_score} ({replay.risk_level})
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#070c18] p-3">
                <div className="text-xs text-slate-400">Rules Triggered</div>
                <div className="mt-0.5 font-mono text-xs font-bold text-emerald-300">
                  {Object.keys(replay.rule_hits).join(", ") || "None (Clean Flight)"}
                </div>
              </div>
            </div>

            {replay.alerts.length > 0 && (
              <div className="max-h-48 overflow-auto rounded-lg border border-slate-800 bg-[#070c18] p-2.5 text-xs">
                {replay.alerts.map((a) => (
                  <div key={a.alert_id} className="flex items-center justify-between border-b border-slate-800/70 py-1.5 last:border-b-0">
                    <div>
                      <span className="font-mono font-bold text-white">{a.rule_id}</span>{" "}
                      <span className="text-rose-300">[{a.severity}]</span>{" "}
                      <span className="text-slate-300">{a.description}</span>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500">
                      {(a.detection_latency_ms ?? 0).toFixed(2)} ms
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        ) : (
          <div className="rounded-lg border border-slate-800 bg-[#070c18] p-6 text-center text-xs text-slate-400">
            Pick any scenario above and click &ldquo;Run Scenario Replay&rdquo; to inspect its alerts and risk score.
          </div>
        )}
      </div>

      {/* Benchmark Evaluation Table (inherited from :8501 Benchmark Results) */}
      <div className="rounded-lg border border-slate-800 bg-[#0b1222] p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <BarChart3 size={16} className="text-sky-400" />
            <div>
              <h2 className="text-sm font-bold text-white">Offline Benchmark Results</h2>
              <p className="text-xs text-slate-400">Recorded detection accuracy, false positive rate, and latency across the evaluation corpus.</p>
            </div>
          </div>
          <button
            onClick={() => void loadMetadata()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 hover:border-sky-400"
          >
            <RefreshCw size={13} className={loadingBench ? "animate-spin" : ""} /> Refresh
          </button>
        </div>

        <div className="mb-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-lg border border-slate-800 bg-[#070c18] p-3">
            <div className="text-xs text-slate-400">Average Accuracy</div>
            <div className="mt-0.5 text-xl font-bold text-emerald-400">{benchmark?.avg_accuracy ?? 0}%</div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-[#070c18] p-3">
            <div className="text-xs text-slate-400">False Positive Rate</div>
            <div className="mt-0.5 text-xl font-bold text-sky-300">{benchmark?.avg_fpr ?? 0}%</div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-[#070c18] p-3">
            <div className="text-xs text-slate-400">True Positives</div>
            <div className="mt-0.5 text-xl font-bold text-white">{benchmark?.total_tp ?? 0}</div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-[#070c18] p-3">
            <div className="text-xs text-slate-400">False Negatives</div>
            <div className="mt-0.5 text-xl font-bold text-rose-300">{benchmark?.total_fn ?? 0}</div>
          </div>
        </div>

        <div className="max-h-96 overflow-auto rounded-lg border border-slate-800/80 bg-[#070c18]">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-[#0d162a] text-[11px] font-semibold text-slate-300">
              <tr>
                <th className="px-3 py-2">Scenario</th>
                <th className="px-3 py-2">Expected</th>
                <th className="px-3 py-2">Detected</th>
                <th className="px-3 py-2">Accuracy</th>
                <th className="px-3 py-2">FPR</th>
                <th className="px-3 py-2">Latency</th>
                <th className="px-3 py-2">Throughput</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 font-mono text-[11px]">
              {(benchmark?.rows || []).map((r, i) => (
                <tr key={`${r.scenario_id}-${i}`} className="hover:bg-sky-500/5">
                  <td className="px-3 py-2 font-sans font-medium text-white">
                    {r.scenario_id} · {r.scenario_name}
                  </td>
                  <td className="px-3 py-2 text-slate-400">{r.expected_rules.join(", ") || "None"}</td>
                  <td className="px-3 py-2 text-emerald-300">{r.rules_hit.join(", ") || "None"}</td>
                  <td className="px-3 py-2 text-slate-200">{r.accuracy != null ? `${r.accuracy}%` : "—"}</td>
                  <td className="px-3 py-2 text-slate-200">{r.fpr != null ? `${r.fpr}%` : "—"}</td>
                  <td className="px-3 py-2 text-slate-300">{r.latency_ms != null ? `${r.latency_ms} ms` : "—"}</td>
                  <td className="px-3 py-2 text-sky-300">{r.throughput_eps ? `${r.throughput_eps.toLocaleString()} ev/s` : "—"}</td>
                </tr>
              ))}
              {(benchmark?.rows || []).length === 0 && (
                <tr>
                  <td colSpan={7} className="px-3 py-6 text-center font-sans text-slate-400">
                    No saved benchmark run found yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
