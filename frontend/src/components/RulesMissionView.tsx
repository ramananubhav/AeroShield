import React, { useState } from "react";
import { CheckCircle2, Compass, ShieldCheck } from "lucide-react";
import type { MissionState, RuleStatus } from "../types/soc";

interface Props {
  rules: RuleStatus[];
  mission?: MissionState;
}

export const RulesMissionView: React.FC<Props> = ({ rules, mission }) => {
  const [pane, setPane] = useState<"rules" | "mission">("rules");
  const waypoints = mission?.waypoints || [];

  return (
    <div className="space-y-6">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-3 p-5">
        <div className="soc-pill-tabs">
          <button
            onClick={() => setPane("rules")}
            className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold transition ${
              pane === "rules"
                ? "bg-sky-500 text-slate-950"
                : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
            }`}
          >
            <ShieldCheck size={14} /> Detection Rules Matrix ({rules.filter((r) => r.active).length}/{rules.length})
          </button>
          <button
            onClick={() => setPane("mission")}
            className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold transition ${
              pane === "mission"
                ? "bg-sky-500 text-slate-950"
                : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
            }`}
          >
            <Compass size={14} /> Mission Plan &amp; Waypoints ({waypoints.length})
          </button>
        </div>

        <span className="font-mono text-xs text-sky-300">
          Flight Phase: {mission?.flight_phase || "UNKNOWN"}
        </span>
      </div>

      {pane === "rules" ? (
        <div className="soc-surface p-6">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-white">Detection Rules Status (R001–R014)</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Real-time rule engine coverage across network, protocol, kinematics, and mission layers.
              </p>
            </div>
            <span className="font-mono text-xs text-slate-400">
              {rules.filter((r) => r.active).length} / {rules.length} active
            </span>
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-800/80">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#080f1e] text-[11px] font-semibold text-slate-400">
                <tr>
                  <th className="px-4 py-3">Rule</th>
                  <th className="px-4 py-3">Name &amp; Layer</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">State</th>
                  <th className="px-4 py-3 text-right">Hits</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {rules.map((r) => (
                  <tr key={r.rule_id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3 font-mono font-bold text-white">{r.rule_id}</td>
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-100">{r.name}</div>
                      <div className="mt-0.5 text-[11px] text-slate-400">
                        {r.category} · Level {r.level}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-300">{r.severity}</td>
                    <td className="px-4 py-3">
                      {r.active ? (
                        <span className="rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-[10px] font-semibold text-amber-200">
                          {r.acknowledged ? "Acknowledged" : "Triggered"}
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                          <CheckCircle2 size={11} /> Clear
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-slate-200">{r.alert_count}</td>
                  </tr>
                ))}
                {rules.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-4 py-10 text-center text-slate-400">
                      Waiting for rule catalog...
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="soc-surface p-6">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-white">Mission Plan &amp; Flight Progress</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Uploaded waypoints and spatial route deviation checks.
              </p>
            </div>
          </div>

          <div className="mb-5 grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="soc-surface-muted p-4">
              <div className="text-xs text-slate-400">Active Waypoint</div>
              <div className="mt-1 font-mono text-base font-semibold text-white">
                {mission?.mission_state || "No active plan"}
              </div>
            </div>
            <div className="soc-surface-muted p-4">
              <div className="text-xs text-slate-400">Route Deviation</div>
              <div
                className={`mt-1 font-mono text-base font-semibold ${
                  mission?.in_deviation_episode ? "text-rose-400" : "text-emerald-300"
                }`}
              >
                {mission?.deviation_m != null ? `${mission.deviation_m.toFixed(1)} m` : "—"}
              </div>
            </div>
          </div>

          <div className="max-h-[480px] overflow-auto rounded-xl border border-slate-800/80 bg-[#080f1e]">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-[#0b1325] text-[11px] font-semibold text-slate-400">
                <tr>
                  <th className="px-4 py-3">#</th>
                  <th className="px-4 py-3">Latitude</th>
                  <th className="px-4 py-3">Longitude</th>
                  <th className="px-4 py-3">Alt (m)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono text-xs">
                {waypoints.map((wp, idx) => (
                  <tr key={idx}>
                    <td className="px-4 py-2.5 text-sky-300">WP{idx}</td>
                    <td className="px-4 py-2.5 text-slate-200">{wp.lat.toFixed(6)}</td>
                    <td className="px-4 py-2.5 text-slate-200">{wp.lon.toFixed(6)}</td>
                    <td className="px-4 py-2.5 text-slate-300">{wp.alt.toFixed(1)}</td>
                  </tr>
                ))}
                {waypoints.length === 0 && (
                  <tr>
                    <td colSpan={4} className="px-4 py-12 text-center font-sans text-slate-400">
                      No mission waypoints received yet. Upload a mission from QGroundControl or run the Off-Plan Hijack scenario.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
