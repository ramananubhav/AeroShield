import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle2, KeyRound, RefreshCw, Save, Server, Shield, Sliders } from "lucide-react";
import {
  apiFetch,
  getStoredAnalyst,
  getStoredApiKey,
  setStoredAnalyst,
  setStoredApiKey,
} from "../utils/api";

interface SystemHealth {
  status: string;
  api: { ok: boolean; port: number };
  database: { ok: boolean; path: string; counts?: Record<string, number> };
  capture: { running: boolean; mode: string; bridge_interface?: string; dissect_rate_pps: number };
  dvd: { network_available: boolean; ports_online: number; ports_total: number };
  uav_link: { connected: boolean; heartbeat_age_s: number | null; flight_mode?: string; armed?: boolean };
  auth: { mode: string; roles_configured: string[]; key_count: number; cors_origins: string[] };
}

interface RiskExplanation {
  formula_version: string;
  score: number;
  level: string;
  formula: string;
  active_categories: string[];
  correlation_bonus: number;
  last_decay_applied: number;
  contributors: {
    rule_id: string;
    category: string;
    severity: string;
    confidence: number;
    repeat_in_window: number;
    dedup_factor: number;
    delta_points: number;
  }[];
}

export const SystemConfigView: React.FC = () => {
  const [health, setHealth] = useState<SystemHealth | null>(null);
  const [cfg, setCfg] = useState<Record<string, any> | null>(null);
  const [risk, setRisk] = useState<RiskExplanation | null>(null);
  const [whoami, setWhoami] = useState<{ actor: string; role: string; authenticated: boolean } | null>(null);
  const [apiKeyInput, setApiKeyInput] = useState(getStoredApiKey());
  const [analystInput, setAnalystInput] = useState(getStoredAnalyst());
  const [thresholds, setThresholds] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<string | null>(null);

  const load = useCallback(async () => {
    const [hRes, cRes, rRes, wRes] = await Promise.all([
      apiFetch("/api/system/health"),
      apiFetch("/api/system/config"),
      apiFetch("/api/risk/explain"),
      apiFetch("/api/auth/whoami"),
    ]);
    if (hRes.ok) setHealth(await hRes.json());
    if (cRes.ok) {
      const c = await cRes.json();
      setCfg(c);
      setThresholds({
        max_position_speed: String(c.detection_thresholds?.max_position_speed ?? 25),
        max_velocity: String(c.detection_thresholds?.max_velocity ?? 25),
        max_climb_rate: String(c.detection_thresholds?.max_climb_rate ?? 10),
        max_message_rate: String(c.detection_thresholds?.max_message_rate ?? 100),
        telemetry_gap_threshold: String(c.detection_thresholds?.telemetry_gap_threshold ?? 1),
        asset_criticality: String(c.risk_model?.asset_criticality ?? 1.0),
        alert_threshold: String(c.risk_model?.alert_threshold ?? 15.0),
      });
    }
    if (rRes.ok) setRisk(await rRes.json());
    if (wRes.ok) setWhoami(await wRes.json());
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const saveThresholds = async () => {
    try {
      const payload: Record<string, number> = {};
      for (const [k, v] of Object.entries(thresholds)) {
        const n = Number(v);
        if (Number.isFinite(n)) payload[k] = n;
      }
      const res = await apiFetch("/api/system/thresholds", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      setMsg(data.note || "Thresholds applied.");
      await load();
    } catch (e) {
      setMsg(`Failed to apply thresholds: ${String(e)}`);
    }
  };

  const saveSessionKey = async () => {
    setStoredApiKey(apiKeyInput);
    setStoredAnalyst(analystInput);
    setMsg("Saved session credentials locally.");
    await load();
  };

  return (
    <div className="space-y-4">
      <div className="soc-surface space-y-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-white">System Configuration &amp; Health</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Live status of FastAPI, SQLite persistence, DVD Docker network, passive tshark IDS, runtime thresholds, and RBAC auth posture.
            </p>
          </div>
          <button onClick={() => void load()} className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:border-sky-400">
            <RefreshCw size={13} /> Refresh
          </button>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5 text-xs">
          {[
            ["API (:5001)", health?.api?.ok ? "HEALTHY" : "CHECK", health?.api?.ok],
            ["SQLite DB", health?.database?.ok ? "CONNECTED" : "ERROR", health?.database?.ok],
            ["TShark IDS", health?.capture?.running ? `${health.capture.dissect_rate_pps} pps` : "STOPPED", health?.capture?.running],
            ["DVD Lab", health?.dvd?.network_available ? `${health.dvd.ports_online}/${health.dvd.ports_total} ports` : "OFFLINE", health?.dvd?.network_available],
            ["UAV Link", health?.uav_link?.connected ? `${health.uav_link.flight_mode || "LIVE"}` : "IDLE", health?.uav_link?.connected],
          ].map(([label, val, ok]) => (
            <div key={String(label)} className="soc-surface-muted p-3">
              <div className="text-[11px] text-slate-400">{label}</div>
              <div className={`mt-1 flex items-center gap-1.5 font-mono text-sm font-bold ${ok ? "text-emerald-300" : "text-amber-300"}`}>
                <CheckCircle2 size={13} /> {val}
              </div>
            </div>
          ))}
        </div>
        {msg && <div className="rounded-lg border border-sky-500/35 bg-sky-950/25 px-3 py-1.5 font-mono text-[11px] text-sky-200">{msg}</div>}
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {/* Runtime Detection Thresholds */}
        <div className="soc-surface space-y-3 p-5 text-xs">
          <div className="flex items-center gap-2 font-semibold text-white">
            <Sliders size={14} className="text-sky-400" /> Detection &amp; Risk Thresholds (Runtime Override)
          </div>
          <div className="grid grid-cols-2 gap-3">
            {[
              ["max_position_speed", "R001 Max Pos Speed (m/s)"],
              ["max_velocity", "R002 Max Velocity (m/s)"],
              ["max_climb_rate", "R003 Max Climb Rate (m/s)"],
              ["max_message_rate", "R005 Flood Limit (Hz)"],
              ["telemetry_gap_threshold", "R012 Gap Threshold (s)"],
              ["asset_criticality", "Risk Asset Criticality (0.2–2.0)"],
              ["alert_threshold", "Risk Alert Threshold (1–100)"],
            ].map(([k, lbl]) => (
              <label key={k} className="space-y-1">
                <span className="text-[11px] text-slate-400">{lbl}</span>
                <input
                  type="number"
                  step="any"
                  value={thresholds[k] || ""}
                  onChange={(e) => setThresholds((prev) => ({ ...prev, [k]: e.target.value }))}
                  className="w-full rounded-lg border border-slate-700 bg-[#060b16] px-2.5 py-1.5 font-mono text-white"
                />
              </label>
            ))}
          </div>
          <button onClick={() => void saveThresholds()} className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-1.5 font-semibold text-slate-950 hover:bg-sky-400">
            <Save size={13} /> Apply Runtime Thresholds
          </button>
        </div>

        {/* Auth & RBAC Session */}
        <div className="soc-surface space-y-3 p-5 text-xs">
          <div className="flex items-center gap-2 font-semibold text-white">
            <KeyRound size={14} className="text-amber-400" /> API Authentication &amp; RBAC
          </div>
          <div className="soc-surface-muted space-y-1 p-3 font-mono text-[11px]">
            <div>Auth Mode: <span className="text-sky-300">{health?.auth?.mode || "optional"}</span></div>
            <div>Active Caller: <span className="text-emerald-300">{whoami?.actor || "—"} ({whoami?.role || "—"})</span></div>
            <div>Configured Keys: <span className="text-slate-200">{health?.auth?.roles_configured?.join(", ") || "none (local lab mode)"}</span></div>
            <div>CORS Origins: <span className="text-slate-400">{health?.auth?.cors_origins?.join(", ")}</span></div>
          </div>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <label className="space-y-1">
              <span className="text-[11px] text-slate-400">Analyst Name (X-Analyst)</span>
              <input value={analystInput} onChange={(e) => setAnalystInput(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-[#060b16] px-2.5 py-1.5 font-mono text-white" />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-400">API Key (X-API-Key, stored locally)</span>
              <input type="password" value={apiKeyInput} onChange={(e) => setApiKeyInput(e.target.value)} placeholder="Optional unless enforced" className="w-full rounded-lg border border-slate-700 bg-[#060b16] px-2.5 py-1.5 font-mono text-white" />
            </label>
          </div>
          <button onClick={() => void saveSessionKey()} className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3.5 py-1.5 font-semibold text-amber-200">
            <Shield size={13} /> Save Session Credentials
          </button>
        </div>
      </div>

      {/* Explainable Risk Engine Breakdown + Logging Paths */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="soc-surface space-y-2 p-5 text-xs">
          <div className="font-semibold text-white">Risk Engine v{risk?.formula_version || "2.0"} Explanation</div>
          <div className="font-mono text-[11px] text-slate-400">{risk?.formula}</div>
          <div className="flex flex-wrap gap-3 font-mono text-[11px]">
            <span>Score: <strong className="text-white">{risk?.score ?? 0}</strong> ({risk?.level || "LOW"})</span>
            <span>Correlation Bonus: <strong className="text-amber-300">+{risk?.correlation_bonus ?? 0}</strong></span>
            <span>Active Cats: <strong className="text-sky-300">{risk?.active_categories?.join(", ") || "none"}</strong></span>
          </div>
          <div className="max-h-40 space-y-1 overflow-y-auto pt-1 font-mono text-[10px]">
            {(risk?.contributors || []).length === 0 ? (
              <div className="text-slate-500">No active risk contributors recorded.</div>
            ) : (
              risk!.contributors.map((c, i) => (
                <div key={i} className="flex items-center justify-between rounded bg-[#060b16] px-2.5 py-1">
                  <span className="text-slate-200">{c.rule_id} ({c.severity}) ×{c.repeat_in_window} dedup={c.dedup_factor}</span>
                  <span className="text-orange-300">+{c.delta_points}</span>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="soc-surface space-y-2 p-5 text-xs">
          <div className="flex items-center gap-2 font-semibold text-white">
            <Server size={14} className="text-emerald-400" /> Storage, Logging &amp; DVD Topology
          </div>
          <pre className="max-h-48 overflow-auto rounded-lg border border-slate-800 bg-[#060b16] p-3 font-mono text-[10px] text-slate-300">
            {JSON.stringify(
              {
                sqlite_db: health?.database,
                logging: cfg?.logging,
                dvd_bridge: cfg?.dvd?.network?.bridge_interface,
                dvd_subnet: cfg?.dvd?.network?.subnet,
                dvd_containers: (cfg?.dvd?.network?.containers || []).map((c: any) => `${c.name}:${c.ip}`),
              },
              null,
              2
            )}
          </pre>
        </div>
      </div>
    </div>
  );
};
