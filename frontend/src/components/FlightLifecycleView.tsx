import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ClipboardList,
  Clock,
  FileSearch,
  Lock,
  Plane,
  Radio,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type {
  FlightAnalysisReport,
  FlightEventRecord,
  FlightSession,
  FlightStateSnapshot,
  TelemetrySnapshot,
} from "../types/soc";
import { apiFetch } from "../utils/api";

interface Props {
  flight?: FlightStateSnapshot;
  telemetry: TelemetrySnapshot | null;
  onNavigate?: (tab: "incidents" | "forensics" | "realtime_logs" | "attacks") => void;
}

type LifecycleSubTab = "operations" | "analyze" | "matrix";

interface RuleCompat {
  rule_id: string;
  level: string;
  name: string;
  required_input: string;
  active_states: string[];
  dvd_compatible: boolean;
  notes: string;
}

const STAGES: { key: string; label: string; tsKey?: string }[] = [
  { key: "IDLE", label: "IDLE" },
  { key: "ARMED", label: "ARMED", tsKey: "arm_time" },
  { key: "TAKING_OFF", label: "TAKEOFF", tsKey: "takeoff_time" },
  { key: "AUTOPILOT", label: "AUTOPILOT", tsKey: "autopilot_time" },
  { key: "RETURNING_HOME", label: "RETURN TO HOME", tsKey: "rth_time" },
  { key: "LANDING", label: "LANDING", tsKey: "landing_time" },
  { key: "COMPLETED", label: "COMPLETED", tsKey: "disarm_time" },
];

function fmtTime(ts?: number | null): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toISOString().slice(11, 19) + " UTC";
}

function stageIndex(state: string): number {
  if (state === "AIRBORNE") return 2;
  if (state === "DISARMED") return 6;
  if (state === "INCOMPLETE" || state === "ERROR") return -1;
  const idx = STAGES.findIndex((s) => s.key === state);
  return idx >= 0 ? idx : 0;
}

function verdictStyle(verdict: string): string {
  const v = verdict.toUpperCase();
  if (v === "COMPROMISED") return "border-rose-500/45 bg-rose-950/40 text-rose-200";
  if (v.includes("SUSPICIOUS")) return "border-amber-500/45 bg-amber-950/35 text-amber-200";
  if (v === "INCOMPLETE") return "border-slate-600 bg-slate-900/60 text-slate-200";
  return "border-emerald-500/40 bg-emerald-950/30 text-emerald-200";
}

const MiniLineChart: React.FC<{
  data: { t: number; v: number }[];
  color: string;
  label: string;
  unit: string;
}> = ({ data, color, label, unit }) => {
  if (data.length === 0) {
    return (
      <div className="flex h-36 items-center justify-center rounded-xl border border-slate-800/75 bg-[#060b16] text-xs text-slate-500">
        Waiting for session telemetry ({label})
      </div>
    );
  }
  const W = 560;
  const H = 130;
  const PAD = 18;
  const xs = data.map((d) => d.t);
  const ys = data.map((d) => d.v);
  const minX = Math.min(...xs);
  const maxX = Math.max(...xs, minX + 1);
  const minY = Math.min(0, ...ys);
  const maxY = Math.max(...ys, minY + 1);
  const points = data
    .map((d) => {
      const px = PAD + ((d.t - minX) / (maxX - minX)) * (W - PAD * 2);
      const py = H - PAD - ((d.v - minY) / (maxY - minY)) * (H - PAD * 2);
      return `${px.toFixed(1)},${py.toFixed(1)}`;
    })
    .join(" ");
  const lastVal = ys[ys.length - 1];
  return (
    <div className="rounded-xl border border-slate-800/75 bg-[#060b16] p-3">
      <div className="mb-1.5 flex items-center justify-between text-xs">
        <span className="font-medium text-slate-300">{label}</span>
        <span className="font-mono font-semibold" style={{ color }}>
          {lastVal.toFixed(2)} {unit} (max {Math.max(...ys).toFixed(2)})
        </span>
      </div>
      <svg viewBox={`0 0 ${W} ${H}`} className="h-28 w-full">
        <line x1={PAD} y1={H - PAD} x2={W - PAD} y2={H - PAD} stroke="#1e293b" strokeWidth="1" />
        <polyline fill="none" stroke={color} strokeWidth="2.2" points={points} />
      </svg>
    </div>
  );
};

export const FlightLifecycleView: React.FC<Props> = ({ flight, telemetry, onNavigate }) => {
  const [subTab, setSubTab] = useState<LifecycleSubTab>("operations");
  const [sessions, setSessions] = useState<FlightSession[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<string>("");
  const [report, setReport] = useState<FlightAnalysisReport | null>(null);
  const [idleAlerts, setIdleAlerts] = useState<FlightEventRecord[]>([]);
  const [activeEvents, setActiveEvents] = useState<FlightEventRecord[]>([]);
  const [ruleMatrix, setRuleMatrix] = useState<RuleCompat[]>([]);
  const [busy, setBusy] = useState<string>("");
  const [err, setErr] = useState<string | null>(null);

  const loadMeta = useCallback(async () => {
    try {
      const [sessRes, idleRes, matRes] = await Promise.all([
        apiFetch("/api/flight/sessions?limit=50"),
        apiFetch("/api/flight/idle-alerts?limit=50"),
        apiFetch("/api/flight/rules-matrix"),
      ]);
      if (sessRes.ok) {
        const sj = (await sessRes.json()) as { sessions: FlightSession[] };
        setSessions(sj.sessions || []);
        if (!selectedSessionId && (sj.sessions || []).length > 0) {
          setSelectedSessionId(sj.sessions[0].session_id);
        }
      }
      if (idleRes.ok) {
        const ij = (await idleRes.json()) as { events: FlightEventRecord[] };
        setIdleAlerts(ij.events || []);
      }
      if (matRes.ok) {
        const mj = (await matRes.json()) as { rules: RuleCompat[] };
        setRuleMatrix(mj.rules || []);
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to load flight lifecycle data");
    }
  }, [selectedSessionId]);

  useEffect(() => {
    void loadMeta();
    const t = window.setInterval(() => void loadMeta(), 4000);
    return () => window.clearInterval(t);
  }, [loadMeta]);

  useEffect(() => {
    if (!flight?.session_id) {
      setActiveEvents([]);
      return;
    }
    let cancelled = false;
    apiFetch(`/api/flight/sessions/${encodeURIComponent(flight.session_id)}/events?limit=200`)
      .then((r) => (r.ok ? r.json() : null))
      .then((d: { events?: FlightEventRecord[] } | null) => {
        if (!cancelled && d?.events) setActiveEvents(d.events);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [flight?.session_id, flight?.active_session?.event_count]);

  const loadExistingReport = useCallback(async (sid: string) => {
    if (!sid) return;
    setReport(null);
    try {
      const r = await apiFetch(`/api/flight/sessions/${encodeURIComponent(sid)}/report`);
      if (r.ok) {
        const d = (await r.json()) as { report: FlightAnalysisReport };
        setReport(d.report);
      }
    } catch {
      /* no report yet */
    }
  }, []);

  useEffect(() => {
    if (subTab === "analyze" && selectedSessionId) {
      void loadExistingReport(selectedSessionId);
    }
  }, [subTab, selectedSessionId, loadExistingReport]);

  const runAnalyzeLogs = async (sid: string) => {
    if (!sid) return;
    setBusy("analyze");
    setErr(null);
    try {
      const res = await apiFetch(`/api/flight/sessions/${encodeURIComponent(sid)}/analyze`, { method: "POST" });
      if (!res.ok) {
        throw new Error(`Analyze Logs failed (HTTP ${res.status})`);
      }
      const d = (await res.json()) as { report: FlightAnalysisReport };
      setReport(d.report);
      await loadMeta();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to analyze logs");
    } finally {
      setBusy("");
    }
  };

  const state = flight?.state || "IDLE";
  const displayStatus = flight?.display_status || "IDLE";
  const sessionActive = Boolean(flight?.session_active);
  const currentIdx = stageIndex(state);
  const milestones = flight?.milestones || {};

  const activeAltSeries = useMemo(
    () => (flight?.active_telemetry || []).map((s) => ({ t: s.timestamp, v: Number(s.rel_alt ?? 0) })),
    [flight?.active_telemetry]
  );
  const activeSpeedSeries = useMemo(
    () => (flight?.active_telemetry || []).map((s) => ({ t: s.timestamp, v: Number(s.groundspeed ?? 0) })),
    [flight?.active_telemetry]
  );

  const reportAltSeries = useMemo(
    () => (report?.telemetry_summary?.series || []).map((s) => ({ t: s.timestamp, v: Number(s.rel_alt ?? 0) })),
    [report]
  );
  const reportSpeedSeries = useMemo(
    () => (report?.telemetry_summary?.series || []).map((s) => ({ t: s.timestamp, v: Number(s.groundspeed ?? 0) })),
    [report]
  );

  return (
    <div className="space-y-4">
      {/* Top Lifecycle Status Banner */}
      <div className="soc-surface p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono text-xs font-bold ${
                  sessionActive
                    ? "border-sky-500/45 bg-sky-500/15 text-sky-200"
                    : "border-slate-700 bg-slate-900/70 text-slate-200"
                }`}
              >
                <Plane size={13} /> DRONE STATUS: {displayStatus}
              </span>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono text-xs font-bold ${
                  sessionActive
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                    : "border-slate-700 bg-slate-900/70 text-slate-400"
                }`}
              >
                FLIGHT SESSION: {sessionActive ? `ACTIVE · ${flight?.session_id}` : "NOT ACTIVE"}
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3 py-1 font-mono text-xs font-semibold text-emerald-300">
                <ShieldCheck size={13} /> SECURITY IDS: ACTIVE
              </span>
              {flight?.connection_lost && (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/45 bg-rose-500/15 px-3 py-1 font-mono text-xs font-bold text-rose-200">
                  <AlertTriangle size={13} /> LINK INTERRUPTED
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400">
              Event-driven telemetry tied strictly to confirmed flight controller heartbeats and mode transitions. Security monitoring stays active in every state, including IDLE.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span className="rounded-lg border border-slate-800 bg-[#060b16] px-3 py-1.5 font-mono text-[11px] text-slate-300">
              FLIGHT MODE: <strong className="text-sky-300">{flight?.flight_mode || telemetry?.flight_mode || "UNKNOWN"}</strong>
            </span>
            <button
              onClick={() => void loadMeta()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:border-sky-400"
            >
              <RefreshCw size={12} /> Refresh
            </button>
          </div>
        </div>

        {/* Visual Lifecycle Timeline */}
        <div className="mt-5 overflow-x-auto pb-1">
          <div className="flex min-w-[700px] items-center justify-between gap-2">
            {STAGES.map((st, idx) => {
              const ts = st.tsKey ? milestones[st.tsKey] : null;
              const isCurrent = currentIdx === idx || (st.key === "TAKING_OFF" && state === "AIRBORNE");
              const reached = currentIdx > idx || Boolean(ts);
              return (
                <React.Fragment key={st.key}>
                  <div
                    className={`flex flex-1 flex-col items-center rounded-xl border px-2 py-2.5 text-center transition ${
                      isCurrent
                        ? "border-sky-400 bg-sky-500/15 text-sky-200 ring-1 ring-sky-400/35"
                        : reached
                        ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-200"
                        : "border-slate-800 bg-[#060b16] text-slate-500"
                    }`}
                  >
                    <span className="text-[10px] font-bold tracking-wider">{st.label}</span>
                    <span className="mt-1 font-mono text-[10px] text-slate-400">
                      {ts ? fmtTime(ts) : isCurrent ? "CURRENT" : "—"}
                    </span>
                  </div>
                  {idx < STAGES.length - 1 && (
                    <span className={`shrink-0 text-xs ${reached ? "text-emerald-400" : "text-slate-700"}`}>→</span>
                  )}
                </React.Fragment>
              );
            })}
          </div>
        </div>
      </div>

      {/* Sub-navigation tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="soc-pill-tabs">
          <button
            onClick={() => setSubTab("operations")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              subTab === "operations" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Activity size={13} /> Flight Operations &amp; Telemetry
          </button>
          <button
            onClick={() => setSubTab("analyze")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              subTab === "analyze" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <FileSearch size={13} /> Analyze Logs ({sessions.length})
          </button>
          <button
            onClick={() => setSubTab("matrix")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              subTab === "matrix" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Shield size={13} /> Rule Compatibility (R001–R014)
          </button>
        </div>

        <div className="flex items-center gap-3 font-mono text-[11px] text-slate-400">
          <span>Idle Suppressed: <strong className="text-emerald-300">{flight?.telemetry_metrics?.idle_suppressed_count ?? 0}</strong></span>
          <span>Session Samples: <strong className="text-sky-300">{flight?.telemetry_metrics?.active_samples_written ?? 0}</strong></span>
        </div>
      </div>

      {err && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-2.5 text-xs text-rose-200">{err}</div>
      )}

      {/* SUB-TAB 1: Operations & Event-Driven Telemetry */}
      {subTab === "operations" && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
            {[
              { label: "Flight Duration", val: sessionActive ? `${(flight?.active_session?.duration_s ?? 0).toFixed(1)} s` : "0.0 s" },
              { label: "Altitude AGL", val: sessionActive ? `${(telemetry?.relative_alt ?? 0).toFixed(2)} m` : "Idle" },
              { label: "Groundspeed", val: sessionActive ? `${(telemetry?.groundspeed ?? 0).toFixed(2)} m/s` : "Idle" },
              {
                label: "GPS Fix",
                val: telemetry?.gps_quality ? `Fix ${telemetry.gps_quality.fix_type} · ${telemetry.gps_quality.satellites} sat` : "Waiting",
              },
              {
                label: "Battery",
                val: telemetry?.battery?.voltage ? `${telemetry.battery.voltage.toFixed(2)} V` : "N/A",
              },
              {
                label: "FC Heartbeat",
                val: flight?.heartbeat_age_s != null ? `${flight.heartbeat_age_s.toFixed(2)} s ago` : "Waiting",
              },
            ].map((kpi) => (
              <div key={kpi.label} className="soc-surface p-3.5">
                <div className="text-[11px] text-slate-400">{kpi.label}</div>
                <div className="mt-1 font-mono text-sm font-bold text-white">{kpi.val}</div>
              </div>
            ))}
          </div>

          {!sessionActive ? (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
              <div className="soc-surface flex flex-col items-center justify-center p-10 text-center lg:col-span-7">
                <Radio size={30} className="text-slate-500" />
                <div className="mt-3 text-sm font-semibold text-white">
                  No active flight session. Telemetry collection is waiting for drone arming.
                </div>
                <p className="mt-1.5 max-w-md text-xs text-slate-400">
                  Routine idle heartbeats and sensor packets are suppressed from flight-session logs and plots (
                  <span className="font-mono text-emerald-300">{flight?.telemetry_metrics?.idle_suppressed_count ?? 0}</span>{" "}
                  idle packets suppressed so far). Arm the drone in DVD Stage 2 to begin recording.
                </p>
                {flight?.last_completed_session_id && (
                  <button
                    onClick={() => {
                      setSelectedSessionId(flight.last_completed_session_id || "");
                      setSubTab("analyze");
                    }}
                    className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400"
                  >
                    <FileSearch size={13} /> Analyze Last Flight ({flight.last_completed_session_id})
                  </button>
                )}
              </div>

              <div className="soc-surface p-4 lg:col-span-5">
                <div className="mb-3 flex items-center justify-between">
                  <div className="flex items-center gap-2 text-xs font-semibold text-white">
                    <ShieldAlert size={14} className="text-amber-400" /> Security Alerts While Idle ({idleAlerts.length})
                  </div>
                  {onNavigate && (
                    <button onClick={() => onNavigate("incidents")} className="text-[11px] font-medium text-sky-400 hover:text-sky-300">
                      Open Incidents →
                    </button>
                  )}
                </div>
                {idleAlerts.length === 0 ? (
                  <p className="rounded-lg border border-slate-800/75 bg-[#060b16] p-4 text-xs text-slate-400">
                    Security detection is actively watching MAVLink/network traffic. No unauthorized idle activity recorded yet.
                  </p>
                ) : (
                  <div className="max-h-56 space-y-2 overflow-y-auto pr-1">
                    {idleAlerts.slice(0, 12).map((ev) => (
                      <div key={ev.event_id} className="rounded-lg border border-slate-800 bg-[#060b16] p-2.5 text-[11px]">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-bold text-amber-300">{ev.rule_id || ev.event_type}</span>
                          <span className="font-mono text-[10px] text-slate-500">{fmtTime(ev.timestamp)}</span>
                        </div>
                        <div className="mt-1 text-slate-300">{ev.summary}</div>
                        <div className="mt-1 font-mono text-[10px] text-slate-500">
                          session=NULL (idle) {ev.evidence_id ? `· ${ev.evidence_id}` : ""}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <MiniLineChart data={activeAltSeries} color="#38bdf8" label="Session Altitude AGL" unit="m" />
                <MiniLineChart data={activeSpeedSeries} color="#34d399" label="Session Groundspeed" unit="m/s" />
              </div>

              <div className="soc-surface p-4">
                <div className="mb-3 flex items-center justify-between">
                  <div className="text-xs font-semibold text-white">Active Flight Timeline ({activeEvents.length} events)</div>
                  <span className="font-mono text-[11px] text-sky-300">{flight?.session_id}</span>
                </div>
                <div className="max-h-64 space-y-1.5 overflow-y-auto">
                  {activeEvents.slice().reverse().map((ev) => (
                    <div key={ev.event_id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-[#060b16] px-3 py-2 text-xs">
                      <div className="flex items-center gap-2">
                        <span className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${ev.event_type === "SECURITY_ALERT" ? "bg-rose-500/20 text-rose-300" : "bg-sky-500/15 text-sky-300"}`}>
                          {ev.rule_id || ev.event_type}
                        </span>
                        <span className="text-slate-200">{ev.summary}</span>
                      </div>
                      <span className="font-mono text-[10px] text-slate-500">{fmtTime(ev.timestamp)}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* SUB-TAB 2: Analyze Logs (Post-Flight Security Analysis) */}
      {subTab === "analyze" && (
        <div className="space-y-4">
          <div className="soc-surface flex flex-wrap items-center justify-between gap-3 p-4">
            <div className="flex flex-wrap items-center gap-3">
              <label className="text-xs font-medium text-slate-400">Select Flight Session:</label>
              <select
                value={selectedSessionId}
                onChange={(e) => setSelectedSessionId(e.target.value)}
                className="rounded-lg border border-slate-700 bg-[#060b16] px-3 py-1.5 font-mono text-xs text-slate-200"
              >
                {sessions.length === 0 && <option value="">No flight sessions recorded yet</option>}
                {sessions.map((s) => (
                  <option key={s.session_id} value={s.session_id}>
                    {s.session_id} [{s.state}] · {s.duration_s.toFixed(1)}s · {s.max_alt_m.toFixed(1)}m · {s.alert_count} alerts
                  </option>
                ))}
              </select>
            </div>
            <button
              disabled={!selectedSessionId || busy === "analyze"}
              onClick={() => void runAnalyzeLogs(selectedSessionId)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-45"
            >
              <ClipboardList size={13} /> {busy === "analyze" ? "Analyzing..." : "Analyze Logs"}
            </button>
          </div>

          {!report ? (
            <div className="soc-surface p-8 text-center text-xs text-slate-400">
              {sessions.length === 0
                ? "Complete a DVD flight (Stage 2 → Stage 3 → Stage 4) to generate a session for analysis."
                : "Select a flight session above and click Analyze Logs to generate the full security report."}
            </div>
          ) : (
            <div className="space-y-4">
              {/* Verdict Header */}
              <div className={`rounded-xl border p-4 ${verdictStyle(report.final_security_assessment.verdict)}`}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-sm font-bold">
                    <CheckCircle2 size={16} /> Verdict: {report.final_security_assessment.verdict}
                  </div>
                  <span className="font-mono text-[11px] opacity-80">
                    {report.session_id} · {report.report_id || "LIVE"} · Peak Risk {report.risk_assessment.peak_risk_score}/100 ({report.risk_assessment.risk_level})
                  </span>
                </div>
                <p className="mt-2 text-xs opacity-90">{report.final_security_assessment.summary}</p>
                <div className="mt-2 flex flex-wrap gap-3 text-[11px] opacity-75">
                  <span className="inline-flex items-center gap-1"><Lock size={11} /> {report.final_security_assessment.read_only_guarantee}</span>
                  <span>· {report.final_security_assessment.upstream_dvd_note}</span>
                </div>
              </div>

              {/* Session Plots */}
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <MiniLineChart data={reportAltSeries} color="#38bdf8" label="Flight Altitude Profile" unit="m" />
                <MiniLineChart data={reportSpeedSeries} color="#34d399" label="Flight Speed Profile" unit="m/s" />
              </div>

              {/* Rules + Incidents + Forensics */}
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                <div className="soc-surface p-4">
                  <h3 className="mb-2 text-xs font-semibold text-white">Triggered Rules ({report.triggered_rules.length})</h3>
                  {report.triggered_rules.length === 0 ? (
                    <p className="text-xs text-slate-400">No detection rules fired during this flight.</p>
                  ) : (
                    <div className="space-y-2 text-xs">
                      {report.triggered_rules.map((r) => (
                        <div key={r.rule_id} className="rounded-lg border border-slate-800 bg-[#060b16] p-2.5">
                          <div className="flex items-center justify-between font-mono">
                            <span className="font-bold text-rose-300">{r.rule_id} ({r.count}×)</span>
                            <span className="text-[10px] text-amber-300">{r.highest_severity}</span>
                          </div>
                          <div className="mt-1 text-[11px] text-slate-400">
                            {r.mitre_ics?.mapped ? `MITRE ${r.mitre_ics.technique_id} (${r.mitre_ics.technique_name})` : "Unmapped"}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="soc-surface p-4">
                  <h3 className="mb-2 text-xs font-semibold text-white">Correlated Incidents ({report.correlated_incidents.length})</h3>
                  {report.correlated_incidents.length === 0 ? (
                    <p className="text-xs text-slate-400">No incidents correlated explicitly to {report.session_id}.</p>
                  ) : (
                    <div className="space-y-2 text-xs">
                      {report.correlated_incidents.map((inc) => (
                        <div key={inc.incident_id} className="rounded-lg border border-slate-800 bg-[#060b16] p-2.5">
                          <div className="font-mono font-bold text-sky-300">{inc.incident_id}</div>
                          <div className="text-[11px] text-slate-300">{inc.title} · {inc.status}</div>
                          <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                            Sources: {inc.source_ips.join(", ") || "—"} · Risk {inc.risk_score.toFixed(1)}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="soc-surface p-4">
                  <h3 className="mb-2 text-xs font-semibold text-white">Forensic Evidence ({report.forensic_evidence_refs.length})</h3>
                  {report.forensic_evidence_refs.length === 0 ? (
                    <p className="text-xs text-slate-400">No session-scoped forensic evidence records.</p>
                  ) : (
                    <div className="max-h-48 space-y-1.5 overflow-y-auto text-[11px]">
                      {report.forensic_evidence_refs.map((ev) => (
                        <div key={ev.evidence_id} className="rounded-lg border border-slate-800 bg-[#060b16] p-2">
                          <div className="font-mono font-bold text-emerald-300">{ev.evidence_id} · {ev.artifact_type}</div>
                          <div className="truncate text-slate-300">{ev.summary}</div>
                          <div className="font-mono text-[10px] text-slate-500">sha256: {ev.payload_sha256.slice(0, 16)}…</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Chronological Timeline & Recommendations */}
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                <div className="soc-surface p-4 lg:col-span-8">
                  <h3 className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-white">
                    <Clock size={13} className="text-sky-400" /> Chronological Session Timeline ({report.timeline.length} events)
                  </h3>
                  <div className="max-h-72 space-y-1.5 overflow-y-auto">
                    {report.timeline.map((ev) => (
                      <div key={ev.event_id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-[#060b16] px-3 py-2 text-xs">
                        <div className="flex items-center gap-2">
                          <span className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${ev.event_type === "SECURITY_ALERT" ? "bg-rose-500/20 text-rose-300" : "bg-slate-800 text-sky-300"}`}>
                            {ev.rule_id || ev.event_type}
                          </span>
                          <span className="text-slate-200">{ev.summary}</span>
                        </div>
                        <span className="font-mono text-[10px] text-slate-500">{fmtTime(ev.timestamp)}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="soc-surface p-4 lg:col-span-4">
                  <h3 className="mb-2 text-xs font-semibold text-white">Modes &amp; Recommendations</h3>
                  <div className="mb-3 flex flex-wrap gap-1.5">
                    {report.flight_modes.length === 0 ? (
                      <span className="text-xs text-slate-500">No mode transitions recorded.</span>
                    ) : (
                      report.flight_modes.map((m, i) => (
                        <span key={`${m}-${i}`} className="rounded-md border border-slate-700 bg-[#060b16] px-2 py-0.5 font-mono text-[10px] text-sky-300">
                          {m}
                        </span>
                      ))
                    )}
                  </div>
                  <ul className="space-y-2 text-xs text-slate-300">
                    {report.final_security_assessment.recommendations.map((rec, i) => (
                      <li key={i} className="rounded-lg border border-slate-800 bg-[#060b16] p-2.5">{rec}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* SUB-TAB 3: Rule Lifecycle Compatibility Matrix */}
      {subTab === "matrix" && (
        <div className="soc-surface overflow-x-auto p-4">
          <h3 className="mb-3 text-sm font-semibold text-white">R001–R014 Lifecycle Compatibility Matrix (DVD)</h3>
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-3 py-2">Rule</th>
                <th className="px-3 py-2">Level</th>
                <th className="px-3 py-2">Required Input</th>
                <th className="px-3 py-2">Active States</th>
                <th className="px-3 py-2">DVD</th>
                <th className="px-3 py-2">Notes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {ruleMatrix.map((r) => (
                <tr key={r.rule_id} className="hover:bg-slate-800/35">
                  <td className="px-3 py-2.5 font-mono font-bold text-sky-300">{r.rule_id}</td>
                  <td className="px-3 py-2.5 font-mono text-slate-300">{r.level}</td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-slate-300">{r.required_input}</td>
                  <td className="px-3 py-2.5 text-[11px] text-slate-200">{r.active_states.join(", ")}</td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-emerald-300">{r.dvd_compatible ? "YES" : "NO"}</td>
                  <td className="px-3 py-2.5 text-[11px] text-slate-400">{r.notes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
