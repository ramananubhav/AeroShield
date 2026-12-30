import React, { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ClipboardList,
  Clock,
  Download,
  FileSearch,
  Lock,
  Plane,
  Radio,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type {
  DVDStageStatus,
  FlightAnalysisReport,
  FlightEventRecord,
  FlightSession,
  FlightStateSnapshot,
  FlightTelemetrySample,
  InvestigationPivot,
  TelemetrySnapshot,
} from "../types/soc";
import { apiFetch } from "../utils/api";
import { formatIstTime } from "../utils/time";

const FlightSensorPlots = lazy(() =>
  import("./FlightSensorPlots").then((m) => ({ default: m.FlightSensorPlots }))
);

interface Props {
  flight?: FlightStateSnapshot;
  telemetry: TelemetrySnapshot | null;
  dvdStages?: DVDStageStatus[];
  theme?: "dark" | "light";
  onNavigate?: (tab: "incidents" | "forensics" | "realtime_logs" | "attacks") => void;
  onOpenInvestigation?: (pivot: InvestigationPivot) => void;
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
  return formatIstTime(ts);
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
        <line x1={PAD} y1={H - PAD} x2={W - PAD} y2={H - PAD} stroke="rgba(100,116,139,0.28)" strokeWidth="1" />
        <polyline fill="none" stroke={color} strokeWidth="2.2" points={points} />
      </svg>
    </div>
  );
};

export const FlightLifecycleView: React.FC<Props> = ({ flight, telemetry, dvdStages, theme = "dark", onNavigate, onOpenInvestigation }) => {
  const [subTab, setSubTab] = useState<LifecycleSubTab>("operations");
  const [sessions, setSessions] = useState<FlightSession[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<string>("");
  const [report, setReport] = useState<FlightAnalysisReport | null>(null);
  const [reportTelemetry, setReportTelemetry] = useState<FlightTelemetrySample[]>([]);
  const [telemetryLoading, setTelemetryLoading] = useState<boolean>(false);
  const [logFilter, setLogFilter] = useState<string>("");
  const [showAllLogs, setShowAllLogs] = useState<boolean>(false);
  const [stage2MismatchReady, setStage2MismatchReady] = useState<boolean>(false);
  const [showMetaEvents, setShowMetaEvents] = useState<boolean>(false);
  const [analyzingId, setAnalyzingId] = useState<string>("");
  const skipAutoLoadRef = useRef<string | null>(null);
  const reportRef = useRef<HTMLDivElement | null>(null);
  const [idleAlerts, setIdleAlerts] = useState<FlightEventRecord[]>([]);
  const [activeEvents, setActiveEvents] = useState<FlightEventRecord[]>([]);
  const [ruleMatrix, setRuleMatrix] = useState<RuleCompat[]>([]);
  const [busy, setBusy] = useState<string>("");
  const [err, setErr] = useState<string | null>(null);
  const [latestArchive, setLatestArchive] = useState<FlightAnalysisReport | null>(null);
  const [latestTelemetry, setLatestTelemetry] = useState<{ timestamp: number; rel_alt?: number | null; groundspeed?: number | null }[]>([]);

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

  const loadReportTelemetry = useCallback(async (sid: string) => {
    setTelemetryLoading(true);
    try {
      const tr = await apiFetch(`/api/flight/sessions/${encodeURIComponent(sid)}/telemetry?limit=5000`);
      if (tr.ok) {
        const td = (await tr.json()) as { samples?: FlightTelemetrySample[] };
        setReportTelemetry(td.samples || []);
      } else {
        setReportTelemetry([]);
      }
    } catch {
      setReportTelemetry([]);
    } finally {
      setTelemetryLoading(false);
    }
  }, []);

  const loadExistingReport = useCallback(async (sid: string) => {
    if (!sid) return;
    setReport(null);
    setReportTelemetry([]);
    try {
      const r = await apiFetch(`/api/flight/sessions/${encodeURIComponent(sid)}/report`);
      if (r.ok) {
        const d = (await r.json()) as { report: FlightAnalysisReport | null };
        if (d.report) {
          setReport(d.report);
          void loadReportTelemetry(sid);
        }
      }
    } catch {
      /* no report yet */
    }
  }, [loadReportTelemetry]);

  useEffect(() => {
    if (subTab !== "analyze" || !selectedSessionId) return;
    if (skipAutoLoadRef.current === selectedSessionId) {
      skipAutoLoadRef.current = null;
      return;
    }
    void loadExistingReport(selectedSessionId);
  }, [subTab, selectedSessionId, loadExistingReport]);

  // Automatically surface the most recent recorded flight's plots while IDLE
  const latestSession = sessions[0] || null;
  useEffect(() => {
    if (flight?.session_active || !latestSession) return;
    let cancelled = false;
    apiFetch(`/api/flight/sessions/${encodeURIComponent(latestSession.session_id)}/telemetry?limit=240`)
      .then((r) => (r.ok ? r.json() : null))
      .then((d: { samples?: { timestamp: number; rel_alt?: number | null; groundspeed?: number | null }[] } | null) => {
        if (!cancelled && d?.samples) setLatestTelemetry(d.samples);
      })
      .catch(() => {});
    apiFetch(`/api/flight/sessions/${encodeURIComponent(latestSession.session_id)}/report`)
      .then((r) => (r.ok ? r.json() : null))
      .then((d: { report?: FlightAnalysisReport } | null) => {
        if (!cancelled) setLatestArchive(d?.report || null);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [flight?.session_active, latestSession?.session_id, latestSession?.telemetry_count]);

  const runAnalyzeLogs = async (sid: string) => {
    if (!sid) return;
    skipAutoLoadRef.current = sid;
    setSelectedSessionId(sid);
    setBusy("analyze");
    setAnalyzingId(sid);
    setErr(null);
    setShowAllLogs(false);
    setLogFilter("");
    try {
      const [res] = await Promise.all([
        apiFetch(`/api/flight/sessions/${encodeURIComponent(sid)}/analyze`, { method: "POST" }),
        loadReportTelemetry(sid),
      ]);
      if (!res.ok) {
        throw new Error(`Analyze Logs failed (HTTP ${res.status})`);
      }
      const d = (await res.json()) as { report: FlightAnalysisReport };
      setReport(d.report);
      void loadMeta();
      window.setTimeout(() => {
        reportRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
      }, 60);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to analyze logs");
    } finally {
      setBusy("");
      setAnalyzingId("");
    }
  };

  const stage2ActiveInDvd = useMemo(
    () => (dvdStages || []).some((s) => s.code.toLowerCase() === "stage2" && s.status.toLowerCase() === "active"),
    [dvdStages]
  );

  // Debounce Stage 2 mismatch notice by 6s so normal Stage 2 arming transitions never flash it.
  useEffect(() => {
    const disarmedIdle = (flight?.state || "IDLE") === "IDLE" && !flight?.armed;
    if (!stage2ActiveInDvd || !disarmedIdle) {
      setStage2MismatchReady(false);
      return;
    }
    const timer = window.setTimeout(() => setStage2MismatchReady(true), 6000);
    return () => window.clearTimeout(timer);
  }, [stage2ActiveInDvd, flight?.state, flight?.armed]);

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
  const archiveAltSeries = useMemo(
    () => latestTelemetry.map((s) => ({ t: s.timestamp, v: Number(s.rel_alt ?? 0) })),
    [latestTelemetry]
  );
  const archiveSpeedSeries = useMemo(
    () => latestTelemetry.map((s) => ({ t: s.timestamp, v: Number(s.groundspeed ?? 0) })),
    [latestTelemetry]
  );

  const reportAlerts = useMemo(
    () => (report?.timeline || []).filter((e) => e.event_type === "SECURITY_ALERT"),
    [report]
  );
  const filteredTimeline = useMemo(
    () => (report?.timeline || []).filter((e) => showMetaEvents || e.event_type !== "ANALYZE_LOGS"),
    [report, showMetaEvents]
  );
  const filteredReportLogs = useMemo(() => {
    const q = logFilter.trim().toLowerCase();
    if (!q) return reportTelemetry;
    return reportTelemetry.filter((s) =>
      `${s.flight_mode || ""} ${s.armed ? "armed" : "disarmed"} ${s.source_ip || ""} ${s.current_waypoint ?? ""}`.toLowerCase().includes(q)
    );
  }, [reportTelemetry, logFilter]);
  const visibleReportLogs = showAllLogs ? filteredReportLogs : filteredReportLogs.slice(0, 200);

  const downloadFlightBundle = () => {
    if (!report) return;
    const blob = new Blob(
      [JSON.stringify({ report, alerts: reportAlerts, telemetry_logs: reportTelemetry }, null, 2)],
      { type: "application/json" }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${report.session_id}-post-flight-analysis.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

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

      {/* Mismatch notice if DVD marked Stage 2 active while FC remains disarmed (>6s sustained) */}
      {(() => {
        const s2Active = stage2ActiveInDvd && stage2MismatchReady;
        const battV = telemetry?.battery?.voltage;
        const lowBatt = typeof battV === "number" && battV > 0 && battV < 10.0;
        if (state !== "IDLE" || flight?.armed || (!s2Active && !lowBatt)) return null;
        return (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
            <div className="flex items-center gap-2">
              <AlertTriangle size={14} className="shrink-0 text-amber-300" />
              <span>
                {s2Active ? (
                  <>
                    DVD marked <strong>Stage 2</strong> active, but the flight controller is still{" "}
                    <strong>disarmed (IDLE)</strong>
                    {lowBatt ? (
                      <>
                        {" "}
                        — FC battery is <strong className="font-mono">{battV.toFixed(2)} V</strong> (&lt; 10.0 V), blocking ArduCopter arming.
                      </>
                    ) : (
                      " — arming timed out or did not complete."
                    )}
                  </>
                ) : (
                  <>
                    FC battery is <strong className="font-mono">{battV?.toFixed(2)} V</strong> (&lt; 10.0 V) — ArduCopter may refuse Stage 2 arming until restored.
                  </>
                )}
              </span>
            </div>
            {onNavigate && (
              <button
                onClick={() => onNavigate("attacks")}
                className="rounded-lg border border-amber-400/40 bg-amber-500/15 px-2.5 py-1 text-[11px] font-semibold text-amber-100 hover:bg-amber-500/25"
              >
                Open Restore Drone State
              </button>
            )}
          </div>
        );
      })()}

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
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                <div className="soc-surface flex flex-col items-center justify-center p-8 text-center lg:col-span-7">
                  <Radio size={26} className="text-slate-500" />
                  <div className="mt-2.5 text-sm font-semibold text-white">
                    No active flight session. Telemetry collection is waiting for drone arming.
                  </div>
                  <p className="mt-1.5 max-w-md text-xs text-slate-400">
                    Routine idle packets are suppressed from flight logs (
                    <span className="font-mono text-emerald-300">{flight?.telemetry_metrics?.idle_suppressed_count ?? 0}</span>{" "}
                    suppressed). Security IDS remains active in every state.
                  </p>
                  {latestSession && (
                    <button
                      onClick={() => {
                        setSelectedSessionId(latestSession.session_id);
                        setSubTab("analyze");
                      }}
                      className="soc-btn-primary mt-4"
                    >
                      <FileSearch size={13} /> Open Latest Flight Report ({latestSession.session_id})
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
                    <p className="rounded-lg border border-[#1f2a40] bg-[#0b1220] p-4 text-xs text-slate-400">
                      Security detection is actively watching MAVLink/network traffic. No unauthorized idle activity recorded yet.
                    </p>
                  ) : (
                    <div className="max-h-52 space-y-2 overflow-y-auto pr-1">
                      {idleAlerts.slice(0, 12).map((ev) => (
                        <button
                          key={ev.event_id}
                          type="button"
                          onClick={() =>
                            onOpenInvestigation
                              ? onOpenInvestigation({
                                  ruleId: ev.rule_id || undefined,
                                  tab: "events",
                                  originLabel: "Flight Ops (Idle)",
                                })
                              : onNavigate?.("incidents")
                          }
                          className="w-full rounded-lg border border-[#1f2a40] bg-[#0b1220] p-2.5 text-left text-[11px] transition hover:border-amber-400"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono font-bold text-amber-300">{ev.rule_id || ev.event_type} →</span>
                            <span className="font-mono text-[10px] text-slate-500">{fmtTime(ev.timestamp)}</span>
                          </div>
                          <div className="mt-1 text-slate-300">{ev.summary}</div>
                          <div className="mt-1 font-mono text-[10px] text-slate-500">
                            session=NULL (idle) {ev.evidence_id ? `· ${ev.evidence_id}` : ""}
                          </div>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {latestSession && latestTelemetry.length > 0 && (
                <div className="soc-surface space-y-3 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="rounded border border-[#26344f] bg-[#0b1220] px-2 py-0.5 font-mono text-[10px] font-bold text-sky-300">
                        ARCHIVED · {latestSession.state}
                      </span>
                      <span className="font-semibold text-white">Latest Recorded Flight: {latestSession.session_id}</span>
                      <span className="font-mono text-[11px] text-slate-400">
                        {latestSession.duration_s.toFixed(1)} s · max {latestSession.max_alt_m.toFixed(2)} m · {latestSession.telemetry_count} samples · {latestSession.alert_count} alerts
                        {latestArchive?.final_security_assessment?.verdict ? ` · ${latestArchive.final_security_assessment.verdict}` : ""}
                      </span>
                    </div>
                    <button
                      onClick={() => {
                        setSelectedSessionId(latestSession.session_id);
                        setSubTab("analyze");
                        void runAnalyzeLogs(latestSession.session_id);
                      }}
                      className="soc-btn-ghost"
                    >
                      <ClipboardList size={12} /> Analyze Logs
                    </button>
                  </div>
                  <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                    <MiniLineChart data={archiveAltSeries} color="#009cde" label="Last Flight Altitude AGL" unit="m" />
                    <MiniLineChart data={archiveSpeedSeries} color="#10b981" label="Last Flight Groundspeed" unit="m/s" />
                  </div>
                </div>
              )}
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

      {/* SUB-TAB 2: Analyze Logs (Exploit-DB Session Ledger + Post-Flight Report) */}
      {subTab === "analyze" && (
        <div className="space-y-4">
          {sessions.length > 0 && (
            <div className="soc-surface overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1f2a40] px-4 py-3">
                <span className="text-xs font-semibold text-white">Recorded Flight Sessions Ledger ({sessions.length})</span>
                <span className="font-mono text-[10px] text-slate-400">Click any row or Analyze button to view post-flight logs &amp; alerts below</span>
              </div>
              <div className="max-h-[260px] overflow-auto">
                <table className="soc-table">
                  <thead className="sticky top-0 z-10 bg-[#0b1220]">
                    <tr>
                      <th>Session ID</th>
                      <th>Status</th>
                      <th>Started</th>
                      <th>Duration</th>
                      <th>Max Alt</th>
                      <th>Samples</th>
                      <th>Alerts</th>
                      <th>Peak Risk</th>
                      <th className="text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sessions.map((s) => {
                      const sel = s.session_id === selectedSessionId;
                      const isAnalyzing = analyzingId === s.session_id;
                      const isShowing = report?.session_id === s.session_id && !isAnalyzing;
                      return (
                        <tr
                          key={s.session_id}
                          onClick={() => void runAnalyzeLogs(s.session_id)}
                          className={`cursor-pointer transition ${sel ? "bg-[#0070ba]/15" : "hover:bg-slate-800/30"}`}
                        >
                          <td className="whitespace-nowrap font-mono font-bold text-sky-300">{s.session_id}</td>
                          <td className="whitespace-nowrap">
                            <span className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold ${
                              s.state === "COMPLETED" ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300" :
                              s.active ? "border-sky-500/40 bg-sky-500/15 text-sky-200" :
                              "border-amber-500/35 bg-amber-500/10 text-amber-300"
                            }`}>{s.state}</span>
                          </td>
                          <td className="whitespace-nowrap font-mono text-[11px] text-slate-400">{fmtTime(s.start_time)}</td>
                          <td className="whitespace-nowrap font-mono tabular-nums text-slate-200">{s.duration_s.toFixed(1)} s</td>
                          <td className="whitespace-nowrap font-mono tabular-nums text-slate-200">{s.max_alt_m.toFixed(2)} m</td>
                          <td className="font-mono tabular-nums text-slate-300">{s.telemetry_count}</td>
                          <td className={`font-mono tabular-nums font-semibold ${s.alert_count > 0 ? "text-rose-300" : "text-emerald-300"}`}>{s.alert_count}</td>
                          <td className="font-mono tabular-nums text-slate-200">{s.peak_risk_score.toFixed(0)}</td>
                          <td className="text-right">
                            <button
                              type="button"
                              disabled={isAnalyzing}
                              onClick={(e) => {
                                e.stopPropagation();
                                void runAnalyzeLogs(s.session_id);
                              }}
                              className={
                                isShowing
                                  ? "inline-flex items-center gap-1 rounded-lg border border-sky-400 bg-sky-500/20 px-2.5 py-1 text-[11px] font-semibold text-sky-200"
                                  : "soc-btn-ghost py-1 text-[11px] disabled:opacity-50"
                              }
                            >
                              {isAnalyzing ? "Analyzing..." : isShowing ? "Viewing" : "Analyze"}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div ref={reportRef} className="soc-surface flex flex-wrap items-center justify-between gap-2.5 p-3.5">
            <div className="flex min-w-0 flex-wrap items-center gap-2.5">
              <label className="whitespace-nowrap text-xs font-medium text-slate-400">Session:</label>
              <select
                value={selectedSessionId}
                onChange={(e) => setSelectedSessionId(e.target.value)}
                className="max-w-[440px] rounded-lg border border-slate-700 bg-[#060b16] px-3 py-1.5 font-mono text-xs text-slate-200"
              >
                {sessions.length === 0 && <option value="">No flight sessions recorded yet</option>}
                {sessions.map((s) => (
                  <option key={s.session_id} value={s.session_id}>
                    {s.session_id} [{s.state}] · {s.duration_s.toFixed(1)}s · {s.max_alt_m.toFixed(1)}m · {s.alert_count} alerts
                  </option>
                ))}
              </select>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {report && (
                <button
                  type="button"
                  onClick={downloadFlightBundle}
                  className="soc-btn-ghost inline-flex items-center gap-1.5 whitespace-nowrap py-1.5 text-xs"
                >
                  <Download size={13} /> Export Logs JSON
                </button>
              )}
              <button
                disabled={!selectedSessionId || busy === "analyze"}
                onClick={() => void runAnalyzeLogs(selectedSessionId)}
                className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-45"
              >
                <ClipboardList size={13} /> {busy === "analyze" ? "Analyzing..." : "Analyze Logs"}
              </button>
            </div>
          </div>

          {!report ? (
            <div className="soc-surface p-8 text-center text-xs text-slate-400">
              {busy === "analyze"
                ? `Loading post-flight logs and alerts for ${analyzingId || selectedSessionId}...`
                : sessions.length === 0
                ? "Complete a DVD flight to generate a session for analysis."
                : "Click any flight session row or Analyze button above to display its post-flight analysis, alerts, and full telemetry logs."}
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
                    {report.session_id} · {report.report_id || "LIVE"} · Peak Risk {report.risk_assessment.peak_risk_score}/100 ({report.risk_assessment.risk_level}) · Avg {report.risk_assessment.average_risk_score}
                  </span>
                </div>
                <p className="mt-2 text-xs opacity-90">{report.final_security_assessment.summary}</p>
                <div className="mt-2 flex flex-wrap gap-3 text-[11px] opacity-75">
                  <span className="inline-flex items-center gap-1"><Lock size={11} /> {report.final_security_assessment.read_only_guarantee}</span>
                  <span>· {report.final_security_assessment.upstream_dvd_note}</span>
                </div>
              </div>

              {/* Full-Duration Interactive Post-Flight Sensor Plots */}
              <Suspense
                fallback={
                  <div className="soc-surface p-6 text-center text-xs text-slate-400">
                    Loading post-flight sensor plots...
                  </div>
                }
              >
                <FlightSensorPlots
                  sessionId={report.session_id}
                  samples={reportTelemetry}
                  alerts={reportAlerts}
                  modeTransitions={report.mode_transitions || []}
                  riskProgression={report.risk_assessment.progression || []}
                  loading={telemetryLoading}
                  theme={theme}
                />
              </Suspense>

              {/* Alerts Incurred During This Flight */}
              <div className="soc-surface overflow-hidden">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1f2a40] px-4 py-3">
                  <h3 className="flex items-center gap-1.5 text-xs font-semibold text-white">
                    <ShieldAlert size={14} className={reportAlerts.length > 0 ? "text-rose-400" : "text-emerald-400"} />
                    Alerts Incurred During This Flight ({reportAlerts.length})
                  </h3>
                  <span className="font-mono text-[10px] text-slate-400">Strictly scoped to {report.session_id}</span>
                </div>
                {reportAlerts.length === 0 ? (
                  <div className="p-5 text-xs text-emerald-300">No security alerts occurred during this flight.</div>
                ) : (
                  <div className="max-h-[300px] overflow-auto">
                    <table className="soc-table">
                      <thead className="sticky top-0 z-10 bg-[#0b1220]">
                        <tr>
                          <th>Time</th>
                          <th>Rule</th>
                          <th>Severity</th>
                          <th>Risk</th>
                          <th>Source IP</th>
                          <th>Description</th>
                          <th>Evidence</th>
                          <th className="text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {reportAlerts.map((ev) => {
                          const meta = (ev.metadata || {}) as Record<string, unknown>;
                          const srcIp = typeof meta.source_ip === "string" ? meta.source_ip : "—";
                          const risk = typeof meta.risk_score === "number" ? meta.risk_score.toFixed(1) : "—";
                          return (
                            <tr key={ev.event_id}>
                              <td className="font-mono text-[11px] text-slate-400">{fmtTime(ev.timestamp)}</td>
                              <td className="font-mono font-bold text-rose-300">{ev.rule_id || "—"}</td>
                              <td>
                                <span className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                                  ev.severity === "CRITICAL" ? "border-rose-500/40 bg-rose-500/15 text-rose-200" :
                                  ev.severity === "HIGH" ? "border-orange-500/40 bg-orange-500/15 text-orange-200" :
                                  ev.severity === "MEDIUM" ? "border-amber-500/40 bg-amber-500/15 text-amber-200" :
                                  "border-slate-700 bg-slate-900 text-slate-300"
                                }`}>{ev.severity}</span>
                              </td>
                              <td className="font-mono tabular-nums text-slate-200">{risk}</td>
                              <td className="font-mono text-sky-300">{srcIp}</td>
                              <td className="max-w-xs truncate text-xs text-slate-200" title={ev.summary}>{ev.summary}</td>
                              <td className="font-mono text-[10px] text-emerald-300">{ev.evidence_id || "—"}</td>
                              <td className="text-right">
                                <button
                                  type="button"
                                  onClick={() =>
                                    onOpenInvestigation
                                      ? onOpenInvestigation({
                                          ruleId: ev.rule_id || undefined,
                                          sessionId: report.session_id,
                                          tab: "events",
                                          originLabel: `Flight ${report.session_id}`,
                                        })
                                      : onNavigate?.("incidents")
                                  }
                                  className="soc-btn-ghost py-1 text-[10px]"
                                >
                                  Investigate →
                                </button>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Full Flight Telemetry Logs */}
              <div className="soc-surface overflow-hidden">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1f2a40] px-4 py-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-xs font-semibold text-white">
                      Flight Telemetry Logs ({filteredReportLogs.length}{filteredReportLogs.length !== reportTelemetry.length ? ` of ${reportTelemetry.length}` : ""})
                    </h3>
                    {filteredReportLogs.length > 200 && (
                      <button
                        type="button"
                        onClick={() => setShowAllLogs((v) => !v)}
                        className="soc-btn-ghost py-0.5 text-[10px]"
                      >
                        {showAllLogs ? "Show First 200" : `Show All ${filteredReportLogs.length}`}
                      </button>
                    )}
                  </div>
                  <div className="relative">
                    <Search size={12} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
                    <input
                      value={logFilter}
                      onChange={(e) => setLogFilter(e.target.value)}
                      placeholder="Filter mode, IP, armed, WP..."
                      className="w-56 rounded-lg border border-slate-700 bg-[#060b16] py-1 pl-7 pr-2.5 font-mono text-[11px] text-slate-200 focus:border-sky-400 focus:outline-none"
                    />
                  </div>
                </div>
                {reportTelemetry.length === 0 ? (
                  <div className="p-5 text-xs text-slate-400">No telemetry samples recorded for this flight session.</div>
                ) : (
                  <div className="max-h-[340px] overflow-auto">
                    <table className="soc-table font-mono text-[11px]">
                      <thead className="sticky top-0 z-10 bg-[#0b1220]">
                        <tr>
                          <th>Time</th>
                          <th>Mode</th>
                          <th>Armed</th>
                          <th>Rel Alt</th>
                          <th>Speed</th>
                          <th>Climb</th>
                          <th>Hdg</th>
                          <th>Position (Lat, Lon)</th>
                          <th>WP</th>
                          <th>Battery</th>
                          <th>GPS</th>
                          <th>Source</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visibleReportLogs.map((s, idx) => (
                          <tr key={`${s.timestamp}-${idx}`}>
                            <td className="text-slate-400">{fmtTime(s.timestamp)}</td>
                            <td className="text-sky-300">{s.flight_mode || "—"}</td>
                            <td className={s.armed ? "text-rose-300" : "text-emerald-300"}>{s.armed ? "ARMED" : "SAFE"}</td>
                            <td className="tabular-nums text-slate-200">{s.rel_alt != null ? `${Number(s.rel_alt).toFixed(2)}m` : "—"}</td>
                            <td className="tabular-nums text-slate-200">{s.groundspeed != null ? `${Number(s.groundspeed).toFixed(2)}` : "—"}</td>
                            <td className="tabular-nums text-slate-300">{s.climb_rate != null ? `${Number(s.climb_rate).toFixed(2)}` : "—"}</td>
                            <td className="tabular-nums text-slate-300">{s.heading != null ? `${Number(s.heading).toFixed(0)}°` : "—"}</td>
                            <td className="text-slate-300">
                              {s.lat != null && s.lon != null ? `${Number(s.lat).toFixed(5)}, ${Number(s.lon).toFixed(5)}` : "—"}
                            </td>
                            <td className="text-slate-300">{s.current_waypoint ?? "—"}</td>
                            <td className="tabular-nums text-slate-300">
                              {s.voltage != null ? `${Number(s.voltage).toFixed(2)}V` : "—"}{s.remaining != null ? ` (${s.remaining}%)` : ""}
                            </td>
                            <td className="text-slate-400">
                              {s.gps_fix != null ? `F${s.gps_fix}` : "—"}{s.satellites != null ? `/${s.satellites}s` : ""}
                            </td>
                            <td className="text-slate-400">{s.source_ip || "—"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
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
                    <p className="text-xs text-slate-400">
                      {reportAlerts.length > 0
                        ? `Use the Alerts Incurred During This Flight table above (${reportAlerts.length} alert(s)) to pivot straight into investigation.`
                        : `No incidents correlated explicitly to ${report.session_id}.`}
                    </p>
                  ) : (
                    <div className="space-y-2 text-xs">
                      {report.correlated_incidents.map((inc) => (
                        <button
                          key={inc.incident_id}
                          type="button"
                          onClick={() =>
                            onOpenInvestigation
                              ? onOpenInvestigation({
                                  incidentId: inc.incident_id,
                                  sessionId: report.session_id,
                                  tab: "events",
                                  originLabel: `Flight ${report.session_id}`,
                                })
                              : onNavigate?.("incidents")
                          }
                          className="w-full rounded-lg border border-slate-800 bg-[#060b16] p-2.5 text-left transition hover:border-sky-400"
                        >
                          <div className="flex items-center justify-between font-mono font-bold text-sky-300">
                            <span>{inc.incident_id}</span>
                            <span className="text-[10px]">Investigate →</span>
                          </div>
                          <div className="text-[11px] text-slate-300">{inc.title} · {inc.status}</div>
                          <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                            Sources: {inc.source_ips.join(", ") || "—"} · Risk {inc.risk_score.toFixed(1)}
                          </div>
                        </button>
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
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <h3 className="flex items-center gap-1.5 text-xs font-semibold text-white">
                      <Clock size={13} className="text-sky-400" /> Chronological Lifecycle Timeline ({filteredTimeline.length} events)
                    </h3>
                    <button
                      type="button"
                      onClick={() => setShowMetaEvents((v) => !v)}
                      className="text-[10px] font-mono text-slate-400 hover:text-sky-300"
                    >
                      {showMetaEvents ? "Hide Analyze-Run Logs" : "Show Analyze-Run Logs"}
                    </button>
                  </div>
                  <div className="max-h-72 space-y-1.5 overflow-y-auto">
                    {filteredTimeline.map((ev) => (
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
