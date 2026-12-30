import React, { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  Compass,
  Crosshair,
  MapPin,
  Network,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { AttackSurfacePanel } from "./AttackSurfacePanel";
import { LiveGpsMap } from "./LiveGpsMap";
import { AttitudeHorizon, LiveWaveformChart } from "./TelemetryCharts";
import type {
  CaptureStatus,
  DVDAttackSpec,
  FlightStateSnapshot,
  MAVEvent,
  MetricSample,
  MissionState,
  RealtimeLogEntry,
  SecurityAlert,
  InvestigationPivot,
  SOCIncident,
  SOCSummary,
  SourceIPRecord,
  StatusPayload,
  TelemetrySnapshot,
} from "../types/soc";

interface Props {
  summary: SOCSummary | null;
  status?: StatusPayload;
  capture?: CaptureStatus;
  mission?: MissionState;
  telemetry: TelemetrySnapshot | null;
  flight?: FlightStateSnapshot;
  events: MAVEvent[];
  alerts: SecurityAlert[];
  incidents: SOCIncident[];
  sources: SourceIPRecord[];
  attacks: DVDAttackSpec[];
  telemetryLogs?: RealtimeLogEntry[];
  history: MetricSample[];
  onAcknowledge?: (alertId: string) => void;
  onFilterQuery: (q: string) => void;
  onOpenInvestigation?: (pivot: InvestigationPivot) => void;
  onNavigate: (tab: "discover" | "incidents" | "sources" | "attacks" | "realtime_logs" | "flight_lifecycle") => void;
}

type OverviewWorkspace = "map" | "trends" | "alerts" | "surface";

function severityPill(sev: string): string {
  const s = (sev || "").toUpperCase();
  if (s === "CRITICAL") return "border-rose-500/40 bg-rose-500/15 text-rose-300";
  if (s === "HIGH") return "border-orange-500/40 bg-orange-500/15 text-orange-300";
  if (s === "MEDIUM") return "border-amber-500/40 bg-amber-500/15 text-amber-200";
  return "border-emerald-500/35 bg-emerald-500/15 text-emerald-300";
}

export const SiemOverviewView: React.FC<Props> = ({
  summary,
  status,
  capture,
  mission,
  telemetry,
  flight,
  events,
  alerts,
  incidents,
  sources,
  attacks,
  telemetryLogs = [],
  history,
  onAcknowledge,
  onFilterQuery,
  onOpenInvestigation,
  onNavigate,
}) => {
  const [workspace, setWorkspace] = useState<OverviewWorkspace>("map");

  const attackerIps = useMemo(() => sources.filter((s) => s.alert_count > 0), [sources]);
  const attackerIpSet = useMemo(() => new Set(attackerIps.map((s) => s.ip)), [attackerIps]);
  const detectedCount = useMemo(() => attacks.filter((a) => a.detected).length, [attacks]);

  const histogramBars = useMemo(() => {
    const buckets: { label: string; crit: number; high: number; med: number; low: number }[] = Array.from(
      { length: 24 },
      (_, idx) => ({ label: `Window ${idx + 1}`, crit: 0, high: 0, med: 0, low: 0 })
    );
    if (alerts.length === 0) return buckets;
    const minT = Math.min(...alerts.map((a) => a.timestamp));
    const maxT = Math.max(...alerts.map((a) => a.timestamp));
    const span = Math.max(maxT - minT, 1);
    for (const a of alerts) {
      const idx = Math.min(23, Math.max(0, Math.floor(((a.timestamp - minT) / span) * 23)));
      const s = (a.severity || "").toUpperCase();
      if (s === "CRITICAL") buckets[idx].crit += 1;
      else if (s === "HIGH") buckets[idx].high += 1;
      else if (s === "MEDIUM") buckets[idx].med += 1;
      else buckets[idx].low += 1;
    }
    return buckets;
  }, [alerts]);

  const maxBucket = useMemo(
    () => Math.max(1, ...histogramBars.map((b) => b.crit + b.high + b.med + b.low)),
    [histogramBars]
  );

  const tacticStats = useMemo(() => {
    const map: Record<string, { tactic: string; count: number; sev: string }> = {};
    for (const inc of incidents) {
      const t = inc.tactic || inc.category || "Other";
      if (!map[t]) map[t] = { tactic: t, count: 0, sev: inc.highest_severity };
      map[t].count += inc.count;
    }
    return Object.values(map).sort((a, b) => b.count - a.count).slice(0, 6);
  }, [incidents]);

  const maxTacticCount = Math.max(1, ...tacticStats.map((t) => t.count));
  const maxPeerPkts = Math.max(1, ...sources.map((s) => s.packet_count));
  const sevCounts = summary?.alerts_by_severity || {};
  const riskScore = summary?.risk_score ?? 0;

  return (
    <div className="space-y-4">
      {/* Compact Event-Driven Flight Lifecycle Strip */}
      <div className="soc-surface flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2.5 font-mono">
          <span
            className={`rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${
              flight?.session_active
                ? "border-sky-500/45 bg-sky-500/15 text-sky-200"
                : "border-slate-700 bg-slate-900/70 text-slate-200"
            }`}
          >
            DRONE STATUS: {flight?.display_status || "IDLE"}
          </span>
          <span
            className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
              flight?.session_active
                ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                : "border-slate-700 bg-slate-900/70 text-slate-400"
            }`}
          >
            FLIGHT SESSION: {flight?.session_active ? `ACTIVE · ${flight.session_id}` : "NOT ACTIVE"}
          </span>
          <span className="rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
            SECURITY IDS: ACTIVE
          </span>
        </div>
        <div className="flex items-center gap-3">
          {!flight?.session_active && (
            <span className="hidden text-[11px] text-slate-500 xl:inline">
              Idle suppressed: {flight?.telemetry_metrics?.idle_suppressed_count ?? 0} packets
            </span>
          )}
          <button
            onClick={() => onNavigate("flight_lifecycle")}
            className="shrink-0 whitespace-nowrap font-medium text-sky-400 hover:text-sky-300"
          >
            Flight Lifecycle &amp; Logs →
          </button>
        </div>
      </div>

      {/* Row 1: Calm PayPal-style Hero Metric Cards (4 focused KPIs) */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="soc-surface flex flex-col justify-between p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Security Risk Score</span>
            {riskScore >= 60 ? (
              <ShieldAlert size={16} className="text-rose-400" />
            ) : (
              <ShieldCheck size={16} className="text-emerald-400" />
            )}
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span
              className={`text-2xl font-bold tracking-tight tabular-nums ${
                riskScore >= 60 ? "text-rose-400" : riskScore >= 30 ? "text-amber-300" : "text-white"
              }`}
            >
              {riskScore}
            </span>
            <span className="text-xs text-slate-500">/ 100 · {summary?.risk_level || "LOW"}</span>
          </div>
          <div className="mt-2 flex items-center justify-between gap-2 text-xs text-slate-400">
            <span className="truncate">{attackerIps.length} flagged source IP{attackerIps.length === 1 ? "" : "s"}</span>
            <button onClick={() => onNavigate("sources")} className="shrink-0 whitespace-nowrap font-medium text-sky-400 hover:text-sky-300">
              View sources →
            </button>
          </div>
        </div>

        <button
          onClick={() => onNavigate("incidents")}
          className="soc-surface flex flex-col justify-between p-4 text-left transition hover:border-sky-500/40"
        >
          <div className="flex w-full items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Active Incidents</span>
            <AlertTriangle size={16} className="text-amber-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold tracking-tight text-white tabular-nums">
              {summary?.total_incidents ?? 0}
            </span>
            <span className="text-xs text-slate-400">{summary?.total_alerts ?? 0} alerts</span>
          </div>
          <div className="mt-2 flex w-full items-center justify-between gap-2 text-xs text-slate-400">
            <span className="truncate">Avg detect: {summary?.avg_detection_latency_ms ?? 0} ms</span>
            <span className="shrink-0 whitespace-nowrap font-medium text-sky-400">Investigate →</span>
          </div>
        </button>

        <div className="soc-surface flex flex-col justify-between p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Drone Flight &amp; Link</span>
            <Activity size={16} className="text-sky-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold tracking-tight text-white">
              {telemetry?.flight_mode || "Waiting"}
            </span>
            <span
              className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                telemetry?.armed ? "bg-amber-500/15 text-amber-300" : "bg-emerald-500/15 text-emerald-300"
              }`}
            >
              {telemetry?.armed ? "Armed" : "Safe"}
            </span>
          </div>
          <div className="mt-2 flex items-center justify-between gap-2 text-xs text-slate-400">
            <span className="tabular-nums">{summary?.event_rate_eps ?? 0} msgs/sec</span>
            <button
              onClick={() => onNavigate("realtime_logs")}
              className="shrink-0 whitespace-nowrap font-medium text-sky-400 hover:text-sky-300"
            >
              Telemetry logs →
            </button>
          </div>
        </div>

        <button
          onClick={() => onNavigate("attacks")}
          className="soc-surface flex flex-col justify-between p-4 text-left transition hover:border-emerald-500/40"
        >
          <div className="flex w-full items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Rule Coverage Verified</span>
            <Crosshair size={16} className="text-emerald-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold tracking-tight text-emerald-400 tabular-nums">{detectedCount}</span>
            <span className="text-xs text-slate-400">of {attacks.length || 14} scenarios</span>
          </div>
          <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-900">
            <div
              className="h-full rounded-full bg-gradient-to-r from-emerald-500 to-sky-400 transition-all"
              style={{ width: `${Math.round((detectedCount / (attacks.length || 14)) * 100)}%` }}
            />
          </div>
        </button>
      </div>

      {/* Workspace Pan Bar: let user glide cleanly between dedicated focused views */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="soc-pill-tabs">
          <button
            onClick={() => setWorkspace("map")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              workspace === "map"
                ? "bg-sky-500 text-slate-950 shadow-sm"
                : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
            }`}
          >
            <MapPin size={13} /> Live Map &amp; Vehicle Health
          </button>
          <button
            onClick={() => setWorkspace("trends")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              workspace === "trends"
                ? "bg-sky-500 text-slate-950 shadow-sm"
                : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
            }`}
          >
            <Activity size={13} /> Threat Trends &amp; Telemetry
          </button>
          <button
            onClick={() => setWorkspace("surface")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              workspace === "surface"
                ? "bg-sky-500 text-slate-950 shadow-sm"
                : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
            }`}
          >
            <ShieldCheck size={13} /> Attack Surface &amp; Posture
          </button>
          <button
            onClick={() => setWorkspace("alerts")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
              workspace === "alerts"
                ? "bg-sky-500 text-slate-950 shadow-sm"
                : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
            }`}
          >
            <Bell size={13} /> Priority Alerts &amp; Sources
            {alerts.length > 0 && (
              <span
                className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                  workspace === "alerts" ? "bg-slate-950/20 text-slate-950" : "bg-rose-500/20 text-rose-300"
                }`}
              >
                {alerts.length}
              </span>
            )}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
          {capture && (
            <button
              onClick={() => onNavigate("realtime_logs")}
              className={`rounded-lg border px-2.5 py-1 font-mono text-[11px] transition ${
                capture.is_running
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                  : "border-slate-800 bg-[#080f1e] text-slate-400 hover:border-slate-600"
              }`}
            >
              {capture.is_running
                ? capture.mode === "docker-bridge"
                  ? `TShark ${capture.bridge_interface || "br"} · ${capture.dissect_rate_pps} pps`
                  : `TShark UDP · ${capture.dissect_rate_pps} pps`
                : "TShark Idle"}
            </button>
          )}
          <span className="hidden sm:inline">Feed:</span>
          <span className="max-w-[210px] truncate rounded-lg border border-slate-800 bg-[#080f1e] px-2.5 py-1 font-mono text-[11px] text-sky-300">
            {telemetry?.last_source_ip || "Waiting"}:{telemetry?.last_source_port || 0}
          </span>
        </div>
      </div>

      {/* Focused Pan View 1: Live Map & Vehicle Health */}
      {workspace === "map" && (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-12 xl:items-stretch">
          <div className="soc-surface flex flex-col p-5 xl:col-span-8">
            <div className="mb-3 flex items-start justify-between gap-4">
              <div className="min-w-0">
                <h2 className="text-base font-semibold text-white">Live GPS Track &amp; Airspace Position</h2>
                <p className="mt-0.5 truncate text-xs text-slate-400">
                  Real-time UAV path with planned waypoints and source markers.
                </p>
              </div>
              <button
                onClick={() => onNavigate("discover")}
                className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap pt-0.5 text-xs font-medium text-sky-400 hover:text-sky-300"
              >
                Inspect packets <ArrowRight size={13} />
              </button>
            </div>
            <LiveGpsMap
              events={events}
              telemetry={telemetry}
              attackerIps={attackerIpSet}
              waypoints={mission?.waypoints || []}
            />
          </div>

          <div className="space-y-4 xl:col-span-4">
            <div className="soc-surface p-4">
              <div className="mb-2.5 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">Attitude &amp; Horizon</h3>
                <Compass size={15} className="text-sky-400" />
              </div>
              <AttitudeHorizon telemetry={telemetry} />
            </div>

            <div className="soc-surface p-4">
              <h3 className="mb-3 text-sm font-semibold text-white">Mission &amp; Safety Readout</h3>
              <div className="grid grid-cols-2 gap-2.5 text-xs">
                <div className="soc-surface-muted p-3">
                  <div className="text-slate-400">Flight Phase</div>
                  <div className="mt-1 font-mono text-sm font-semibold text-white">
                    {mission?.flight_phase || "STANDBY"}
                  </div>
                </div>
                <div className="soc-surface-muted p-3">
                  <div className="text-slate-400">Route Deviation</div>
                  <div
                    className={`mt-1 font-mono text-sm font-semibold ${
                      mission?.in_deviation_episode ? "text-rose-400" : "text-emerald-300"
                    }`}
                  >
                    {mission?.deviation_m != null ? `${mission.deviation_m.toFixed(1)} m` : "0.0 m"}
                  </div>
                </div>
                <div className="soc-surface-muted p-3">
                  <div className="text-slate-400">Active Devices</div>
                  <div className="mt-1 font-mono text-sm font-semibold text-white">{sources.length}</div>
                </div>
                <div className="soc-surface-muted p-3">
                  <div className="text-slate-400">Latest Alert</div>
                  <div className="mt-1 truncate font-mono text-sm font-semibold text-amber-300">
                    {alerts[0]?.rule_id || "Clear"}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Focused Pan View 2: Threat Trends & Telemetry */}
      {workspace === "trends" && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
            <div className="soc-surface p-6 xl:col-span-7">
              <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold text-white">Alert Activity Over Time</h2>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Severity breakdown across the monitoring window — click any severity pill to search matching records.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <button
                    onClick={() => onFilterQuery("severity:CRITICAL")}
                    className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-2.5 py-1 font-mono text-rose-300 hover:bg-rose-500/20"
                  >
                    Crit {sevCounts.CRITICAL ?? 0}
                  </button>
                  <button
                    onClick={() => onFilterQuery("severity:HIGH")}
                    className="rounded-lg border border-orange-500/35 bg-orange-500/10 px-2.5 py-1 font-mono text-orange-300 hover:bg-orange-500/20"
                  >
                    High {sevCounts.HIGH ?? 0}
                  </button>
                  <button
                    onClick={() => onFilterQuery("severity:MEDIUM")}
                    className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-2.5 py-1 font-mono text-amber-200 hover:bg-amber-500/20"
                  >
                    Med {sevCounts.MEDIUM ?? 0}
                  </button>
                  <button
                    onClick={() => onFilterQuery("severity:LOW")}
                    className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 font-mono text-emerald-300 hover:bg-emerald-500/20"
                  >
                    Low {sevCounts.LOW ?? 0}
                  </button>
                </div>
              </div>

              <div className="flex h-48 items-end gap-2 rounded-xl border border-slate-800/70 bg-[#080f1e] px-4 pt-6 pb-3">
                {histogramBars.map((b, i) => {
                  const total = b.crit + b.high + b.med + b.low;
                  const hPct = (v: number) => `${Math.round((v / maxBucket) * 100)}%`;
                  return (
                    <div
                      key={i}
                      title={`${b.label}: ${total} alerts (Critical: ${b.crit}, High: ${b.high}, Medium: ${b.med}, Low: ${b.low})`}
                      className="flex h-full flex-1 flex-col justify-end gap-[1px]"
                    >
                      {b.crit > 0 && <div className="w-full rounded-t-[2px] bg-rose-500" style={{ height: hPct(b.crit) }} />}
                      {b.high > 0 && <div className="w-full bg-orange-500" style={{ height: hPct(b.high) }} />}
                      {b.med > 0 && <div className="w-full bg-amber-400" style={{ height: hPct(b.med) }} />}
                      {b.low > 0 && <div className="w-full rounded-b-[2px] bg-emerald-400" style={{ height: hPct(b.low) }} />}
                      {total === 0 && <div className="h-[2px] w-full rounded bg-slate-800" />}
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="soc-surface p-6 xl:col-span-5">
              <div className="mb-4 flex items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold text-white">Observed Attack Categories</h2>
                  <p className="mt-0.5 text-xs text-slate-400">Distribution of triggered tactics across active incidents.</p>
                </div>
                <button onClick={() => onNavigate("incidents")} className="shrink-0 whitespace-nowrap text-xs font-medium text-sky-400 hover:underline">
                  View all →
                </button>
              </div>
              <div className="space-y-4">
                {tacticStats.length === 0 ? (
                  <div className="soc-surface-muted p-8 text-center text-xs text-slate-400">
                    No suspicious attack categories recorded yet.
                  </div>
                ) : (
                  tacticStats.map((t) => (
                    <div key={t.tactic}>
                      <div className="mb-1.5 flex items-center justify-between text-xs">
                        <span className="truncate font-medium text-slate-200">{t.tactic}</span>
                        <span className="font-mono text-slate-400">{t.count} alerts</span>
                      </div>
                      <div className="h-2 overflow-hidden rounded-full bg-slate-900">
                        <div
                          className={`h-full rounded-full ${
                            t.sev === "CRITICAL" ? "bg-rose-500" : t.sev === "HIGH" ? "bg-orange-400" : "bg-sky-400"
                          }`}
                          style={{ width: `${Math.max(8, Math.round((t.count / maxTacticCount) * 100))}%` }}
                        />
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          <div className="soc-surface p-6">
            <div className="mb-3">
              <h2 className="text-base font-semibold text-white">Live Message Rate &amp; Signal Trend</h2>
              <p className="mt-0.5 text-xs text-slate-400">Continuous throughput and anomaly pulse timeline.</p>
            </div>
            <LiveWaveformChart history={history} />
          </div>

          <div className="soc-surface p-6">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-white">Latest Real-Time Telemetry Tail</h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Most recent MAVLink frames decoded by TShark across the independent DVD bridge.
                </p>
              </div>
              <button
                onClick={() => onNavigate("realtime_logs")}
                className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap text-xs font-medium text-sky-400 hover:text-sky-300"
              >
                Open Real-Time Logs <ArrowRight size={13} />
              </button>
            </div>
            <div className="space-y-2">
              {telemetryLogs.length === 0 ? (
                <div className="soc-surface-muted p-6 text-center text-xs text-slate-400">
                  Waiting for live wire frames from TShark...
                </div>
              ) : (
                telemetryLogs.slice(-6).reverse().map((l) => (
                  <div
                    key={l.seq}
                    className="soc-surface-muted flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 font-mono text-[11px]"
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <span className="text-slate-400">{l.src_ip}:{l.src_port}</span>
                      <span className="font-semibold text-sky-300">{l.msg_type}</span>
                      <span className="truncate text-slate-300">{l.summary}</span>
                    </div>
                    {l.alert_rule_ids && l.alert_rule_ids.length > 0 ? (
                      <div className="flex items-center gap-1">
                        {l.alert_rule_ids.map((rid) => (
                          <button
                            key={rid}
                            type="button"
                            onClick={() =>
                              onOpenInvestigation
                                ? onOpenInvestigation({
                                    ruleId: rid,
                                    srcIp: l.src_ip,
                                    tab: "events",
                                    originLabel: "Overview Telemetry",
                                  })
                                : onNavigate("incidents")
                            }
                            className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-200 hover:bg-rose-500/25"
                          >
                            {rid} →
                          </button>
                        ))}
                      </div>
                    ) : (
                      <span className="text-[10px] text-slate-500">{l.proto}</span>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Focused Pan View 3: Priority Alerts & Network Sources */}
      {workspace === "alerts" && (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
          <div className="soc-surface p-6 xl:col-span-8">
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h2 className="text-base font-semibold text-white">Recent Priority Alerts</h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Actionable detections with sender IP attribution and one-click packet filtering.
                </p>
              </div>
              <button onClick={() => onNavigate("discover")} className="text-xs font-medium text-sky-400 hover:underline">
                Search all logs →
              </button>
            </div>

            <div className="space-y-3">
              {alerts.slice(0, 12).map((a) => {
                const ip = a.supporting_data?.source_ip || "127.0.0.1";
                const port = a.supporting_data?.source_port || 0;
                const host = a.supporting_data?.source_host || "unknown host";
                return (
                  <div key={a.alert_id} className="soc-surface-muted p-4 transition hover:border-slate-700">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <span className="font-mono text-xs font-bold text-white">{a.rule_id}</span>
                        <span className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold ${severityPill(a.severity)}`}>
                          {a.severity}
                        </span>
                        <span className="text-xs text-slate-400">{a.category}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => onFilterQuery(`ip:${ip}`)}
                          className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-2.5 py-1 font-mono text-[11px] text-rose-200 hover:bg-rose-500/20"
                        >
                          From {ip}
                          {port ? `:${port}` : ""} ({host})
                        </button>
                        {onOpenInvestigation && (
                          <button
                            type="button"
                            onClick={() =>
                              onOpenInvestigation({
                                ruleId: a.rule_id,
                                alertId: a.alert_id,
                                srcIp: ip,
                                tab: "events",
                                originLabel: "Overview Alerts",
                              })
                            }
                            className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-2.5 py-1 text-xs font-semibold text-sky-200 hover:bg-sky-500/25"
                          >
                            Investigate →
                          </button>
                        )}
                        {onAcknowledge && (
                          <button
                            onClick={() => onAcknowledge(a.alert_id)}
                            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-300 hover:border-emerald-400 hover:text-emerald-300"
                          >
                            Acknowledge
                          </button>
                        )}
                      </div>
                    </div>
                    <p className="mt-2 text-xs leading-relaxed text-slate-300">{a.description}</p>
                  </div>
                );
              })}

              {alerts.length === 0 && (
                <div className="soc-surface-muted p-10 text-center">
                  <div className="text-sm font-medium text-slate-200">No alerts triggered yet</div>
                  <p className="mt-1 text-xs text-slate-400">
                    Everything looks calm on the drone network. Run a scenario in the Attack Simulator to verify detections.
                  </p>
                  <button
                    onClick={() => onNavigate("attacks")}
                    className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400"
                  >
                    Open Attack Simulator <ArrowRight size={13} />
                  </button>
                </div>
              )}
            </div>
          </div>

          <div className="soc-surface p-6 xl:col-span-4">
            <div className="mb-4 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Network size={16} className="text-sky-400" />
                <h2 className="text-base font-semibold text-white">Active Network Sources</h2>
              </div>
              <button onClick={() => onNavigate("sources")} className="shrink-0 whitespace-nowrap text-xs font-medium text-sky-400 hover:underline">
                See all →
              </button>
            </div>

            <div className="space-y-3">
              {sources.length === 0 ? (
                <div className="soc-surface-muted p-8 text-center text-xs text-slate-400">
                  Waiting for packets from the drone...
                </div>
              ) : (
                sources.slice(0, 6).map((s) => (
                  <button
                    key={s.ip}
                    onClick={() => onFilterQuery(`ip:${s.ip}`)}
                    className="soc-surface-muted block w-full p-3.5 text-left transition hover:border-sky-500/40"
                  >
                    <div className="flex items-center justify-between font-mono text-xs">
                      <span className={s.is_attacker ? "font-semibold text-rose-300" : "font-semibold text-sky-300"}>
                        {s.ip}
                      </span>
                      <span className="text-slate-400">
                        {s.packet_count} msgs · <span className="text-rose-300">{s.alert_count} alerts</span>
                      </span>
                    </div>
                    <div className="mt-1.5 flex items-center justify-between text-xs text-slate-400">
                      <span>{s.host}</span>
                      <span className="truncate font-mono text-[11px]">{s.rules_triggered.slice(0, 3).join(", ")}</span>
                    </div>
                    <div className="mt-2 h-1 overflow-hidden rounded-full bg-slate-900">
                      <div
                        className={s.is_attacker ? "h-full bg-rose-500" : "h-full bg-sky-500"}
                        style={{ width: `${Math.max(6, Math.round((s.packet_count / maxPeerPkts) * 100))}%` }}
                      />
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {workspace === "surface" && <AttackSurfacePanel />}

      {/* Calm System Capture Health Strip */}
      <div className="soc-surface-muted flex flex-wrap items-center justify-between gap-4 px-5 py-2.5 font-mono text-[11px] text-slate-400">
        <span>CAPTURE: {capture?.mode?.toUpperCase() || (status?.is_running ? "ACTIVE" : "STOPPED")}</span>
        <span>DISSECTED: {capture?.frames_dissected ?? summary?.total_events ?? 0}</span>
        <span>RATE: {capture?.dissect_rate_pps ?? 0} pps</span>
        <span>DEDUPED: {capture?.frames_deduped ?? 0}</span>
        <span>UPTIME: {status?.listener_uptime ? `${Math.round(status.listener_uptime)}s` : "0s"}</span>
      </div>
    </div>
  );
};
