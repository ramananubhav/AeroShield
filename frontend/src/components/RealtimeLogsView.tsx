import { formatIstTime } from "../utils/time";
import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Download,
  Filter,
  Pause,
  Play,
  Radio,
  Search,
  Terminal,
} from "lucide-react";
import type { CaptureStatus, InvestigationPivot, RealtimeLogEntry, TelemetrySnapshot } from "../types/soc";

interface Props {
  logs: RealtimeLogEntry[];
  capture?: CaptureStatus;
  telemetry: TelemetrySnapshot | null;
  busyAction?: string;
  onInspectInArkime: (q: string) => void;
  onOpenInvestigation?: (pivot: InvestigationPivot) => void;
  onStartCapture: () => void;
  onStopCapture: () => void;
}

const COMMON_MSG_TYPES = [
  "ALL",
  "HEARTBEAT",
  "GLOBAL_POSITION_INT",
  "GPS_RAW_INT",
  "ATTITUDE",
  "SYS_STATUS",
  "VFR_HUD",
  "COMMAND_LONG",
  "COMMAND_ACK",
  "SET_MODE",
  "PARAM_VALUE",
  "PARAM_SET",
  "MISSION_ITEM_INT",
  "STATUSTEXT",
  "SCALED_PRESSURE",
  "RAW_IMU",
];

function fmtClock(ts: number): string {
  return formatIstTime(ts, { withMs: true });
}

function severityBadge(sev?: string | null): string {
  const s = (sev || "").toUpperCase();
  if (s === "CRITICAL") return "border-rose-500/45 bg-rose-500/20 text-rose-200";
  if (s === "HIGH") return "border-orange-500/45 bg-orange-500/20 text-orange-200";
  if (s === "MEDIUM") return "border-amber-500/45 bg-amber-500/20 text-amber-200";
  return "border-sky-500/40 bg-sky-500/15 text-sky-200";
}

export const RealtimeLogsView: React.FC<Props> = ({
  logs,
  capture,
  telemetry,
  busyAction,
  onInspectInArkime,
  onOpenInvestigation,
  onStartCapture,
  onStopCapture,
}) => {
  const [msgFilter, setMsgFilter] = useState<string>("ALL");
  const [ipFilter, setIpFilter] = useState<string>("");
  const [alertsOnly, setAlertsOnly] = useState<boolean>(false);
  const [autoScroll, setAutoScroll] = useState<boolean>(true);
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);
  const [serverLogs, setServerLogs] = useState<RealtimeLogEntry[] | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const hasFilter = alertsOnly || msgFilter !== "ALL" || ipFilter.trim() !== "";

  useEffect(() => {
    if (!hasFilter) {
      setServerLogs(null);
      return;
    }
    let active = true;
    const loadFiltered = async () => {
      try {
        const params = new URLSearchParams({ limit: "150" });
        if (msgFilter !== "ALL") params.set("msg_type", msgFilter);
        if (ipFilter.trim()) params.set("src_ip", ipFilter.trim());
        if (alertsOnly) params.set("alerts_only", "true");
        const res = await fetch(`/api/ids/telemetry/logs?${params.toString()}`);
        if (!res.ok) return;
        const body = (await res.json()) as { logs?: RealtimeLogEntry[] };
        if (active && Array.isArray(body.logs)) setServerLogs(body.logs);
      } catch {
        // ignore transient network errors
      }
    };
    void loadFiltered();
    const timer = window.setInterval(() => void loadFiltered(), 2000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [hasFilter, alertsOnly, msgFilter, ipFilter]);

  const filteredLogs = useMemo(() => {
    const source = hasFilter && serverLogs !== null ? serverLogs : logs;
    const ipq = ipFilter.trim();
    return source.filter((entry) => {
      if (msgFilter !== "ALL" && (entry.msg_type || "").toUpperCase() !== msgFilter) return false;
      if (alertsOnly && (!entry.alert_rule_ids || entry.alert_rule_ids.length === 0)) return false;
      if (ipq && !entry.src_ip.includes(ipq) && !entry.dst_ip.includes(ipq) && !entry.src_host.includes(ipq)) {
        return false;
      }
      return true;
    });
  }, [hasFilter, serverLogs, logs, msgFilter, alertsOnly, ipFilter]);

  useEffect(() => {
    if (autoScroll && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [filteredLogs.length, autoScroll]);

  const exportUrl = (fmt: "jsonl" | "csv") => {
    const params = new URLSearchParams({ fmt });
    if (msgFilter !== "ALL") params.set("msg_type", msgFilter);
    if (ipFilter.trim()) params.set("src_ip", ipFilter.trim());
    if (alertsOnly) params.set("alerts_only", "true");
    return `/api/ids/telemetry/logs/export?${params.toString()}`;
  };

  const containers = capture?.dvd_network?.containers || [];

  return (
    <div className="space-y-4">
      {/* Capture Pipeline Banner */}
      <div className="soc-surface p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <Terminal size={17} className="text-sky-400" />
              <h2 className="text-base font-semibold text-white">Real-Time Telemetry &amp; TShark Wire Stream</h2>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${
                  capture?.is_running
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                    : "border-slate-700 bg-slate-900 text-slate-400"
                }`}
              >
                <Radio size={11} />
                {capture?.is_running
                  ? capture.mode === "docker-bridge"
                    ? `TShark Bridge (${capture.bridge_interface || "br-dvd"})`
                    : `TShark UDP (${(capture.bound_udp_ports || []).join(",")})`
                  : "Capture Stopped"}
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Live MAVLink v1/v2 packets dissected via <span className="font-mono text-slate-300">mavlink_2_common.lua</span> from independent DVD services.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {capture?.is_running ? (
              <button
                disabled={!!busyAction}
                onClick={onStopCapture}
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/20 disabled:opacity-50"
              >
                <Pause size={12} /> Stop TShark Capture
              </button>
            ) : (
              <button
                disabled={!!busyAction}
                onClick={onStartCapture}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
              >
                <Play size={12} /> Start TShark Capture
              </button>
            )}
          </div>
        </div>

        {/* Live Wire Telemetry KPIs */}
        <div className="mt-4 grid grid-cols-2 gap-3 text-xs sm:grid-cols-4 lg:grid-cols-6">
          <div className="soc-surface-muted p-3">
            <div className="text-slate-400">Dissect Rate</div>
            <div className="mt-1 font-mono text-sm font-semibold text-sky-300 tabular-nums">
              {capture?.dissect_rate_pps ?? 0} pps
            </div>
          </div>
          <div className="soc-surface-muted p-3">
            <div className="text-slate-400">Dissected Frames</div>
            <div className="mt-1 font-mono text-sm font-semibold text-white tabular-nums">
              {capture?.frames_dissected ?? 0}
            </div>
          </div>
          <div className="soc-surface-muted p-3">
            <div className="text-slate-400">Events Evaluated</div>
            <div className="mt-1 font-mono text-sm font-semibold text-emerald-300 tabular-nums">
              {capture?.events_emitted ?? 0}
            </div>
          </div>
          <div className="soc-surface-muted p-3">
            <div className="text-slate-400">Multicast Dedup</div>
            <div className="mt-1 font-mono text-sm font-semibold text-slate-300 tabular-nums">
              {capture?.frames_deduped ?? 0}
            </div>
          </div>
          <div className="soc-surface-muted p-3">
            <div className="text-slate-400">UDP / TCP Mix</div>
            <div className="mt-1 font-mono text-sm font-semibold text-white tabular-nums">
              {capture?.proto_counts?.UDP ?? 0} / {capture?.proto_counts?.TCP ?? 0}
            </div>
          </div>
          <div className="soc-surface-muted p-3">
            <div className="text-slate-400">Flight Mode</div>
            <div className="mt-1 truncate font-mono text-sm font-semibold text-amber-300">
              {telemetry?.flight_mode || "Waiting"}
            </div>
          </div>
        </div>

        {/* Discovered Independent DVD Containers */}
        {containers.length > 0 && (
          <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px]">
            <span className="font-medium text-slate-400">
              DVD Subnet {capture?.dvd_network?.subnet || "10.13.0.0/24"}:
            </span>
            {containers.map((c) => (
              <button
                key={c.id || c.name}
                onClick={() => setIpFilter((prev) => (prev === c.ip ? "" : c.ip))}
                className={`rounded-lg border px-2.5 py-1 font-mono transition ${
                  ipFilter === c.ip
                    ? "border-sky-400 bg-sky-500/20 text-sky-200"
                    : "border-slate-800 bg-[#080f1e] text-slate-300 hover:border-slate-600"
                }`}
              >
                {c.name} ({c.ip})
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Filters & Export Toolbar */}
      <div className="soc-surface flex flex-wrap items-center justify-between gap-3 p-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#060b16] px-2.5 py-1.5 text-xs">
            <Filter size={13} className="text-slate-400" />
            <select
              value={msgFilter}
              onChange={(e) => setMsgFilter(e.target.value)}
              className="bg-transparent font-mono text-xs text-slate-200 focus:outline-none"
            >
              {COMMON_MSG_TYPES.map((m) => (
                <option key={m} value={m} className="bg-[#080f1e]">
                  {m === "ALL" ? "All MAVLink Types" : m}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-[#060b16] px-3 py-1.5 text-xs">
            <Search size={13} className="text-slate-400" />
            <input
              value={ipFilter}
              onChange={(e) => setIpFilter(e.target.value)}
              placeholder="Filter IP or host (e.g. 10.13.0.4)"
              className="w-44 bg-transparent font-mono text-xs text-slate-200 placeholder-slate-500 focus:outline-none"
            />
          </div>

          <button
            onClick={() => setAlertsOnly((v) => !v)}
            className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
              alertsOnly
                ? "border-rose-500/45 bg-rose-500/20 text-rose-200"
                : "border-slate-800 bg-[#060b16] text-slate-300 hover:border-slate-600"
            }`}
          >
            Alerts Only
          </button>

          <button
            onClick={() => setAutoScroll((v) => !v)}
            className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
              autoScroll
                ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                : "border-amber-500/40 bg-amber-500/15 text-amber-200"
            }`}
          >
            {autoScroll ? "Tail: Auto-Scroll" : "Tail: Paused"}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <a
            href={exportUrl("jsonl")}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-[11px] text-slate-200 hover:border-sky-400"
          >
            <Download size={12} /> JSONL
          </a>
          <a
            href={exportUrl("csv")}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-[11px] text-slate-200 hover:border-sky-400"
          >
            <Download size={12} /> CSV
          </a>
          <a
            href="/api/ids/tshark/pcap?source=live&limit=200"
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-[11px] text-slate-200 hover:border-sky-400"
          >
            <Download size={12} /> .PCAP
          </a>
          <a
            href="/api/ids/mavproxy/tlog"
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-[11px] text-slate-200 hover:border-sky-400"
          >
            <Download size={12} /> .TLOG
          </a>
        </div>
      </div>

      {/* Live Stream Table */}
      <div className="soc-surface overflow-hidden">
        <div ref={scrollRef} className="max-h-[540px] overflow-x-auto overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 z-10 bg-[#080f1e] text-[11px] font-semibold text-slate-400">
              <tr>
                <th className="w-6 px-2 py-3" />
                <th className="px-2.5 py-3">Time</th>
                <th className="px-2.5 py-3">Source -&gt; Dest</th>
                <th className="px-2.5 py-3">Link</th>
                <th className="px-2.5 py-3">Message</th>
                <th className="px-2.5 py-3">Telemetry Summary</th>
                <th className="px-3 py-3 text-right">IDS Rule</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-6 py-12 text-center text-xs text-slate-400">
                    Waiting for live TShark telemetry frames matching the active filters...
                  </td>
                </tr>
              ) : (
                filteredLogs.map((row) => {
                  const hasAlert = row.alert_rule_ids && row.alert_rule_ids.length > 0;
                  const isOpen = expandedSeq === row.seq;
                  return (
                    <React.Fragment key={row.seq}>
                      <tr
                        onClick={() => setExpandedSeq((prev) => (prev === row.seq ? null : row.seq))}
                        className={`cursor-pointer transition hover:bg-slate-800/45 ${
                          hasAlert ? "border-l-2 border-rose-500 bg-rose-950/15" : ""
                        }`}
                      >
                        <td className="px-2 py-2.5 text-slate-500">
                          {isOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-2.5 font-mono text-[11px] text-slate-400 tabular-nums">
                          {fmtClock(row.ts)}
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-2.5 font-mono text-[11px]">
                          <div>
                            <span className={hasAlert ? "font-semibold text-rose-300" : "text-sky-300"}>
                              {row.src_ip}:{row.src_port}
                            </span>
                            <span className="mx-1 text-slate-500">-&gt;</span>
                            <span className="text-slate-300">
                              {row.dst_ip}:{row.dst_port}
                            </span>
                          </div>
                          <div className="text-[10px] text-slate-500">{row.src_host}</div>
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-2.5 font-mono text-[11px] text-slate-300 tabular-nums">
                          {row.proto} · {row.sysid}:{row.compid}
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-2.5 font-mono text-[11px] font-semibold text-white">
                          {row.msg_type}
                        </td>
                        <td className="max-w-[200px] truncate px-2.5 py-2.5 font-mono text-[11px] text-slate-300 xl:max-w-[260px]">
                          {row.summary}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 text-right">
                          {hasAlert ? (
                            <div className="inline-flex flex-wrap justify-end gap-1">
                              {row.alert_rule_ids.map((rid, idx) => (
                                <button
                                  key={`${row.seq}-${rid}-${idx}`}
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    if (onOpenInvestigation) {
                                      onOpenInvestigation({
                                        ruleId: rid,
                                        srcIp: row.src_ip,
                                        tab: "events",
                                        originLabel: "Live Logs",
                                      });
                                    }
                                  }}
                                  title={`Open chained investigation for ${rid}`}
                                  className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold transition hover:opacity-85 ${severityBadge(
                                    row.highest_severity
                                  )}`}
                                >
                                  {rid} →
                                </button>
                              ))}
                            </div>
                          ) : (
                            <span className="font-mono text-[10px] text-slate-500">Clean</span>
                          )}
                        </td>
                      </tr>
                      {isOpen && (
                        <tr>
                          <td colSpan={7} className="bg-[#060b16] px-6 py-4">
                            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 text-xs">
                              <span className="font-mono text-sky-300">
                                TShark Frame #{row.seq} · Magic {row.magic} · MsgID {row.msgid ?? "?"} · {row.raw_len}B
                              </span>
                              <div className="flex flex-wrap items-center gap-2">
                                {hasAlert && onOpenInvestigation && (
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      onOpenInvestigation({
                                        ruleId: row.alert_rule_ids[0],
                                        srcIp: row.src_ip,
                                        tab: "events",
                                        originLabel: "Live Logs",
                                      });
                                    }}
                                    className="rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1 font-mono text-[11px] font-semibold text-rose-200 hover:bg-rose-500/25"
                                  >
                                    Investigate {row.alert_rule_ids[0]} Chain →
                                  </button>
                                )}
                                <button
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onInspectInArkime(`ip.src == ${row.src_ip}`);
                                  }}
                                  className="rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-1 font-mono text-[11px] text-sky-200 hover:bg-sky-500/20"
                                >
                                  Inspect Traffic (ip.src == {row.src_ip})
                                </button>
                              </div>
                            </div>
                            <pre className="max-h-52 overflow-auto rounded-xl border border-slate-800 bg-[#080f1e] p-3 font-mono text-[11px] text-emerald-300">
                              {JSON.stringify(row.fields || {}, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
