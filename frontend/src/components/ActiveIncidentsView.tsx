import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  BookOpen,
  Download,
  FileCode2,
  Filter,
  ListChecks,
  RefreshCw,
  Search,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { apiFetch } from "../utils/api";
import type {
  IncidentDetailResponse,
  SOCIncident,
  TsharkCaptureResponse,
  TsharkPacketRow,
} from "../types/soc";

interface Props {
  incidents: SOCIncident[];
  statusFilter: string;
  severityFilter: string;
  onStatusFilterChange: (v: string) => void;
  onSeverityFilterChange: (v: string) => void;
  onSearchIp: (q: string) => void;
  onAction: (label: string, url: string, body?: unknown) => Promise<void>;
  busyAction: string;
}

type WorkspaceMode = "queue" | "investigation" | "tshark";
type InspectorTab = "events" | "rule" | "tshark";

const FILTER_PRESETS: { label: string; filter: string; source?: "live" | "tlog" }[] = [
  { label: "All Live MAVLink", filter: "", source: "live" },
  { label: "MAVProxy .tlog", filter: "", source: "tlog" },
  { label: "Commands & Modes", filter: "mavlink.msg == [SET_MODE, COMMAND_LONG]" },
  { label: "GPS & Position", filter: "mavlink.msg == [GPS_RAW_INT, GLOBAL_POSITION_INT]" },
  { label: "Battery & Health", filter: "mavlink.msg == [SYS_STATUS, BATTERY_STATUS]" },
  { label: "Params & Missions", filter: "mavlink.msg == [PARAM_VALUE, MISSION_COUNT, MISSION_ITEM_INT]" },
  { label: "Non-FC SysID", filter: "mavlink.sysid != 1 && protocols == mavlink" },
  { label: "GCS Container", filter: "node == gcs && port.dst == 14550" },
];

function badgeForSeverity(sev: string): string {
  const s = (sev || "").toUpperCase();
  if (s === "CRITICAL") return "border-rose-500/40 bg-rose-500/15 text-rose-300";
  if (s === "HIGH") return "border-orange-500/40 bg-orange-500/15 text-orange-300";
  if (s === "MEDIUM") return "border-amber-500/40 bg-amber-500/15 text-amber-200";
  return "border-emerald-500/35 bg-emerald-500/15 text-emerald-300";
}

function fmtTime(ts?: number | null): string {
  if (!ts) return "—";
  try {
    return new Date(ts * 1000).toLocaleTimeString();
  } catch {
    return String(ts);
  }
}

export const ActiveIncidentsView: React.FC<Props> = ({
  incidents,
  statusFilter,
  severityFilter,
  onStatusFilterChange,
  onSeverityFilterChange,
  onSearchIp,
  onAction,
  busyAction,
}) => {
  const [workspaceMode, setWorkspaceMode] = useState<WorkspaceMode>("queue");
  const [selectedId, setSelectedId] = useState<string>("");
  const [subTab, setSubTab] = useState<InspectorTab>("events");
  const [detail, setDetail] = useState<IncidentDetailResponse | null>(null);
  const [loadingDetail, setLoadingDetail] = useState<boolean>(false);

  // Tshark & Wireshark state
  const [tsharkData, setTsharkData] = useState<TsharkCaptureResponse | null>(null);
  const [displayFilter, setDisplayFilter] = useState<string>("");
  const [logSource, setLogSource] = useState<"live" | "tlog">("live");
  const [loadingLogs, setLoadingLogs] = useState<boolean>(false);
  const [selectedPacket, setSelectedPacket] = useState<TsharkPacketRow | null>(null);

  // Triage form state
  const [triageStatus, setTriageStatus] = useState<string>("INVESTIGATING");
  const [triageAnalyst, setTriageAnalyst] = useState<string>("soc-analyst");
  const [triageNote, setTriageNote] = useState<string>("");
  const [corrChain, setCorrChain] = useState<{ stage: string; status: string; detail: string }[]>([]);
  const [incMitre, setIncMitre] = useState<{ mapped: boolean; technique_id: string | null; technique_name: string } | null>(null);

  const activeIncident =
    incidents.find((i) => i.incident_id === selectedId) || incidents[0] || null;

  useEffect(() => {
    if (activeIncident && activeIncident.incident_id !== selectedId) {
      setSelectedId(activeIncident.incident_id);
      setTriageStatus(activeIncident.status === "OPEN" ? "INVESTIGATING" : activeIncident.status);
    }
  }, [activeIncident, selectedId]);

  const loadIncidentForensics = useCallback(
    async (incId: string, flt: string, src: "live" | "tlog") => {
      if (!incId) return;
      setLoadingDetail(true);
      try {
        const params = new URLSearchParams({
          arkime_query: flt,
          log_source: src,
          limit: "60",
        });
        const res = await fetch(`/api/ids/soc/incidents/${encodeURIComponent(incId)}?${params.toString()}`);
        if (res.ok) {
          const json = (await res.json()) as IncidentDetailResponse;
          setDetail(json);
          setTsharkData(json.packet_logs);
          if (json.packet_logs?.packets?.length > 0) {
            setSelectedPacket((prev) =>
              prev && json.packet_logs.packets.some((p) => p.frame === prev.frame)
                ? json.packet_logs.packets.find((p) => p.frame === prev.frame) || json.packet_logs.packets[0]
                : json.packet_logs.packets[0]
            );
          } else {
            setSelectedPacket(null);
          }
        }
        const metaRes = await apiFetch(`/api/incidents/${encodeURIComponent(incId)}`);
        if (metaRes.ok) {
          const meta = await metaRes.json();
          setCorrChain(meta.correlation_chain || []);
          setIncMitre(meta.mitre_ics || null);
        }
      } finally {
        setLoadingDetail(false);
      }
    },
    []
  );

  const loadStandaloneTshark = useCallback(async (flt: string, src: "live" | "tlog", incId?: string) => {
    setLoadingLogs(true);
    try {
      const params = new URLSearchParams({
        arkime_query: flt,
        source: src,
        limit: "80",
      });
      if (incId) params.set("incident_id", incId);
      const res = await fetch(`/api/ids/forensics/tshark?${params.toString()}`);
      if (res.ok) {
        const json = (await res.json()) as TsharkCaptureResponse;
        setTsharkData(json);
        setSelectedPacket(json.packets?.[0] || null);
      }
    } finally {
      setLoadingLogs(false);
    }
  }, []);

  useEffect(() => {
    if (activeIncident) {
      void loadIncidentForensics(activeIncident.incident_id, displayFilter, logSource);
    } else {
      setDetail(null);
      void loadStandaloneTshark(displayFilter, logSource);
    }
  }, [activeIncident?.incident_id, activeIncident?.count, loadIncidentForensics, loadStandaloneTshark]);

  const handleApplyTsharkFilter = (e?: React.FormEvent, nextFilter?: string, nextSrc?: "live" | "tlog") => {
    if (e) e.preventDefault();
    const flt = nextFilter !== undefined ? nextFilter : displayFilter;
    const src = nextSrc !== undefined ? nextSrc : logSource;
    if (nextFilter !== undefined) setDisplayFilter(nextFilter);
    if (nextSrc !== undefined) setLogSource(nextSrc);
    if (activeIncident && workspaceMode === "investigation") {
      void loadStandaloneTshark(flt, src, activeIncident.incident_id);
    } else {
      void loadStandaloneTshark(flt, src);
    }
  };

  const handleSaveTriage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeIncident?.incident_id) return;
    await onAction(
      `Updated ${activeIncident.incident_id}`,
      `/api/incidents/${encodeURIComponent(activeIncident.incident_id)}/transition`,
      { status: triageStatus, note: triageNote, resolution_summary: triageStatus === "RESOLVED" ? triageNote : "" }
    );
    setTriageNote("");
    void loadIncidentForensics(activeIncident.incident_id, displayFilter, logSource);
  };

  const openIncidentCanvas = (inc: SOCIncident, tab: InspectorTab = "events") => {
    setSelectedId(inc.incident_id);
    setTriageStatus(inc.status === "OPEN" ? "INVESTIGATING" : inc.status);
    setSubTab(tab);
    setWorkspaceMode("investigation");
  };

  const pcapHref = activeIncident
    ? `/api/ids/forensics/pcap?incident_id=${encodeURIComponent(activeIncident.incident_id)}&source=${logSource}`
    : `/api/ids/forensics/pcap?source=${logSource}`;

  const renderTsharkWorkbench = () => (
    <div className="space-y-4">
      <div className="soc-surface-muted flex flex-wrap items-center justify-between gap-3 p-4 text-xs">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="rounded-full border border-emerald-500/35 bg-emerald-500/15 px-3 py-1 font-mono text-[11px] font-semibold text-emerald-300">
            {tsharkData?.tshark_available ? "Arkime Filter → tshark + mavlink_2_common.lua" : "Fallback Decoder"}
          </span>
          <span className="text-slate-400">
            Capture source:{" "}
            <strong className="text-slate-200">
              {(tsharkData?.source || logSource) === "tlog" ? "MAVProxy .tlog Log" : "Live UDP MAVLink Stream"}
            </strong>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={() => handleApplyTsharkFilter(undefined, displayFilter, "live")}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              logSource === "live"
                ? "bg-sky-500 text-slate-950"
                : "border border-slate-700 bg-slate-900 text-slate-300 hover:border-sky-400"
            }`}
          >
            Live Capture
          </button>
          <button
            onClick={() => handleApplyTsharkFilter(undefined, displayFilter, "tlog")}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              logSource === "tlog"
                ? "bg-sky-500 text-slate-950"
                : "border border-slate-700 bg-slate-900 text-slate-300 hover:border-sky-400"
            }`}
          >
            MAVProxy .tlog
          </button>
        </div>
      </div>

      {/* Arkime Expression -> TShark Filter Bar & Quick Presets */}
      <form onSubmit={(e) => handleApplyTsharkFilter(e)} className="flex flex-wrap items-center gap-2.5">
        <div className="flex min-w-[240px] flex-1 items-center gap-2 rounded-xl border border-slate-700/80 bg-[#080f1e] px-3.5 py-2 focus-within:border-emerald-400">
          <Filter size={14} className="text-emerald-400" />
          <input
            value={displayFilter}
            onChange={(e) => setDisplayFilter(e.target.value)}
            placeholder="Arkime query (e.g. ip.src == 10.13.0.4 && mavlink.msg == [SET_MODE, COMMAND_LONG])"
            className="w-full bg-transparent font-mono text-xs text-slate-100 placeholder-slate-500 focus:outline-none"
          />
        </div>
        <button
          type="submit"
          disabled={loadingLogs}
          className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
        >
          <Search size={13} /> {loadingLogs ? "Dissecting..." : "Filter Packets"}
        </button>
        <button
          type="button"
          onClick={() => handleApplyTsharkFilter()}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-sky-400"
        >
          <RefreshCw size={13} /> Refresh
        </button>
      </form>

      {tsharkData?.compiled_tshark_filter && (
        <div className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-800 bg-[#060b16] px-3.5 py-2 font-mono text-[11px] text-sky-300">
          <span className="text-slate-400">Compiled tshark -Y:</span>
          <span className="break-all text-emerald-300">{tsharkData.compiled_tshark_filter}</span>
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        {FILTER_PRESETS.map((p) => (
          <button
            key={p.label}
            type="button"
            onClick={() => handleApplyTsharkFilter(undefined, p.filter, p.source ?? logSource)}
            className="rounded-lg border border-slate-800 bg-[#080f1e] px-3 py-1.5 text-xs text-slate-300 transition hover:border-sky-400 hover:text-white"
          >
            {p.label}
          </button>
        ))}
      </div>

      {tsharkData?.spi_facets && Object.keys(tsharkData.spi_facets).length > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-800/80 bg-[#080f1e] px-4 py-2.5 text-xs">
          <span className="font-semibold text-sky-300">Arkime SPI Facets:</span>
          {(["ip.src", "mavlink.msg", "mavlink.sysid", "port.dst"] as const).map((field) =>
            (tsharkData.spi_facets?.[field] || []).slice(0, 3).map((b) => {
              const clause = `${field} == ${b.value}`;
              return (
                <button
                  key={`${field}-${b.value}`}
                  type="button"
                  onClick={() => {
                    const next = displayFilter.trim()
                      ? displayFilter.includes(clause)
                        ? displayFilter
                        : `${displayFilter.trim()} && ${clause}`
                      : clause;
                    handleApplyTsharkFilter(undefined, next, logSource);
                  }}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-slate-200 hover:border-emerald-400"
                  title={`Append ${clause} to Arkime filter`}
                >
                  {field}={b.value} <span className="text-slate-400">({b.count})</span>
                </button>
              );
            })
          )}
        </div>
      )}

      {tsharkData?.filter_error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-2.5 font-mono text-xs text-rose-200">
          {tsharkData.filter_error}
        </div>
      )}

      {/* Spacious Packet Table + Protocol Tree */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="max-h-[460px] overflow-auto rounded-xl border border-slate-800 bg-[#080f1e] lg:col-span-7">
          <table className="w-full text-left font-mono text-xs">
            <thead className="sticky top-0 bg-[#0b1325] text-[11px] font-semibold text-slate-300">
              <tr>
                <th className="px-3 py-2.5">No.</th>
                <th className="px-3 py-2.5">Time</th>
                <th className="px-3 py-2.5">Source → Dest</th>
                <th className="px-3 py-2.5">Proto</th>
                <th className="px-3 py-2.5">Message (ID)</th>
                <th className="px-3 py-2.5">Sys:Comp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(tsharkData?.packets || []).length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-12 text-center font-sans text-xs text-slate-400">
                    No matching MAVLink packets in this capture window. Trigger an attack or switch to All Live Traffic / MAVProxy .tlog.
                  </td>
                </tr>
              ) : (
                (tsharkData?.packets || []).map((pkt) => {
                  const isSel = selectedPacket?.frame === pkt.frame;
                  return (
                    <tr
                      key={`${pkt.frame}-${pkt.timestamp}`}
                      onClick={() => setSelectedPacket(pkt)}
                      className={`cursor-pointer transition ${
                        isSel ? "bg-emerald-500/15 text-white" : "text-slate-300 hover:bg-sky-500/10"
                      }`}
                    >
                      <td className="px-3 py-2 text-slate-400">{pkt.frame}</td>
                      <td className="px-3 py-2">{fmtTime(pkt.timestamp)}</td>
                      <td className="px-3 py-2">
                        {pkt.src_ip}:{pkt.src_port} → :{pkt.dst_port}
                      </td>
                      <td className="px-3 py-2 text-sky-300">{pkt.protocol}</td>
                      <td className="px-3 py-2 font-semibold text-emerald-300">
                        {pkt.msg_name} {pkt.msg_id !== null ? `(${pkt.msg_id})` : ""}
                      </td>
                      <td className="px-3 py-2">
                        {pkt.sysid}:{pkt.compid}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="max-h-[460px] overflow-auto rounded-xl border border-slate-800 bg-[#060b16] p-4 lg:col-span-5">
          {selectedPacket ? (
            <div className="space-y-4 text-xs">
              <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
                <span className="font-mono font-bold text-emerald-300">
                  Frame #{selectedPacket.frame} · {selectedPacket.msg_name} ({selectedPacket.length} B)
                </span>
                <span className="font-mono text-[11px] text-slate-400">
                  seq={selectedPacket.sequence} · sys={selectedPacket.sysid}:{selectedPacket.compid}
                </span>
              </div>

              {Object.keys(selectedPacket.fields || {}).length > 0 && (
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold text-sky-300">
                    Decoded MAVLink Fields (mavlink_2_common.lua)
                  </div>
                  <div className="grid grid-cols-1 gap-1.5 rounded-xl border border-slate-800 bg-[#0d1526] p-3 font-mono text-[11px]">
                    {Object.entries(selectedPacket.fields).map(([k, v]) => (
                      <div key={k} className="flex justify-between gap-2">
                        <span className="text-slate-400">{k}</span>
                        <span className="truncate text-slate-100">
                          {typeof v === "object" && v !== null ? JSON.stringify(v) : String(v)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {selectedPacket.tree_text && (
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold text-slate-400">
                    Wireshark Dissector Tree (tshark -O mavlink_proto)
                  </div>
                  <pre className="overflow-x-auto rounded-xl border border-slate-800 bg-[#080f1e] p-3 font-mono text-[10px] leading-relaxed text-slate-200">
                    {selectedPacket.tree_text}
                  </pre>
                </div>
              )}

              {selectedPacket.raw_hex && (
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold text-slate-400">Raw MAVLink Bytes</div>
                  <div className="break-all rounded-xl border border-slate-800 bg-[#080f1e] p-3 font-mono text-[10px] text-amber-300">
                    {selectedPacket.raw_hex}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="py-16 text-center text-xs text-slate-500">
              Select any packet frame on the left to inspect its Wireshark MAVLink protocol tree and payload bytes.
            </div>
          )}
        </div>
      </div>
    </div>
  );

  return (
    <div className="space-y-6">
      {/* Top Bar: Mode Switcher + Global Exports */}
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 p-5">
        <div className="flex flex-wrap items-center gap-4">
          <div className="soc-pill-tabs">
            <button
              onClick={() => setWorkspaceMode("queue")}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold transition ${
                workspaceMode === "queue"
                  ? "bg-sky-500 text-slate-950 shadow-sm"
                  : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
              }`}
            >
              <ListChecks size={14} /> Incident Queue ({incidents.length})
            </button>
            {activeIncident && (
              <button
                onClick={() => setWorkspaceMode("investigation")}
                className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold transition ${
                  workspaceMode === "investigation"
                    ? "bg-sky-500 text-slate-950 shadow-sm"
                    : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
                }`}
              >
                <ShieldAlert size={14} /> Investigate · {activeIncident.incident_id}
              </button>
            )}
            <button
              onClick={() => setWorkspaceMode("tshark")}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold transition ${
                workspaceMode === "tshark"
                  ? "bg-emerald-500 text-slate-950 shadow-sm"
                  : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
              }`}
            >
              <Terminal size={14} /> Live TShark Log Viewer ({tsharkData?.packet_count ?? 0})
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <a
            href="/api/ids/forensics/wireshark-plugin"
            download="mavlink_2_common.lua"
            className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/35 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/20"
            title="Download generated Wireshark Lua dissector (mavlink_2_common.lua)"
          >
            <FileCode2 size={13} /> MAVLink Lua Plugin
          </a>
          <a
            href={pcapHref}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/20"
          >
            <Download size={13} /> Capture .pcap
          </a>
          <a
            href="/api/ids/soc/export?fmt=csv"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:border-sky-400"
          >
            <Download size={13} /> CSV
          </a>
          <a
            href="/api/ids/soc/export?fmt=json"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:border-sky-400"
          >
            <Download size={13} /> JSON
          </a>
        </div>
      </div>

      {/* Mode 1: Spacious Incident Queue Canvas */}
      {(workspaceMode === "queue" || (workspaceMode === "investigation" && !activeIncident)) && (
        <div className="soc-surface p-6">
          <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-white">Security Incident Queue</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Select any incident to pan into a dedicated forensic view with triggered MAVLink events, rule specs, and Wireshark dissections.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2.5">
              <select
                value={statusFilter}
                onChange={(e) => onStatusFilterChange(e.target.value)}
                className="rounded-xl border border-slate-700/80 bg-[#080f1e] px-3 py-2 text-xs text-slate-200"
              >
                <option value="ALL">All Statuses</option>
                <option value="OPEN">Open</option>
                <option value="INVESTIGATING">Investigating</option>
                <option value="RESOLVED">Resolved</option>
                <option value="FALSE_POSITIVE">False Positive</option>
              </select>
              <select
                value={severityFilter}
                onChange={(e) => onSeverityFilterChange(e.target.value)}
                className="rounded-xl border border-slate-700/80 bg-[#080f1e] px-3 py-2 text-xs text-slate-200"
              >
                <option value="ALL">All Severities</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>
            </div>
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-800/80">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#080f1e] text-[11px] font-semibold text-slate-400">
                <tr>
                  <th className="px-4 py-3">Incident</th>
                  <th className="px-4 py-3">Rule &amp; Attack Tactic</th>
                  <th className="px-4 py-3">Source IPs</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Hits / Speed</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Last Trigger</th>
                  <th className="px-4 py-3 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {incidents.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-6 py-14 text-center">
                      <div className="text-sm font-medium text-slate-200">No active security incidents recorded yet</div>
                      <p className="mt-1 text-xs text-slate-400">
                        Use the Attack Simulator tab to trigger rules, or open the Live TShark Log Viewer to inspect raw drone packets.
                      </p>
                      <button
                        onClick={() => setWorkspaceMode("tshark")}
                        className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                      >
                        <Terminal size={13} /> Open Live TShark Viewer
                      </button>
                    </td>
                  </tr>
                ) : (
                  incidents.map((inc) => {
                    const isSel = activeIncident?.incident_id === inc.incident_id;
                    return (
                      <tr
                        key={inc.incident_id}
                        onClick={() => openIncidentCanvas(inc, "events")}
                        className={`cursor-pointer transition ${
                          isSel ? "bg-sky-500/10" : "hover:bg-slate-800/40"
                        }`}
                      >
                        <td className="px-4 py-3.5 font-mono font-semibold text-white">{inc.incident_id}</td>
                        <td className="px-4 py-3.5">
                          <div className="font-semibold text-slate-100">
                            {inc.rule_id} · {inc.rule_name}
                          </div>
                          <div className="mt-0.5 text-[11px] text-slate-400">{inc.technique}</div>
                        </td>
                        <td className="px-4 py-3.5 font-mono">
                          <div className="flex flex-wrap gap-1.5">
                            {(inc.source_ips || []).map((ip) => (
                              <button
                                key={ip}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onSearchIp(`ip:${ip}`);
                                }}
                                className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-2 py-0.5 text-rose-200 hover:bg-rose-500/20"
                              >
                                {ip}
                              </button>
                            ))}
                          </div>
                        </td>
                        <td className="px-4 py-3.5">
                          <span className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold ${badgeForSeverity(inc.highest_severity)}`}>
                            {inc.highest_severity}
                          </span>
                        </td>
                        <td className="px-4 py-3.5 font-mono text-slate-300 tabular-nums">
                          {inc.count} ({inc.avg_latency_ms} ms)
                        </td>
                        <td className="px-4 py-3.5">
                          <span className="rounded-full border border-sky-500/35 bg-sky-500/10 px-2.5 py-0.5 text-[10px] font-semibold text-sky-200">
                            {inc.status}
                          </span>
                        </td>
                        <td className="px-4 py-3.5 font-mono text-slate-400 tabular-nums">{fmtTime(inc.last_seen)}</td>
                        <td className="px-4 py-3.5 text-right">
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              openIncidentCanvas(inc, "events");
                            }}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-sky-300 hover:border-sky-400"
                          >
                            Investigate <ArrowRight size={12} />
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Mode 2: Focused Single-Incident Investigation Canvas */}
      {workspaceMode === "investigation" && activeIncident && (
        <div className="space-y-6">
          {/* Breadcrumb Context Card */}
          <div className="soc-surface p-6">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-2">
                <button
                  onClick={() => setWorkspaceMode("queue")}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-400 hover:text-sky-300"
                >
                  <ArrowLeft size={13} /> Back to Incident Queue
                </button>
                <div className="flex flex-wrap items-center gap-3">
                  <span className="rounded-lg bg-sky-500/15 px-3 py-1 font-mono text-xs font-bold text-sky-300">
                    {activeIncident.incident_id}
                  </span>
                  <h2 className="text-lg font-semibold text-white">
                    {detail?.rule.rule_id || activeIncident.rule_id} — {detail?.rule.name || activeIncident.rule_name}
                  </h2>
                  <span className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold ${badgeForSeverity(activeIncident.highest_severity)}`}>
                    {activeIncident.highest_severity}
                  </span>
                </div>
                <p className="text-xs text-slate-400">{activeIncident.latest_description}</p>
              </div>

              <div className="soc-pill-tabs">
                <button
                  onClick={() => setSubTab("events")}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                    subTab === "events" ? "bg-sky-500 text-slate-950" : "text-slate-300 hover:bg-slate-800/70"
                  }`}
                >
                  <Activity size={13} /> Triggered Events ({detail?.triggered_alerts.length ?? activeIncident.count})
                </button>
                <button
                  onClick={() => setSubTab("rule")}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                    subTab === "rule" ? "bg-sky-500 text-slate-950" : "text-slate-300 hover:bg-slate-800/70"
                  }`}
                >
                  <BookOpen size={13} /> Rule Spec &amp; Triage
                </button>
                <button
                  onClick={() => setSubTab("tshark")}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                    subTab === "tshark" ? "bg-emerald-500 text-slate-950" : "text-slate-300 hover:bg-slate-800/70"
                  }`}
                >
                  <Terminal size={13} /> Wireshark / tshark ({tsharkData?.packet_count ?? 0})
                </button>
              </div>
            </div>

            {corrChain.length > 0 && (
              <div className="mt-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-semibold text-slate-300">
                  <span>
                    Attack-to-Evidence Correlation Flow
                    {incMitre?.mapped ? ` · MITRE ICS ${incMitre.technique_id} (${incMitre.technique_name})` : ""}
                  </span>
                  <button
                    type="button"
                    onClick={async () => {
                      const r = await apiFetch(`/api/reports/incident/${encodeURIComponent(activeIncident.incident_id)}.pdf`);
                      if (!r.ok) return;
                      const blob = await r.blob();
                      const u = URL.createObjectURL(blob);
                      const a = document.createElement("a");
                      a.href = u;
                      a.download = `aeroshield-${activeIncident.incident_id}.pdf`;
                      a.click();
                      URL.revokeObjectURL(u);
                    }}
                    className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-200 hover:bg-emerald-500/20"
                  >
                    <Download size={12} /> Incident PDF
                  </button>
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-5">
                  {corrChain.map((step, i) => (
                    <div
                      key={step.stage}
                      className={`rounded-lg border p-2.5 text-[10px] ${
                        step.status === "ok"
                          ? "border-emerald-500/35 bg-emerald-950/20 text-emerald-100"
                          : "border-amber-500/30 bg-amber-950/15 text-amber-100"
                      }`}
                    >
                      <div className="font-mono font-bold text-slate-200">
                        {i + 1}. {step.stage}
                      </div>
                      <div className="mt-0.5 truncate text-slate-300" title={step.detail}>
                        {step.detail}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="mt-5 grid grid-cols-2 gap-4 sm:grid-cols-4">
              <div className="soc-surface-muted p-3.5 text-xs">
                <div className="text-slate-400">Occurrences</div>
                <div className="mt-1 font-mono text-sm font-semibold text-white">{activeIncident.count} hits</div>
              </div>
              <div className="soc-surface-muted p-3.5 text-xs">
                <div className="text-slate-400">Detection Speed</div>
                <div className="mt-1 font-mono text-sm font-semibold text-white">{activeIncident.avg_latency_ms} ms</div>
              </div>
              <div className="soc-surface-muted p-3.5 text-xs">
                <div className="text-slate-400">Triage Status</div>
                <div className="mt-1 font-mono text-sm font-semibold text-sky-300">{activeIncident.status}</div>
              </div>
              <div className="soc-surface-muted p-3.5 text-xs">
                <div className="text-slate-400">Source IPs</div>
                <div className="mt-1 flex flex-wrap gap-1.5 font-mono">
                  {(activeIncident.source_ips || []).map((ip) => (
                    <button
                      key={ip}
                      onClick={() => onSearchIp(`ip:${ip}`)}
                      className="rounded border border-rose-500/35 bg-rose-500/10 px-2 py-0.5 text-[11px] text-rose-200 hover:bg-rose-500/20"
                    >
                      {ip}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {/* Focused Sub-tab Canvas */}
          <div className="soc-surface p-6">
            {subTab === "events" && (
              <div className="space-y-4">
                {loadingDetail && !detail ? (
                  <div className="py-12 text-center text-xs text-slate-400">Loading triggered events and rule evidence...</div>
                ) : (detail?.triggered_alerts || []).length === 0 ? (
                  <div className="soc-surface-muted p-6 text-xs text-slate-400">
                    No per-alert event snapshots recorded for this incident yet.
                  </div>
                ) : (
                  (detail?.triggered_alerts || []).map((al) => {
                    const ev = al.trigger_event;
                    return (
                      <div key={al.alert_id} className="soc-surface-muted p-5 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2.5">
                            <span className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold ${badgeForSeverity(al.severity)}`}>
                              {al.severity}
                            </span>
                            <span className="font-mono font-bold text-white">{al.alert_id}</span>
                            <span className="text-slate-400">
                              {fmtTime(al.timestamp)} · Confidence {(al.confidence * 100).toFixed(0)}% · Latency{" "}
                              {al.detection_latency_ms ?? 0} ms
                            </span>
                          </div>
                          <button
                            onClick={() => {
                              const srcIp = String(ev?.source_ip || al.supporting_data?.source_ip || "");
                              setSubTab("tshark");
                              if (srcIp) handleApplyTsharkFilter(undefined, `ip.src == ${srcIp}`, logSource);
                            }}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/20"
                          >
                            <Terminal size={12} /> Inspect Packet in tshark
                          </button>
                        </div>

                        <p className="mt-2.5 text-sm font-medium text-rose-200">{al.description}</p>

                        <div className="mt-3 flex flex-wrap gap-1.5">
                          {(al.reason_codes || []).map((rc) => (
                            <span key={rc} className="rounded-lg border border-sky-500/35 bg-sky-500/10 px-2.5 py-0.5 font-mono text-[10px] text-sky-200">
                              {rc}
                            </span>
                          ))}
                          {(al.indicators || []).map((ind, i) => (
                            <span key={i} className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-0.5 font-mono text-[10px] text-slate-300">
                              {ind}
                            </span>
                          ))}
                        </div>

                        {ev && (
                          <div className="mt-4 rounded-xl border border-slate-800 bg-[#0d1526] p-4">
                            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                              <span className="font-semibold text-sky-300">
                                Triggering MAVLink Event: {ev.message_type || ev.event_type} ({ev.event_id})
                              </span>
                              <span className="font-mono text-slate-400">
                                Source {ev.source_ip}:{ev.source_port || 0} ({ev.source_host}) · SysID {ev.system_id ?? "—"} / CompID {ev.component_id ?? "—"}
                              </span>
                            </div>
                            <div className="grid grid-cols-2 gap-3 font-mono text-[11px] text-slate-300 sm:grid-cols-4">
                              <div>Mode: <span className="text-white">{ev.flight_mode || "—"}</span></div>
                              <div>Armed: <span className="text-white">{String(ev.armed ?? "—")}</span></div>
                              <div>
                                GPS:{" "}
                                <span className="text-white">
                                  {ev.position ? `${ev.position.lat.toFixed(5)}, ${ev.position.lon.toFixed(5)} (${ev.position.alt.toFixed(1)}m)` : "—"}
                                </span>
                              </div>
                              <div>
                                Battery / Fix:{" "}
                                <span className="text-white">
                                  {ev.battery ? `${ev.battery.voltage?.toFixed(2)}V` : ev.gps_quality ? `fix=${ev.gps_quality.fix_type}, sats=${ev.gps_quality.satellites}` : "—"}
                                </span>
                              </div>
                            </div>
                            {(ev.command || (ev.raw_payload && Object.keys(ev.raw_payload).length > 0)) && (
                              <pre className="mt-3 overflow-x-auto rounded-lg bg-[#060b16] p-3 font-mono text-[11px] text-emerald-300">
                                {JSON.stringify(
                                  {
                                    ...(ev.command ? { command: ev.command } : {}),
                                    ...(ev.velocity ? { velocity: ev.velocity } : {}),
                                    ...(Object.keys(al.supporting_features || {}).length > 0
                                      ? { detector_features: al.supporting_features }
                                      : {}),
                                    ...(ev.raw_payload && Object.keys(ev.raw_payload).length > 0
                                      ? { raw_payload: ev.raw_payload }
                                      : {}),
                                  },
                                  null,
                                  2
                                )}
                              </pre>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            )}

            {subTab === "rule" && detail && (
              <div className="space-y-5 text-xs">
                <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
                  <div className="soc-surface-muted p-5">
                    <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-white">
                      <ShieldAlert size={15} className="text-sky-400" />
                      Rule Specification: {detail.rule.rule_id} ({detail.rule.name})
                    </div>
                    <p className="leading-relaxed text-slate-300">{detail.rule.purpose}</p>
                    <div className="mt-4 space-y-2.5 border-t border-slate-800 pt-3">
                      <div>
                        <span className="font-semibold text-slate-400">Detection Layer:</span>{" "}
                        <span className="font-mono text-sky-300">Level {detail.rule.level} · {detail.rule.category}</span>
                      </div>
                      <div>
                        <span className="font-semibold text-slate-400">Algorithm:</span>{" "}
                        <span className="text-slate-200">{detail.rule.algorithm}</span>
                      </div>
                      <div>
                        <span className="font-semibold text-slate-400">Required Telemetry Inputs:</span>{" "}
                        <span className="font-mono text-slate-200">{(detail.rule.required_fields || []).join(", ") || "—"}</span>
                      </div>
                      <div>
                        <span className="font-semibold text-slate-400">Implementation:</span>{" "}
                        <span className="font-mono text-[11px] text-slate-400">{detail.rule.canonical_impl}</span>
                      </div>
                    </div>
                  </div>

                  <div className="soc-surface-muted space-y-3.5 p-5">
                    <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-3.5">
                      <div className="text-[11px] font-bold uppercase tracking-wide text-emerald-300">Normal Condition</div>
                      <div className="mt-1 text-slate-200">{detail.rule.normal_condition || "Within baseline parameters."}</div>
                    </div>
                    <div className="rounded-xl border border-rose-500/30 bg-rose-950/15 p-3.5">
                      <div className="text-[11px] font-bold uppercase tracking-wide text-rose-300">Trigger Condition</div>
                      <div className="mt-1 text-slate-100">{detail.rule.trigger_condition || activeIncident.latest_description}</div>
                    </div>
                    <div>
                      <div className="mb-1.5 text-[11px] font-semibold text-slate-400">Authoritative Thresholds</div>
                      <div className="flex flex-wrap gap-2">
                        {Object.entries(detail.rule.thresholds || {}).map(([k, v]) => (
                          <span key={k} className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1 font-mono text-[11px] text-sky-200">
                            {k} = {v}
                          </span>
                        ))}
                        {Object.keys(detail.rule.thresholds || {}).length === 0 && (
                          <span className="text-slate-400">Stateful sequence / temporal check (no scalar cap)</span>
                        )}
                      </div>
                    </div>
                  </div>
                </div>

                {detail.rule.dvd_attacks && detail.rule.dvd_attacks.length > 0 && (
                  <div className="soc-surface-muted p-4">
                    <div className="mb-1.5 font-semibold text-white">Mapped Damn Vulnerable Drone Attack Scenario</div>
                    {detail.rule.dvd_attacks.map((atk) => (
                      <div key={atk.id} className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-300">
                        <div>
                          <span className="font-semibold text-rose-300">{atk.name}</span> · Tactic: {atk.tactic} · Origin:{" "}
                          <span className="font-mono text-slate-200">{atk.origin}</span> → Target:{" "}
                          <span className="font-mono text-sky-300">{atk.target}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                <div className="soc-surface-muted border-sky-500/30 p-5">
                  <div className="text-sm font-semibold text-white">Recommended SOC Playbook &amp; Triage Update</div>
                  <p className="mt-1.5 text-sky-200">{detail.rule.playbook}</p>
                  <form onSubmit={handleSaveTriage} className="mt-4 flex flex-wrap gap-2.5">
                    <select
                      value={triageStatus}
                      onChange={(e) => setTriageStatus(e.target.value)}
                      className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
                    >
                      <option value="DETECTED">Detected</option>
                      <option value="CORRELATED">Correlated</option>
                      <option value="INVESTIGATING">Investigating</option>
                      <option value="RESOLVED">Resolved</option>
                      <option value="FALSE_POSITIVE">False Positive</option>
                    </select>
                    <input
                      value={triageAnalyst}
                      onChange={(e) => setTriageAnalyst(e.target.value)}
                      placeholder="Analyst name"
                      className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
                    />
                    <input
                      value={triageNote}
                      onChange={(e) => setTriageNote(e.target.value)}
                      placeholder="Add investigation notes or remediation action..."
                      className="min-w-[240px] flex-1 rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
                    />
                    <button
                      disabled={!!busyAction}
                      type="submit"
                      className="rounded-xl bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                    >
                      Save Update
                    </button>
                  </form>
                </div>
              </div>
            )}

            {subTab === "tshark" && renderTsharkWorkbench()}
          </div>
        </div>
      )}

      {/* Mode 3: Full-Width Live TShark Packet Log Canvas */}
      {workspaceMode === "tshark" && (
        <div className="soc-surface p-6">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-white">Live Drone MAVLink Log Viewer (TShark + Wireshark Dissector)</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Filter live UDP packets or saved MAVProxy .tlog sessions using Arkime search syntax and Wireshark Lua decoding.
            </p>
          </div>
          {renderTsharkWorkbench()}
        </div>
      )}
    </div>
  );
};
