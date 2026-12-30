import { formatIstTime } from "../utils/time";
import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  ArrowRight,
  BookOpen,
  ChevronDown,
  ChevronRight,
  Download,
  FileCode2,
  Filter,
  Fingerprint,
  ListChecks,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { apiFetch } from "../utils/api";
import {
  ExpressionBar,
  PivotTrail,
  SpiPivotRail,
  TimelineHistogram,
  type PivotCrumb,
} from "./investigation/InvestigationPrimitives";
import type {
  CampaignRecord,
  ChainAlertItem,
  InvestigationChainResponse,
  InvestigationPivot,
  SOCIncident,
  TsharkCaptureResponse,
  TsharkPacketRow,
} from "../types/soc";

interface Props {
  incidents: SOCIncident[];
  totalIncidentsCount: number;
  statusFilter: string;
  severityFilter: string;
  globalSearchQuery?: string;
  pivot?: InvestigationPivot | null;
  onConsumePivot?: () => void;
  onStatusFilterChange: (v: string) => void;
  onSeverityFilterChange: (v: string) => void;
  onClearGlobalSearch?: () => void;
  onSearchIp: (q: string) => void;
  onOpenForensics?: () => void;
  onAction: (label: string, url: string, body?: unknown) => Promise<void>;
  busyAction: string;
}

type WorkspaceMode = "queue" | "campaigns" | "investigation" | "tshark";
type InspectorTab = "events" | "evidence" | "rule" | "tshark";
type TimeWindow = "5m" | "15m" | "1h" | "all";

const FILTER_PRESETS: { label: string; filter: string; source?: "live" | "tlog" }[] = [
  { label: "All Live MAVLink", filter: "", source: "live" },
  { label: "MAVProxy .tlog", filter: "", source: "tlog" },
  { label: "Commands & Modes", filter: "mavlink.msg == [SET_MODE, COMMAND_LONG]" },
  { label: "GPS & Position", filter: "mavlink.msg == [GPS_RAW_INT, GLOBAL_POSITION_INT]" },
  { label: "Params & Missions", filter: "mavlink.msg == [PARAM_VALUE, MISSION_COUNT, MISSION_ITEM_INT]" },
  { label: "Non-FC SysID", filter: "mavlink.sysid != 1 && protocols == mavlink" },
];

function badgeForSeverity(sev: string): string {
  const s = (sev || "").toUpperCase();
  if (s === "CRITICAL") return "border-rose-500/40 bg-rose-500/15 text-rose-300";
  if (s === "HIGH") return "border-orange-500/40 bg-orange-500/15 text-orange-300";
  if (s === "MEDIUM") return "border-amber-500/40 bg-amber-500/15 text-amber-200";
  return "border-emerald-500/35 bg-emerald-500/15 text-emerald-300";
}

function badgeForStatus(status: string): string {
  const s = (status || "").toUpperCase();
  if (s === "RESOLVED") return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
  if (s === "INVESTIGATING") return "border-amber-500/40 bg-amber-500/15 text-amber-200";
  if (s === "FALSE_POSITIVE") return "border-slate-500/40 bg-slate-500/15 text-slate-300";
  if (s === "CORRELATED") return "border-sky-500/40 bg-sky-500/15 text-sky-300";
  return "border-rose-500/35 bg-rose-500/10 text-rose-300";
}

function fmtTime(ts?: number | null): string {
  return formatIstTime(ts);
}

function shortHash(h?: string | null): string {
  if (!h) return "—";
  return `${h.slice(0, 12)}…${h.slice(-6)}`;
}

function matchIncidentExpression(inc: SOCIncident, rawExpr: string): boolean {
  const expr = rawExpr.trim();
  if (!expr) return true;
  const hay = `${inc.incident_id} ${inc.rule_id} ${inc.rule_name} ${inc.tactic} ${inc.category} ${inc.source_ips.join(" ")} ${inc.flight_session_id || ""} ${(inc.flight_session_ids || []).join(" ")} ${inc.lifecycle_status || inc.status}`.toLowerCase();
  const parts = expr.replace(/&&/g, " AND ").split(/\s+AND\s+/i).map((p) => p.trim()).filter(Boolean);
  for (const part of parts) {
    if (part.includes("==")) {
      const [rawK, rawV] = part.split("==", 2);
      const k = rawK.trim().toLowerCase();
      const v = rawV.trim().replace(/^['"]|['"]$/g, "").toLowerCase();
      if (k === "ip" || k === "ip.src" || k === "src") {
        if (!inc.source_ips.some((ip) => ip.toLowerCase().includes(v))) return false;
      } else if (k === "rule" || k === "rule.id" || k === "rule_id") {
        if (inc.rule_id.toLowerCase() !== v) return false;
      } else if (k === "sev" || k === "severity") {
        if (inc.highest_severity.toLowerCase() !== v) return false;
      } else if (k === "status") {
        if (inc.status.toLowerCase() !== v && (inc.lifecycle_status || "").toLowerCase() !== v) return false;
      } else if (k === "flight.session" || k === "session") {
        const sids = [inc.flight_session_id || "", ...(inc.flight_session_ids || [])].map((s) => s.toLowerCase());
        if (!sids.some((s) => s.includes(v))) return false;
      } else if (!hay.includes(v)) {
        return false;
      }
    } else if (part.includes("!=")) {
      const [rawK, rawV] = part.split("!=", 2);
      const k = rawK.trim().toLowerCase();
      const v = rawV.trim().replace(/^['"]|['"]$/g, "").toLowerCase();
      if (k === "ip" || k === "ip.src" || k === "src") {
        if (inc.source_ips.some((ip) => ip.toLowerCase() === v)) return false;
      } else if (k === "rule" || k === "rule.id" || k === "rule_id") {
        if (inc.rule_id.toLowerCase() === v) return false;
      } else if (k === "sev" || k === "severity") {
        if (inc.highest_severity.toLowerCase() === v) return false;
      } else if (hay.includes(v)) {
        return false;
      }
    } else {
      const cleaned = part.replace(/^(ip|rule|severity|status):/i, "").toLowerCase();
      if (cleaned && !hay.includes(cleaned)) return false;
    }
  }
  return true;
}

export const ActiveIncidentsView: React.FC<Props> = ({
  incidents,
  totalIncidentsCount,
  statusFilter,
  severityFilter,
  globalSearchQuery,
  pivot,
  onConsumePivot,
  onStatusFilterChange,
  onSeverityFilterChange,
  onClearGlobalSearch,
  onSearchIp,
  onOpenForensics,
  onAction,
  busyAction,
}) => {
  const [workspaceMode, setWorkspaceMode] = useState<WorkspaceMode>("queue");
  const [selectedId, setSelectedId] = useState<string>("");
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [expandedRowId, setExpandedRowId] = useState<string | null>(null);
  const [subTab, setSubTab] = useState<InspectorTab>("events");
  const [showFacets, setShowFacets] = useState<boolean>(true);
  const [originLabel, setOriginLabel] = useState<string>("Incident Queue");

  // Shared expression + time-range state (drives histogram, facets, queue, & chain)
  const [expr, setExpr] = useState<string>("");
  const [timeWindow, setTimeWindow] = useState<TimeWindow>("all");
  const [zoomRange, setZoomRange] = useState<{ start: number; end: number } | null>(null);

  // Unified Chained Investigation API payload
  const [queueChain, setQueueChain] = useState<InvestigationChainResponse | null>(null);
  const [queueLoaded, setQueueLoaded] = useState<boolean>(false);
  const [detailChain, setDetailChain] = useState<InvestigationChainResponse | null>(null);
  const [loadingChain, setLoadingChain] = useState<boolean>(false);

  // TShark & Wireshark dissector state
  const [tsharkData, setTsharkData] = useState<TsharkCaptureResponse | null>(null);
  const [displayFilter, setDisplayFilter] = useState<string>("");
  const [logSource, setLogSource] = useState<"live" | "tlog">("live");
  const [loadingLogs, setLoadingLogs] = useState<boolean>(false);
  const [selectedPacket, setSelectedPacket] = useState<TsharkPacketRow | null>(null);

  // Triage form state
  const [triageStatus, setTriageStatus] = useState<string>("INVESTIGATING");
  const [triageNote, setTriageNote] = useState<string>("");

  // Kill-chain campaigns & inline integrity verification state
  const [campaigns, setCampaigns] = useState<CampaignRecord[]>([]);
  const [verifyState, setVerifyState] = useState<{ verified: boolean; checked_count: number; hmac_key_source: string; issues: number } | null>(null);
  const [verifying, setVerifying] = useState<boolean>(false);

  // Merge live WS incidents with read-only SQLite-persisted history so prior incidents
  // remain browsable & investigable even immediately after a backend restart.
  const combinedIncidents = useMemo(() => {
    const seen = new Set(incidents.map((i) => i.incident_id));
    const hist = (queueChain?.persisted_incidents || []).filter((i) => !seen.has(i.incident_id));
    return [...incidents, ...hist];
  }, [incidents, queueChain?.persisted_incidents]);

  const effectiveTotalCount = Math.max(totalIncidentsCount, combinedIncidents.length);

  const activeIncident =
    combinedIncidents.find((i) => i.incident_id === selectedId) || combinedIncidents[0] || null;

  // Apply external cross-view pivot (from Overview, Live Logs, Flight Ops, Traffic Search).
  // Wait for queueLoaded before discarding an unmatched ruleId pivot so cold mounts land directly in Chain view.
  useEffect(() => {
    if (!pivot) return;
    if (pivot.incidentId) {
      setSelectedId(pivot.incidentId);
      setWorkspaceMode("investigation");
      setSubTab(pivot.tab || "events");
      setOriginLabel(pivot.originLabel || "Overview");
      if (pivot.alertId) setSelectedAlertId(pivot.alertId);
      if (pivot.srcIp) setDisplayFilter(`ip.src == ${pivot.srcIp}`);
      if (onConsumePivot) onConsumePivot();
      return;
    }
    if (pivot.ruleId) {
      const match = combinedIncidents.find((i) => i.rule_id === pivot.ruleId);
      if (match) {
        setSelectedId(match.incident_id);
        setWorkspaceMode("investigation");
        setSubTab(pivot.tab || "events");
        setOriginLabel(pivot.originLabel || "Overview");
        if (pivot.alertId) setSelectedAlertId(pivot.alertId);
        if (pivot.srcIp) setDisplayFilter(`ip.src == ${pivot.srcIp}`);
        if (onConsumePivot) onConsumePivot();
      } else if (queueLoaded) {
        setExpr(`rule.id == ${pivot.ruleId}`);
        setWorkspaceMode("queue");
        if (pivot.srcIp) setDisplayFilter(`ip.src == ${pivot.srcIp}`);
        if (onConsumePivot) onConsumePivot();
      }
      return;
    }
    if (pivot.query) {
      setExpr(pivot.query);
      setWorkspaceMode("queue");
    }
    if (pivot.alertId) setSelectedAlertId(pivot.alertId);
    if (pivot.srcIp) setDisplayFilter(`ip.src == ${pivot.srcIp}`);
    if (onConsumePivot) onConsumePivot();
  }, [pivot, combinedIncidents, queueLoaded, onConsumePivot]);

  // Compute time range from window pill or histogram zoom
  const effectiveTimeRange = useMemo<{ start?: number; end?: number }>(() => {
    if (zoomRange) return { start: zoomRange.start, end: zoomRange.end };
    if (timeWindow === "all") return {};
    const now = Date.now() / 1000;
    const secs = timeWindow === "5m" ? 300 : timeWindow === "15m" ? 900 : 3600;
    return { start: now - secs, end: now };
  }, [timeWindow, zoomRange]);

  // Local expression + status/severity filter over live + persisted SQLite incidents
  const visibleIncidents = useMemo(() => {
    return combinedIncidents.filter((inc) => {
      const lc = (inc.lifecycle_status || inc.status || "").toUpperCase();
      if (statusFilter !== "ALL") {
        if (statusFilter === "OPEN") {
          if (!["OPEN", "DETECTED", "CORRELATED"].includes(lc) && inc.status !== "OPEN") return false;
        } else if (inc.status !== statusFilter && lc !== statusFilter) {
          return false;
        }
      }
      if (severityFilter !== "ALL" && inc.highest_severity !== severityFilter) return false;
      if (expr.trim() && !matchIncidentExpression(inc, expr)) return false;
      return true;
    });
  }, [combinedIncidents, statusFilter, severityFilter, expr]);

  // Load overview histogram + facets for Queue mode (skip tshark subprocess for instant load)
  const loadQueueChain = useCallback(
    async (queryStr: string, start?: number, end?: number) => {
      try {
        const params = new URLSearchParams({ limit: "40", include_packets: "false" });
        if (queryStr.trim()) params.set("query", queryStr.trim());
        if (start) params.set("start_ts", String(start));
        if (end) params.set("end_ts", String(end));
        const res = await fetch(`/api/ids/investigation/chain?${params.toString()}`);
        if (res.ok) {
          const json = (await res.json()) as InvestigationChainResponse;
          setQueueChain(json);
        }
      } catch {
        // ignore transient refresh failure
      } finally {
        setQueueLoaded(true);
      }
    },
    []
  );

  // Load focused chain for single Incident or Alert pivot
  const loadDetailChain = useCallback(
    async (incId: string, alertId: string | null, src: "live" | "tlog") => {
      if (!incId) return;
      setLoadingChain(true);
      try {
        const params = new URLSearchParams({
          incident_id: incId,
          log_source: src,
          limit: "60",
        });
        if (alertId) params.set("alert_id", alertId);
        const res = await fetch(`/api/ids/investigation/chain?${params.toString()}`);
        if (res.ok) {
          const json = (await res.json()) as InvestigationChainResponse;
          setDetailChain(json);
          setTsharkData(json.packet_logs);
          if (json.packet_logs?.packets?.length > 0) {
            setSelectedPacket(json.packet_logs.packets[0]);
          } else {
            setSelectedPacket(null);
          }
        }
      } finally {
        setLoadingChain(false);
      }
    },
    []
  );

  const loadStandaloneTshark = useCallback(
    async (flt: string, src: "live" | "tlog", incId?: string) => {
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
    },
    []
  );

  useEffect(() => {
    void loadQueueChain(expr, effectiveTimeRange.start, effectiveTimeRange.end);
  }, [incidents.length, expr, effectiveTimeRange.start, effectiveTimeRange.end, loadQueueChain]);

  useEffect(() => {
    if (workspaceMode === "investigation" && activeIncident) {
      void loadDetailChain(activeIncident.incident_id, selectedAlertId, logSource);
    }
  }, [
    workspaceMode,
    activeIncident?.incident_id,
    activeIncident?.count,
    selectedAlertId,
    logSource,
    loadDetailChain,
  ]);

  const appendClause = (clause: string) => {
    setExpr((prev) => {
      const cur = prev.trim();
      if (!cur) return clause;
      if (cur.includes(clause)) return cur;
      return `${cur} && ${clause}`;
    });
  };

  const openIncidentCanvas = (inc: SOCIncident, tab: InspectorTab = "events", alertId: string | null = null) => {
    setSelectedId(inc.incident_id);
    setSelectedAlertId(alertId);
    setTriageStatus(inc.lifecycle_status === "DETECTED" || inc.lifecycle_status === "CORRELATED" ? "INVESTIGATING" : inc.lifecycle_status || inc.status);
    setSubTab(tab);
    setOriginLabel("Session Queue");
    setWorkspaceMode("investigation");
  };

  const handleApplyTsharkFilter = (e?: React.FormEvent, nextFilter?: string, nextSrc?: "live" | "tlog") => {
    if (e) e.preventDefault();
    const flt = nextFilter !== undefined ? nextFilter : displayFilter;
    const src = nextSrc !== undefined ? nextSrc : logSource;
    if (nextFilter !== undefined) setDisplayFilter(nextFilter);
    if (nextSrc !== undefined) setLogSource(nextSrc);
    void loadStandaloneTshark(
      flt,
      src,
      workspaceMode === "investigation" && activeIncident ? activeIncident.incident_id : undefined
    );
  };

  const handleSaveTriage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeIncident?.incident_id) return;
    await onAction(
      `Updated ${activeIncident.incident_id}`,
      `/api/incidents/${encodeURIComponent(activeIncident.incident_id)}/transition`,
      {
        status: triageStatus,
        note: triageNote,
        resolution_summary: triageStatus === "RESOLVED" ? triageNote : "",
      }
    );
    setTriageNote("");
    void loadDetailChain(activeIncident.incident_id, selectedAlertId, logSource);
  };

  const downloadIncidentPdf = async (incId: string) => {
    const r = await apiFetch(`/api/reports/incident/${encodeURIComponent(incId)}.pdf`);
    if (!r.ok) return;
    const blob = await r.blob();
    const u = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = u;
    a.download = `aeroshield-${incId}.pdf`;
    a.click();
    URL.revokeObjectURL(u);
  };

  const downloadBundleZip = async (incId: string) => {
    const r = await apiFetch(`/api/reports/incident/${encodeURIComponent(incId)}/bundle.zip`);
    if (!r.ok) return;
    const blob = await r.blob();
    const u = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = u;
    a.download = `aeroshield-${incId}-bundle.zip`;
    a.click();
    URL.revokeObjectURL(u);
  };

  const loadCampaigns = useCallback(async () => {
    try {
      const res = await fetch("/api/ids/investigation/campaigns");
      if (res.ok) {
        const json = await res.json();
        setCampaigns(json.campaigns || []);
      }
    } catch {
      // ignore transient error
    }
  }, []);

  useEffect(() => {
    if (workspaceMode === "campaigns") {
      void loadCampaigns();
    }
  }, [workspaceMode, loadCampaigns]);

  const runInlineVerify = async () => {
    setVerifying(true);
    try {
      const res = await apiFetch("/api/forensics/verify", { method: "POST" });
      if (res.ok) {
        const json = await res.json();
        setVerifyState({
          verified: Boolean(json.verified),
          checked_count: Number(json.checked_count || 0),
          hmac_key_source: String(json.hmac_key_source || "local"),
          issues: Array.isArray(json.issues) ? json.issues.length : 0,
        });
      }
    } finally {
      setVerifying(false);
    }
  };

  const selectedAlertObj: ChainAlertItem | null = useMemo(() => {
    const list = detailChain?.alerts || [];
    if (list.length === 0) return null;
    if (selectedAlertId) return list.find((a) => a.alert_id === selectedAlertId) || list[0];
    return list[0];
  }, [detailChain?.alerts, selectedAlertId]);

  const pcapHref = activeIncident && workspaceMode === "investigation"
    ? `/api/ids/forensics/pcap?incident_id=${encodeURIComponent(activeIncident.incident_id)}&source=${logSource}`
    : `/api/ids/forensics/pcap?source=${logSource}`;

  const renderTsharkWorkbench = () => (
    <div className="space-y-3.5">
      <div className="soc-surface-muted flex flex-wrap items-center justify-between gap-2.5 px-3.5 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-full border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
            {tsharkData?.tshark_available ? "TShark + mavlink_2_common.lua" : "Fallback Decoder"}
          </span>
          <span className="text-slate-400">
            Source:{" "}
            <strong className="text-slate-200">
              {(tsharkData?.source || logSource) === "tlog" ? "MAVProxy .tlog" : "Live UDP MAVLink Ring"}
            </strong>
            {selectedAlertId && workspaceMode === "investigation" && (
              <span className="ml-2 rounded border border-sky-500/35 bg-sky-500/15 px-2 py-0.5 font-mono text-[10px] text-sky-300">
                ±3s around {selectedAlertId}
              </span>
            )}
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => handleApplyTsharkFilter(undefined, displayFilter, "live")}
            className={logSource === "live" ? "soc-btn-primary px-2.5 py-1 text-[11px]" : "soc-btn-ghost px-2.5 py-1 text-[11px]"}
          >
            Live Ring
          </button>
          <button
            type="button"
            onClick={() => handleApplyTsharkFilter(undefined, displayFilter, "tlog")}
            className={logSource === "tlog" ? "soc-btn-primary px-2.5 py-1 text-[11px]" : "soc-btn-ghost px-2.5 py-1 text-[11px]"}
          >
            .tlog
          </button>
        </div>
      </div>

      <form onSubmit={(e) => handleApplyTsharkFilter(e)} className="flex flex-wrap items-center gap-2">
        <div className="flex min-w-[240px] flex-1 items-center gap-2 rounded-lg border border-[#26344f] bg-[#060b16] px-3 py-1.5 focus-within:border-[#009cde]">
          <Filter size={13} className="text-emerald-400" />
          <input
            value={displayFilter}
            onChange={(e) => setDisplayFilter(e.target.value)}
            placeholder="Packet filter (e.g. ip.src == 10.13.0.4 && mavlink.msg == [SET_MODE, COMMAND_LONG])"
            className="w-full bg-transparent font-mono text-xs text-slate-100 placeholder-slate-500 focus:outline-none"
          />
        </div>
        <button type="submit" disabled={loadingLogs} className="soc-btn-primary px-3.5 py-1.5">
          <Search size={12} /> {loadingLogs ? "Dissecting..." : "Filter"}
        </button>
        <button type="button" onClick={() => handleApplyTsharkFilter()} className="soc-btn-ghost px-3 py-1.5">
          <RefreshCw size={12} /> Refresh
        </button>
      </form>

      <div className="flex flex-wrap gap-1.5">
        {FILTER_PRESETS.map((p) => (
          <button
            key={p.label}
            type="button"
            onClick={() => handleApplyTsharkFilter(undefined, p.filter, p.source ?? logSource)}
            className="rounded-md border border-[#1f2a40] bg-[#0b1220] px-2.5 py-1 text-[11px] text-slate-300 transition hover:border-[#009cde] hover:text-white"
          >
            {p.label}
          </button>
        ))}
      </div>

      {tsharkData?.compiled_tshark_filter && (
        <div className="rounded-lg border border-[#1f2a40] bg-[#060b16] px-3 py-1.5 font-mono text-[11px] text-sky-300">
          <span className="text-slate-400">Compiled tshark -Y: </span>
          <span className="break-all text-emerald-300">{tsharkData.compiled_tshark_filter}</span>
        </div>
      )}

      {tsharkData?.filter_error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 px-3 py-2 font-mono text-xs text-rose-200">
          {tsharkData.filter_error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="max-h-[420px] overflow-auto rounded-lg border border-[#1f2a40] bg-[#060b16] lg:col-span-7">
          <table className="soc-table font-mono">
            <thead className="sticky top-0">
              <tr>
                <th>#</th>
                <th>Time</th>
                <th>Source → Dest</th>
                <th>Message (ID)</th>
                <th>Sys:Comp</th>
              </tr>
            </thead>
            <tbody>
              {(tsharkData?.packets || []).length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-10 text-center font-sans text-xs text-slate-400">
                    No packets matched this window. Clear filter or switch between Live Ring and .tlog.
                  </td>
                </tr>
              ) : (
                (tsharkData?.packets || []).map((pkt) => {
                  const isSel = selectedPacket?.frame === pkt.frame;
                  return (
                    <tr
                      key={`${pkt.frame}-${pkt.timestamp}`}
                      onClick={() => setSelectedPacket(pkt)}
                      className={`cursor-pointer ${isSel ? "bg-[#0070ba]/20 text-white" : "text-slate-300"}`}
                    >
                      <td className="whitespace-nowrap text-slate-400">{pkt.frame}</td>
                      <td className="whitespace-nowrap">{fmtTime(pkt.timestamp)}</td>
                      <td className="whitespace-nowrap">
                        {pkt.src_ip}:{pkt.src_port} → :{pkt.dst_port}
                      </td>
                      <td className="whitespace-nowrap font-semibold text-emerald-300">
                        {pkt.msg_name} {pkt.msg_id !== null ? `(${pkt.msg_id})` : ""}
                      </td>
                      <td className="whitespace-nowrap">
                        {pkt.sysid}:{pkt.compid}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="max-h-[420px] overflow-auto rounded-lg border border-[#1f2a40] bg-[#060b16] p-3.5 lg:col-span-5">
          {selectedPacket ? (
            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between border-b border-[#1f2a40] pb-2">
                <span className="font-mono font-bold text-emerald-300">
                  Frame #{selectedPacket.frame} · {selectedPacket.msg_name} ({selectedPacket.length} B)
                </span>
                <span className="font-mono text-[10px] text-slate-400">
                  seq={selectedPacket.sequence} · {selectedPacket.sysid}:{selectedPacket.compid}
                </span>
              </div>
              {Object.keys(selectedPacket.fields || {}).length > 0 && (
                <div className="grid grid-cols-1 gap-1 rounded-lg border border-[#1f2a40] bg-[#0d1524] p-2.5 font-mono text-[10px]">
                  {Object.entries(selectedPacket.fields).map(([k, v]) => (
                    <div key={k} className="flex justify-between gap-2">
                      <span className="text-slate-400">{k}</span>
                      <span className="truncate text-slate-100">
                        {typeof v === "object" && v !== null ? JSON.stringify(v) : String(v)}
                      </span>
                    </div>
                  ))}
                </div>
              )}
              {selectedPacket.tree_text && (
                <pre className="overflow-x-auto rounded-lg border border-[#1f2a40] bg-[#0b1220] p-2.5 font-mono text-[10px] leading-relaxed text-slate-200">
                  {selectedPacket.tree_text}
                </pre>
              )}
              {selectedPacket.raw_hex && (
                <div className="break-all rounded-lg border border-[#1f2a40] bg-[#0b1220] p-2.5 font-mono text-[10px] text-amber-300">
                  {selectedPacket.raw_hex}
                </div>
              )}
            </div>
          ) : (
            <div className="py-14 text-center text-xs text-slate-500">
              Select any frame to inspect its Wireshark dissector tree and raw bytes.
            </div>
          )}
        </div>
      </div>
    </div>
  );

  // Build dynamic breadcrumb chain
  const crumbs: PivotCrumb[] = [
    {
      label: originLabel,
      onClick: () => {
        setSelectedAlertId(null);
        setWorkspaceMode("queue");
      },
    },
  ];
  if (activeIncident) {
    crumbs.push({
      label: activeIncident.incident_id,
      mono: true,
      onClick: () => {
        setSelectedAlertId(null);
        setSubTab("events");
      },
    });
  }
  if (selectedAlertObj && subTab === "events") {
    crumbs.push({ label: selectedAlertObj.alert_id, mono: true });
  } else if (subTab === "tshark") {
    crumbs.push({ label: selectedAlertId ? `Wire ±3s (${selectedAlertId})` : "Wire Packets" });
  } else if (subTab === "evidence") {
    crumbs.push({ label: `Evidence (${detailChain?.evidence.length ?? activeIncident?.evidence_count ?? 0})` });
  } else if (subTab === "rule") {
    crumbs.push({ label: "Rule & Triage" });
  }

  return (
    <div className="space-y-4">
      {/* Compact Unified Mode & Export Toolbar */}
      <div className="soc-surface flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
        <div className="soc-pill-tabs">
          <button
            type="button"
            onClick={() => setWorkspaceMode("queue")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
              workspaceMode === "queue"
                ? "bg-[#0070ba] text-white"
                : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-100"
            }`}
          >
            <ListChecks size={13} /> Session Queue ({visibleIncidents.length})
          </button>
          {activeIncident && (
            <button
              type="button"
              onClick={() => {
                setWorkspaceMode("investigation");
                void loadDetailChain(activeIncident.incident_id, selectedAlertId, logSource);
              }}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                workspaceMode === "investigation"
                  ? "bg-[#0070ba] text-white"
                  : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-100"
              }`}
            >
              <ShieldAlert size={13} /> Chain · {activeIncident.incident_id}
            </button>
          )}
          <button
            type="button"
            onClick={() => setWorkspaceMode("campaigns")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
              workspaceMode === "campaigns"
                ? "bg-[#0070ba] text-white"
                : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-100"
            }`}
          >
            <Activity size={13} /> Kill Chains ({campaigns.length})
          </button>
          <button
            type="button"
            onClick={() => {
              setWorkspaceMode("tshark");
              void loadStandaloneTshark(displayFilter, logSource);
            }}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
              workspaceMode === "tshark"
                ? "bg-emerald-600 text-white"
                : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-100"
            }`}
          >
            <Terminal size={13} /> Packet Dissector ({tsharkData?.packet_count ?? 0})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {workspaceMode === "queue" && (
            <button
              type="button"
              onClick={() => setShowFacets((s) => !s)}
              className="soc-btn-ghost px-2.5 py-1 text-[11px]"
            >
              {showFacets ? <PanelLeftClose size={13} /> : <PanelLeftOpen size={13} />}
              {showFacets ? "Hide Facets" : "Facets"}
            </button>
          )}
          <a href={pcapHref} className="soc-btn-ghost px-2.5 py-1 text-[11px]">
            <Download size={12} /> .pcap
          </a>
          <a href="/api/ids/forensics/wireshark-plugin" download="mavlink_2_common.lua" className="soc-btn-ghost px-2.5 py-1 text-[11px]">
            <FileCode2 size={12} /> Lua
          </a>
          <a href="/api/ids/soc/export?fmt=csv" target="_blank" rel="noreferrer" className="soc-btn-ghost px-2.5 py-1 text-[11px]">
            CSV
          </a>
          <a href="/api/ids/soc/export?fmt=json" target="_blank" rel="noreferrer" className="soc-btn-ghost px-2.5 py-1 text-[11px]">
            JSON
          </a>
        </div>
      </div>

      {/* Mode 1: Session-Oriented Incident Queue (Expression Bar + Histogram + Facets + Expandable Rows) */}
      {(workspaceMode === "queue" || (workspaceMode === "investigation" && !activeIncident)) && (
        <div className="space-y-4">
          <div className="soc-surface space-y-3 p-4">
            <ExpressionBar
              value={expr}
              onChange={setExpr}
              onSubmit={(v) => void loadQueueChain(v ?? expr, effectiveTimeRange.start, effectiveTimeRange.end)}
              timeWindow={timeWindow}
              onTimeWindowChange={(w) => {
                setZoomRange(null);
                setTimeWindow(w);
              }}
              loading={loadingChain}
              placeholder="Filter incidents & telemetry (e.g. ip.src == 10.13.0.5 && severity == CRITICAL)"
            />
            <TimelineHistogram
              buckets={queueChain?.timeline_buckets || []}
              selectedRange={zoomRange}
              onSelectRange={setZoomRange}
            />
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            {showFacets && (
              <div className="xl:col-span-2">
                <SpiPivotRail
                  facets={queueChain?.facets || {}}
                  activeQuery={expr}
                  onInclude={appendClause}
                  onExclude={appendClause}
                  onClear={() => setExpr("")}
                />
              </div>
            )}

            <div className={`soc-surface overflow-hidden ${showFacets ? "xl:col-span-10" : "xl:col-span-12"}`}>
              <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#1f2a40] px-4 py-3">
                <div>
                  <h2 className="text-sm font-semibold text-white">
                    Triggered Incidents &amp; Correlation Queue
                    <span className="ml-2 font-mono text-xs font-normal text-slate-400">
                      {visibleIncidents.length} of {effectiveTotalCount}
                    </span>
                  </h2>
                  <p className="text-[11px] text-slate-400">
                    Expand any row for inline telemetry &amp; source pivots, or open the full chained investigation.
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={statusFilter}
                    onChange={(e) => onStatusFilterChange(e.target.value)}
                    className="rounded-lg border border-[#26344f] bg-[#060b16] px-2.5 py-1.5 text-xs text-slate-200"
                  >
                    <option value="ALL">All Statuses</option>
                    <option value="OPEN">Active / Open</option>
                    <option value="DETECTED">Detected</option>
                    <option value="CORRELATED">Correlated</option>
                    <option value="INVESTIGATING">Investigating</option>
                    <option value="RESOLVED">Resolved</option>
                    <option value="FALSE_POSITIVE">False Positive</option>
                  </select>
                  <select
                    value={severityFilter}
                    onChange={(e) => onSeverityFilterChange(e.target.value)}
                    className="rounded-lg border border-[#26344f] bg-[#060b16] px-2.5 py-1.5 text-xs text-slate-200"
                  >
                    <option value="ALL">All Severities</option>
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                  </select>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th className="w-7 px-2" />
                      <th className="px-2.5">Incident &amp; Rule</th>
                      <th className="whitespace-nowrap px-2.5">Sources</th>
                      <th className="whitespace-nowrap px-2">Severity</th>
                      <th className="whitespace-nowrap px-2">Alerts / EVD</th>
                      <th className="whitespace-nowrap px-2">Status</th>
                      <th className="whitespace-nowrap px-2.5 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleIncidents.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="px-6 py-12 text-center">
                          {!queueLoaded ? (
                            <div className="text-xs text-slate-400">
                              Loading live incidents, SQLite history, and activity timeline...
                            </div>
                          ) : effectiveTotalCount > 0 ? (
                            <div className="space-y-2">
                              <div className="text-sm font-semibold text-white">
                                No incidents match the current filter ({effectiveTotalCount} total recorded)
                              </div>
                              <p className="text-xs text-slate-400">
                                {globalSearchQuery ? `Header search: "${globalSearchQuery}". ` : ""}
                                {expr ? `Expression: "${expr}". ` : ""}
                                {statusFilter !== "ALL" ? `Status: ${statusFilter}. ` : ""}
                                {severityFilter !== "ALL" ? `Severity: ${severityFilter}.` : ""}
                              </p>
                              <button
                                type="button"
                                onClick={() => {
                                  setExpr("");
                                  setZoomRange(null);
                                  onStatusFilterChange("ALL");
                                  onSeverityFilterChange("ALL");
                                  if (onClearGlobalSearch) onClearGlobalSearch();
                                }}
                                className="soc-btn-primary mt-2"
                              >
                                Clear All Filters
                              </button>
                            </div>
                          ) : (
                            <div className="space-y-2">
                              <div className="text-sm font-semibold text-white">No security incidents recorded yet</div>
                              <p className="text-xs text-slate-400">
                                Run an attack scenario from Lab &amp; System or inspect live packets in the Packet Dissector.
                              </p>
                              <button type="button" onClick={() => setWorkspaceMode("tshark")} className="soc-btn-primary mt-2">
                                <Terminal size={13} /> Open Packet Dissector
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    ) : (
                      visibleIncidents.map((inc) => {
                        const isOpen = expandedRowId === inc.incident_id;
                        const displayStatus = inc.lifecycle_status || inc.status;
                        return (
                          <React.Fragment key={inc.incident_id}>
                            <tr
                              onClick={() => setExpandedRowId(isOpen ? null : inc.incident_id)}
                              className={`cursor-pointer ${isOpen ? "bg-[#0070ba]/10" : ""}`}
                            >
                              <td className="px-2 text-slate-400">
                                {isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                              </td>
                              <td className="max-w-[200px] px-2">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-mono text-xs font-semibold text-sky-300">
                                    {inc.incident_id}
                                  </span>
                                  {inc.persisted && (
                                    <span className="rounded border border-slate-600/60 bg-slate-800/70 px-1 py-0.5 text-[9px] font-medium text-slate-300">
                                      History
                                    </span>
                                  )}
                                </div>
                                <div className="mt-0.5 truncate text-[11px] font-semibold text-white">
                                  {inc.rule_id} · {inc.rule_name}
                                </div>
                                <div className="truncate text-[10px] text-slate-400">
                                  {inc.mitre_ics?.mapped && inc.mitre_ics.technique_id
                                    ? `${inc.mitre_ics.technique_id} · `
                                    : ""}
                                  {inc.tactic}
                                </div>
                              </td>
                              <td className="px-2 font-mono">
                                <div className="flex max-w-[130px] flex-wrap gap-1">
                                  {(inc.source_ips || []).slice(0, 3).map((ip) => (
                                    <button
                                      key={ip}
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        appendClause(`ip.src == ${ip}`);
                                      }}
                                      title={`Pivot filter ip.src == ${ip}`}
                                      className="rounded border border-rose-500/35 bg-rose-500/10 px-1.5 py-0.5 text-[10px] text-rose-200 hover:bg-rose-500/20"
                                    >
                                      {ip}
                                    </button>
                                  ))}
                                </div>
                              </td>
                              <td className="whitespace-nowrap px-2">
                                <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${badgeForSeverity(inc.highest_severity)}`}>
                                  {inc.highest_severity}
                                </span>
                              </td>
                              <td className="whitespace-nowrap px-2 font-mono text-[11px] text-slate-200 tabular-nums">
                                <div>{inc.count} alerts</div>
                                <div className="text-[10px] text-emerald-300">
                                  {inc.evidence_count ?? 0} SHA-256
                                </div>
                              </td>
                              <td className="whitespace-nowrap px-2">
                                <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${badgeForStatus(displayStatus)}`}>
                                  {displayStatus}
                                </span>
                                <div className="mt-1 font-mono text-[10px] text-slate-400 tabular-nums">
                                  {fmtTime(inc.last_seen)}
                                </div>
                              </td>
                              <td className="whitespace-nowrap px-2.5 text-right">
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    openIncidentCanvas(inc, "events");
                                  }}
                                  className="soc-btn-ghost px-2.5 py-1 text-[11px] text-sky-300"
                                >
                                  Investigate <ArrowRight size={11} />
                                </button>
                              </td>
                            </tr>

                            {isOpen && (
                              <tr>
                                <td colSpan={7} className="bg-[#060b16] px-4 py-3.5">
                                  <div className="flex flex-wrap items-start justify-between gap-4">
                                    <div className="min-w-[260px] flex-1 space-y-2">
                                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                                        Latest Trigger Summary
                                      </div>
                                      <div className="rounded-lg border border-[#1f2a40] bg-[#0b1220] p-2.5 text-xs text-slate-200">
                                        {inc.latest_description}
                                      </div>
                                      <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                                        <span>Risk: <strong className="font-mono text-amber-300">{(inc.risk_score ?? 0).toFixed(1)}/100</strong></span>
                                        {inc.flight_session_id && (
                                          <>
                                            <span>·</span>
                                            <button
                                              type="button"
                                              onClick={() => appendClause(`flight.session == ${inc.flight_session_id}`)}
                                              className="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] text-sky-300 hover:bg-sky-500/20"
                                            >
                                              {inc.flight_session_id}
                                            </button>
                                          </>
                                        )}
                                      </div>
                                    </div>

                                    <div className="flex flex-wrap items-center gap-2 pt-4">
                                      <button
                                        type="button"
                                        onClick={() => openIncidentCanvas(inc, "events")}
                                        className="soc-btn-primary px-3 py-1.5 text-[11px]"
                                      >
                                        <Activity size={12} /> Chained View
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() => openIncidentCanvas(inc, "tshark")}
                                        className="soc-btn-ghost px-2.5 py-1.5 text-[11px]"
                                      >
                                        <Terminal size={12} /> Wire Packets
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() => openIncidentCanvas(inc, "evidence")}
                                        className="soc-btn-ghost px-2.5 py-1.5 text-[11px]"
                                      >
                                        <Fingerprint size={12} /> Evidence ({inc.evidence_count ?? 0})
                                      </button>
                                      {inc.source_ips[0] && (
                                        <button
                                          type="button"
                                          onClick={() => onSearchIp(`ip:${inc.source_ips[0]}`)}
                                          className="soc-btn-ghost px-2.5 py-1.5 text-[11px]"
                                        >
                                          Traffic Search
                                        </button>
                                      )}
                                    </div>
                                  </div>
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
        </div>
      )}

      {/* Mode 2: Focused Chained Investigation Canvas */}
      {workspaceMode === "investigation" && activeIncident && (
        <div className="space-y-4">
          {/* Compact Breadcrumb + Header + Clickable 5-Stage Correlation Strip */}
          <div className="soc-surface space-y-3.5 p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1.5">
                <PivotTrail
                  crumbs={crumbs}
                  onBack={() => {
                    setSelectedAlertId(null);
                    setWorkspaceMode("queue");
                  }}
                />
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="text-base font-semibold text-white">
                    {activeIncident.rule_id} — {activeIncident.rule_name}
                  </h2>
                  <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${badgeForSeverity(activeIncident.highest_severity)}`}>
                    {activeIncident.highest_severity}
                  </span>
                  <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${badgeForStatus(activeIncident.lifecycle_status || activeIncident.status)}`}>
                    {activeIncident.lifecycle_status || activeIncident.status}
                  </span>
                  {activeIncident.mitre_ics?.mapped && activeIncident.mitre_ics.technique_id && (
                    <span className="rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 font-mono text-[10px] text-sky-300">
                      MITRE ICS {activeIncident.mitre_ics.technique_id}
                    </span>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void downloadBundleZip(activeIncident.incident_id)}
                  className="soc-btn-primary px-3 py-1.5 text-[11px]"
                  title="Download verifiable case bundle (.zip: incident.json, evidence.jsonl, custody_log.jsonl, PDF, PCAP, manifest.sha256)"
                >
                  <Download size={12} /> Case Bundle (.zip)
                </button>
                <button
                  type="button"
                  onClick={() => void downloadIncidentPdf(activeIncident.incident_id)}
                  className="soc-btn-ghost px-3 py-1.5 text-[11px] text-emerald-300"
                >
                  <Download size={12} /> PDF Report
                </button>
              </div>
            </div>

            {/* Interactive 5-Stage Attack-to-Evidence Correlation Flow */}
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
              {(detailChain?.correlation_chain || []).map((step, i) => {
                const isActive = subTab === step.tab;
                return (
                  <button
                    key={step.stage}
                    type="button"
                    onClick={() => setSubTab(step.tab)}
                    className={`rounded-lg border p-2.5 text-left text-[11px] transition ${
                      isActive
                        ? "border-[#009cde] bg-[#0070ba]/15"
                        : step.status === "ok"
                        ? "border-emerald-500/30 bg-emerald-950/15 hover:border-emerald-400"
                        : "border-amber-500/30 bg-amber-950/15 hover:border-amber-400"
                    }`}
                  >
                    <div className="flex items-center justify-between font-semibold text-white">
                      <span className="truncate">{i + 1}. {step.stage}</span>
                      <span className="font-mono text-[10px] text-sky-300">{step.count}</span>
                    </div>
                    <div className="mt-0.5 truncate text-[10px] text-slate-400" title={step.detail}>
                      {step.detail}
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Sub-tab Pills */}
            <div className="soc-pill-tabs w-fit">
              <button
                type="button"
                onClick={() => setSubTab("events")}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                  subTab === "events" ? "bg-[#0070ba] text-white" : "text-slate-400 hover:text-slate-100"
                }`}
              >
                <Activity size={13} /> Triggered Alerts &amp; Telemetry ({detailChain?.alerts.length ?? activeIncident.count})
              </button>
              <button
                type="button"
                onClick={() => setSubTab("tshark")}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                  subTab === "tshark" ? "bg-emerald-600 text-white" : "text-slate-400 hover:text-slate-100"
                }`}
              >
                <Terminal size={13} /> Wire Packets ({tsharkData?.packet_count ?? 0})
              </button>
              <button
                type="button"
                onClick={() => setSubTab("evidence")}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                  subTab === "evidence" ? "bg-[#0070ba] text-white" : "text-slate-400 hover:text-slate-100"
                }`}
              >
                <Fingerprint size={13} /> Evidence Chain ({detailChain?.evidence.length ?? activeIncident.evidence_count ?? 0})
              </button>
              <button
                type="button"
                onClick={() => setSubTab("rule")}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                  subTab === "rule" ? "bg-[#0070ba] text-white" : "text-slate-400 hover:text-slate-100"
                }`}
              >
                <BookOpen size={13} /> Rule Spec &amp; Triage
              </button>
            </div>
          </div>

          {/* Active Investigation Sub-pane */}
          <div className="soc-surface p-4">
            {subTab === "events" && (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                {/* Left: Chronological Alert Chain */}
                <div className="space-y-2 lg:col-span-5">
                  <div className="flex items-center justify-between text-xs font-semibold text-white">
                    <span>Triggered Alert Chain</span>
                    <span className="font-mono text-[11px] font-normal text-slate-400">
                      {loadingChain ? "Refreshing..." : `${detailChain?.alerts.length ?? 0} alerts`}
                    </span>
                  </div>
                  <div className="max-h-[540px] space-y-2 overflow-y-auto pr-1">
                    {(detailChain?.alerts || []).length === 0 ? (
                      <div className="soc-surface-muted p-6 text-center text-xs text-slate-400">
                        {loadingChain ? "Loading alert chain..." : "No alert snapshots recorded for this incident."}
                      </div>
                    ) : (
                      (detailChain?.alerts || []).map((al) => {
                        const isSel = selectedAlertObj?.alert_id === al.alert_id;
                        const srcIp = String(al.trigger_event?.source_ip || al.supporting_data?.source_ip || "");
                        return (
                          <button
                            key={al.alert_id}
                            type="button"
                            onClick={() => setSelectedAlertId(al.alert_id)}
                            className={`w-full rounded-lg border p-3 text-left text-xs transition ${
                              isSel
                                ? "border-[#009cde] bg-[#0070ba]/15"
                                : "border-[#1f2a40] bg-[#0b1220] hover:border-slate-600"
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-bold text-white">{al.alert_id}</span>
                              <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${badgeForSeverity(al.severity)}`}>
                                {al.severity}
                              </span>
                            </div>
                            <div className="mt-1 line-clamp-2 text-[11px] text-slate-300">{al.description}</div>
                            <div className="mt-2 flex flex-wrap items-center justify-between gap-1 font-mono text-[10px] text-slate-400">
                              <span>{fmtTime(al.timestamp)} · {srcIp || "—"}</span>
                              <span>{(al.confidence * 100).toFixed(0)}% · {al.detection_latency_ms ?? 0}ms</span>
                            </div>
                          </button>
                        );
                      })
                    )}
                  </div>
                </div>

                {/* Right: Selected Alert's Triggering Telemetry Snapshot + Adjacent Wire Log */}
                <div className="space-y-4 lg:col-span-7">
                  {selectedAlertObj ? (
                    <>
                      <div className="soc-surface-muted space-y-3 p-4 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <div className="font-mono text-sm font-bold text-white">
                              {selectedAlertObj.alert_id} · {selectedAlertObj.rule_id}
                            </div>
                            <div className="text-[11px] text-slate-400">
                              {fmtTime(selectedAlertObj.timestamp)} · Confidence {(selectedAlertObj.confidence * 100).toFixed(0)}% · Latency {selectedAlertObj.detection_latency_ms ?? 0} ms
                            </div>
                          </div>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => {
                                const srcIp = String(selectedAlertObj.trigger_event?.source_ip || selectedAlertObj.supporting_data?.source_ip || "");
                                if (srcIp) setDisplayFilter(`ip.src == ${srcIp}`);
                                setSubTab("tshark");
                              }}
                              className="soc-btn-primary px-2.5 py-1 text-[11px]"
                            >
                              <Terminal size={12} /> Inspect ±3s Wire Frames
                            </button>
                            <button
                              type="button"
                              onClick={() => setSubTab("evidence")}
                              className="soc-btn-ghost px-2.5 py-1 text-[11px]"
                            >
                              <Fingerprint size={12} /> SHA-256
                            </button>
                          </div>
                        </div>

                        <p className="text-xs font-medium text-rose-200">{selectedAlertObj.description}</p>

                        <div className="flex flex-wrap gap-1.5">
                          {(selectedAlertObj.reason_codes || []).map((rc) => (
                            <span key={rc} className="rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 font-mono text-[10px] text-sky-200">
                              {rc}
                            </span>
                          ))}
                          {selectedAlertObj.flight_session_id && (
                            <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                              {selectedAlertObj.flight_session_id}
                            </span>
                          )}
                        </div>

                        {selectedAlertObj.trigger_event && (
                          <div className="rounded-lg border border-[#1f2a40] bg-[#060b16] p-3">
                            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                              <span className="font-semibold text-sky-300">
                                Triggering Telemetry: {selectedAlertObj.trigger_event.message_type || selectedAlertObj.trigger_event.event_type}
                              </span>
                              <span className="font-mono text-slate-400">
                                {selectedAlertObj.trigger_event.source_ip}:{selectedAlertObj.trigger_event.source_port || 0} ({selectedAlertObj.trigger_event.source_host})
                              </span>
                            </div>
                            <div className="grid grid-cols-2 gap-2 font-mono text-[11px] sm:grid-cols-4">
                              <div><span className="text-slate-400">Mode:</span> <span className="text-white">{selectedAlertObj.trigger_event.flight_mode || "—"}</span></div>
                              <div><span className="text-slate-400">Armed:</span> <span className="text-white">{String(selectedAlertObj.trigger_event.armed ?? "—")}</span></div>
                              <div><span className="text-slate-400">SysID:</span> <span className="text-white">{selectedAlertObj.trigger_event.system_id ?? "—"}:{selectedAlertObj.trigger_event.component_id ?? "—"}</span></div>
                              <div><span className="text-slate-400">Battery:</span> <span className="text-white">{selectedAlertObj.trigger_event.battery?.voltage != null ? `${selectedAlertObj.trigger_event.battery.voltage.toFixed(2)}V` : "—"}</span></div>
                            </div>
                            {Object.keys(selectedAlertObj.supporting_features || {}).length > 0 && (
                              <pre className="mt-2.5 max-h-40 overflow-auto rounded bg-[#0b1220] p-2.5 font-mono text-[10px] text-emerald-300">
                                {JSON.stringify(selectedAlertObj.supporting_features, null, 2)}
                              </pre>
                            )}
                          </div>
                        )}
                      </div>

                      {/* Correlated Live Telemetry Window */}
                      <div className="space-y-2">
                        <div className="flex items-center justify-between text-xs font-semibold text-white">
                          <span>Correlated Telemetry Frames ({detailChain?.telemetry.length ?? 0})</span>
                          <span className="text-[11px] font-normal text-slate-400">±3s context around trigger</span>
                        </div>
                        <div className="max-h-[210px] overflow-auto rounded-lg border border-[#1f2a40] bg-[#060b16]">
                          <table className="soc-table font-mono text-[11px]">
                            <thead className="sticky top-0">
                              <tr>
                                <th>Time</th>
                                <th>Source IP</th>
                                <th>Message</th>
                                <th>Summary</th>
                              </tr>
                            </thead>
                            <tbody>
                              {(detailChain?.telemetry || []).slice(0, 20).map((t) => (
                                <tr key={t.seq}>
                                  <td className="whitespace-nowrap text-slate-400">{fmtTime(t.ts)}</td>
                                  <td className="whitespace-nowrap text-slate-300">{t.src_ip}:{t.src_port}</td>
                                  <td className="whitespace-nowrap font-semibold text-sky-300">{t.msg_type}</td>
                                  <td className="max-w-[260px] truncate text-slate-300">{t.summary}</td>
                                </tr>
                              ))}
                              {(detailChain?.telemetry || []).length === 0 && (
                                <tr>
                                  <td colSpan={4} className="px-4 py-6 text-center font-sans text-xs text-slate-400">
                                    Telemetry window rotated past ring buffer; open Wire Packets (.tlog) or Evidence Chain.
                                  </td>
                                </tr>
                              )}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    </>
                  ) : (
                    <div className="soc-surface-muted p-10 text-center text-xs text-slate-400">
                      Select an alert from the left chain to inspect its triggering telemetry and packet context.
                    </div>
                  )}
                </div>
              </div>
            )}

            {subTab === "tshark" && renderTsharkWorkbench()}

            {subTab === "evidence" && (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-white">
                      Linked Forensic Evidence ({detailChain?.evidence.length ?? 0} SHA-256 / HMAC records)
                    </h3>
                    <p className="text-[11px] text-slate-400">
                      Read-only hash-chained records matched directly by incident ID, alert ID, or rule provenance.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={verifying}
                      onClick={() => void runInlineVerify()}
                      className="soc-btn-primary px-3 py-1.5 text-[11px]"
                    >
                      <ShieldCheck size={13} /> {verifying ? "Verifying..." : "Verify Chain"}
                    </button>
                    {onOpenForensics && (
                      <button type="button" onClick={onOpenForensics} className="soc-btn-ghost px-3 py-1.5 text-[11px]">
                        <ShieldCheck size={13} className="text-emerald-400" /> Forensics Vault
                      </button>
                    )}
                  </div>
                </div>

                {verifyState && (
                  <div
                    className={`rounded-lg border px-3 py-2 font-mono text-[11px] ${
                      verifyState.verified
                        ? "border-emerald-500/40 bg-emerald-950/20 text-emerald-300"
                        : "border-rose-500/40 bg-rose-950/25 text-rose-300"
                    }`}
                  >
                    {verifyState.verified
                      ? `CHAIN INTACT · ${verifyState.checked_count} records verified · HMAC key source: ${verifyState.hmac_key_source}`
                      : `TAMPER DETECTED · ${verifyState.issues} issue(s) across ${verifyState.checked_count} records`}
                  </div>
                )}

                <div className="overflow-x-auto rounded-lg border border-[#1f2a40]">
                  <table className="soc-table font-mono text-[11px]">
                    <thead>
                      <tr>
                        <th>Evidence ID</th>
                        <th>Alert</th>
                        <th>Summary</th>
                        <th>Payload SHA-256</th>
                        <th>Chain Link (prev → entry)</th>
                        <th>HMAC</th>
                        <th>Recorded</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(detailChain?.evidence || []).length === 0 ? (
                        <tr>
                          <td colSpan={7} className="px-4 py-8 text-center font-sans text-xs text-slate-400">
                            No SHA-256 evidence records found for this incident yet.
                          </td>
                        </tr>
                      ) : (
                        (detailChain?.evidence || []).map((ev) => (
                          <tr key={ev.evidence_id}>
                            <td className="whitespace-nowrap font-bold text-emerald-300">{ev.evidence_id}</td>
                            <td className="whitespace-nowrap text-sky-300">{ev.alert_id || "—"}</td>
                            <td className="max-w-[260px] truncate font-sans text-slate-200">{ev.summary}</td>
                            <td className="whitespace-nowrap text-slate-300">{shortHash(ev.payload_sha256)}</td>
                            <td className="whitespace-nowrap text-slate-400">
                              {ev.prev_hash.slice(0, 6)}… → {ev.entry_hash.slice(0, 6)}…
                            </td>
                            <td className="whitespace-nowrap">
                              <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                                ev.hmac_present
                                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                                  : "border-slate-600 bg-slate-800 text-slate-400"
                              }`}>
                                {ev.hmac_present ? "Signed" : "None"}
                              </span>
                            </td>
                            <td className="whitespace-nowrap text-slate-400">{fmtTime(ev.timestamp)}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {subTab === "rule" && (
              <div className="space-y-4 text-xs">
                {detailChain?.selected_rule ? (
                  <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                    <div className="soc-surface-muted space-y-2.5 p-4">
                      <div className="flex items-center gap-2 text-sm font-semibold text-white">
                        <ShieldAlert size={15} className="text-sky-400" />
                        {detailChain.selected_rule.rule_id} — {detailChain.selected_rule.name}
                      </div>
                      <p className="leading-relaxed text-slate-300">{detailChain.selected_rule.purpose}</p>
                      <div className="space-y-1.5 border-t border-[#1f2a40] pt-2.5">
                        <div><span className="text-slate-400">Layer:</span> <span className="font-mono text-sky-300">Level {detailChain.selected_rule.level} · {detailChain.selected_rule.category}</span></div>
                        <div><span className="text-slate-400">Algorithm:</span> <span className="text-slate-200">{detailChain.selected_rule.algorithm}</span></div>
                        <div><span className="text-slate-400">Inputs:</span> <span className="font-mono text-slate-200">{(detailChain.selected_rule.required_fields || []).join(", ") || "—"}</span></div>
                      </div>
                    </div>

                    <div className="soc-surface-muted space-y-3 p-4">
                      <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/15 p-3">
                        <div className="text-[10px] font-bold uppercase tracking-wide text-emerald-300">Normal Condition</div>
                        <div className="mt-1 text-slate-200">{detailChain.selected_rule.normal_condition || "Within baseline parameters."}</div>
                      </div>
                      <div className="rounded-lg border border-rose-500/30 bg-rose-950/15 p-3">
                        <div className="text-[10px] font-bold uppercase tracking-wide text-rose-300">Trigger Condition</div>
                        <div className="mt-1 text-slate-100">{detailChain.selected_rule.trigger_condition || activeIncident.latest_description}</div>
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {Object.entries(detailChain.selected_rule.thresholds || {}).map(([k, v]) => (
                          <span key={k} className="rounded border border-sky-500/30 bg-sky-500/10 px-2.5 py-0.5 font-mono text-[10px] text-sky-200">
                            {k} = {v}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                ) : null}

                <div className="soc-surface-muted space-y-3 p-4">
                  <div className="text-sm font-semibold text-white">Analyst Playbook &amp; Persistent Triage</div>
                  <p className="text-sky-200">{detailChain?.selected_rule?.playbook || activeIncident.playbook}</p>
                  <form onSubmit={handleSaveTriage} className="flex flex-wrap gap-2">
                    <select
                      value={triageStatus}
                      onChange={(e) => setTriageStatus(e.target.value)}
                      className="rounded-lg border border-[#26344f] bg-[#060b16] px-3 py-1.5 text-xs text-slate-200"
                    >
                      <option value="DETECTED">Detected</option>
                      <option value="CORRELATED">Correlated</option>
                      <option value="INVESTIGATING">Investigating</option>
                      <option value="RESOLVED">Resolved</option>
                      <option value="FALSE_POSITIVE">False Positive</option>
                    </select>
                    <input
                      value={triageNote}
                      onChange={(e) => setTriageNote(e.target.value)}
                      placeholder="Add investigation note or resolution summary..."
                      className="min-w-[240px] flex-1 rounded-lg border border-[#26344f] bg-[#060b16] px-3 py-1.5 text-xs text-slate-200"
                    />
                    <button disabled={!!busyAction} type="submit" className="soc-btn-primary px-4 py-1.5">
                      Save Triage
                    </button>
                  </form>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Mode 2b: Flight-Session & Attacker Kill-Chain Campaigns */}
      {workspaceMode === "campaigns" && (
        <div className="soc-surface space-y-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-white">Correlated Attack Campaigns &amp; Kill Chains</h2>
              <p className="text-[11px] text-slate-400">
                Chronological multi-rule sequences grouped by flight session or 60s idle source-IP window.
              </p>
            </div>
            <button type="button" onClick={() => void loadCampaigns()} className="soc-btn-ghost px-3 py-1.5 text-[11px]">
              <RefreshCw size={12} /> Refresh
            </button>
          </div>
          {campaigns.length === 0 ? (
            <div className="soc-surface-muted p-10 text-center text-xs text-slate-400">
              No correlated attack campaigns found yet.
            </div>
          ) : (
            <div className="space-y-3">
              {campaigns.map((cmp) => (
                <div key={cmp.campaign_id} className="soc-surface-muted space-y-2.5 p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-bold text-sky-300">{cmp.campaign_id}</span>
                      <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${badgeForSeverity(cmp.highest_severity)}`}>
                        {cmp.highest_severity}
                      </span>
                      <span className="rounded border border-[#26344f] bg-[#060b16] px-2 py-0.5 font-mono text-[10px] text-slate-300">
                        {cmp.scope === "FLIGHT_SESSION" ? "Flight Session" : "Idle Attack Window"}
                      </span>
                      {cmp.is_multi_stage && (
                        <span className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-300">
                          Multi-Stage ({cmp.unique_rules.length} rules)
                        </span>
                      )}
                    </div>
                    <span className="font-mono text-[11px] text-slate-400">
                      {cmp.alert_count} alerts · {cmp.duration_s}s · Peak Risk {cmp.peak_risk_score.toFixed(1)}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                    {cmp.rule_sequence.map((rid, idx) => (
                      <React.Fragment key={`${cmp.campaign_id}-${idx}-${rid}`}>
                        {idx > 0 && <span className="text-slate-500">→</span>}
                        <button
                          type="button"
                          onClick={() => {
                            const match = combinedIncidents.find((i) => i.rule_id === rid);
                            if (match) openIncidentCanvas(match, "events");
                            else {
                              setExpr(`rule.id == ${rid}`);
                              setWorkspaceMode("queue");
                            }
                          }}
                          className="rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 font-semibold text-sky-300 hover:bg-sky-500/20"
                        >
                          {rid}
                        </button>
                      </React.Fragment>
                    ))}
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span>Sources:</span>
                      {cmp.source_ips.map((ip) => (
                        <button
                          key={ip}
                          type="button"
                          onClick={() => {
                            setExpr(`ip.src == ${ip}`);
                            setWorkspaceMode("queue");
                          }}
                          className="rounded border border-rose-500/35 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] text-rose-200 hover:bg-rose-500/20"
                        >
                          {ip}
                        </button>
                      ))}
                      {cmp.tactics.length > 0 && (
                        <span className="ml-1 text-slate-400">· {cmp.tactics.slice(0, 3).join(", ")}</span>
                      )}
                    </div>
                    <span className="font-mono text-[10px]">{fmtTime(cmp.first_seen)} → {fmtTime(cmp.last_seen)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Mode 3: Full-Width Packet Dissector */}
      {workspaceMode === "tshark" && (
        <div className="soc-surface space-y-3 p-4">
          <div>
            <h2 className="text-sm font-semibold text-white">Live MAVLink Packet Dissector (TShark + Wireshark Lua)</h2>
            <p className="text-[11px] text-slate-400">
              Filter live UDP packets or saved MAVProxy .tlog captures with Wireshark dissector fields.
            </p>
          </div>
          {renderTsharkWorkbench()}
        </div>
      )}
    </div>
  );
};
