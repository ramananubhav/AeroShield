import { formatIstTime } from "../utils/time";
import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Code2,
  Download,
  Filter,
  MinusCircle,
  PanelLeftClose,
  PanelLeftOpen,
  PlusCircle,
  RefreshCw,
  Table2,
  Terminal,
} from "lucide-react";
import type { InvestigationPivot, MAVEvent, SecurityAlert, TsharkCaptureResponse, TsharkPacketRow } from "../types/soc";

interface Props {
  alerts: SecurityAlert[];
  events: MAVEvent[];
  query: string;
  onQueryChange: (q: string) => void;
  onOpenInvestigation?: (pivot: InvestigationPivot) => void;
}

type StreamKind = "all" | "alerts" | "packets" | "tshark";

interface UnifiedDoc {
  uid: string;
  kind: "ALERT" | "PACKET";
  timestamp: number;
  rule_or_msg: string;
  severity: string;
  source_ip: string;
  source_port: number;
  source_host: string;
  sysid: number;
  compid: number;
  mode: string;
  summary: string;
  raw: Record<string, unknown>;
}

function matchesQuery(doc: UnifiedDoc, query: string): boolean {
  const q = query.trim();
  if (!q) return true;
  const tokens = q.split(/\s+/);
  const haystack = JSON.stringify(doc.raw).toLowerCase() + " " + doc.summary.toLowerCase();

  for (const rawTok of tokens) {
    const neg = rawTok.startsWith("-");
    const tok = neg ? rawTok.slice(1) : rawTok;
    if (!tok) continue;
    let hit = false;
    const colon = tok.indexOf(":");
    if (colon > 0) {
      const k = tok.slice(0, colon).toLowerCase();
      const v = tok.slice(colon + 1).toLowerCase();
      if (k === "ip" || k === "src") hit = doc.source_ip.toLowerCase().includes(v);
      else if (k === "rule") hit = doc.rule_or_msg.toLowerCase().includes(v) && doc.kind === "ALERT";
      else if (k === "sev" || k === "severity") hit = doc.severity.toLowerCase() === v;
      else if (k === "msg" || k === "proto" || k === "type") hit = doc.rule_or_msg.toLowerCase().includes(v);
      else if (k === "mode") hit = doc.mode.toLowerCase().includes(v);
      else if (k === "sysid") hit = String(doc.sysid) === v;
      else hit = haystack.includes(tok.toLowerCase());
    } else {
      hit = haystack.includes(tok.toLowerCase()) || doc.source_ip.toLowerCase().includes(tok.toLowerCase());
    }
    if (neg && hit) return false;
    if (!neg && !hit) return false;
  }
  return true;
}

export const ArkimeHuntingView: React.FC<Props> = ({ alerts, events, query, onQueryChange, onOpenInvestigation }) => {
  const [kind, setKind] = useState<StreamKind>("all");
  const [showFilters, setShowFilters] = useState<boolean>(true);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [docViewMode, setDocViewMode] = useState<"table" | "json">("table");
  const [tsharkRes, setTsharkRes] = useState<TsharkCaptureResponse | null>(null);
  const [tsharkLoading, setTsharkLoading] = useState<boolean>(false);
  const [pcapSource, setPcapSource] = useState<"live" | "tlog">("live");
  const [selectedPkt, setSelectedPkt] = useState<TsharkPacketRow | null>(null);

  const runArkimeTshark = useCallback(async (qStr: string, src: "live" | "tlog") => {
    setTsharkLoading(true);
    try {
      const params = new URLSearchParams({
        arkime_query: qStr,
        source: src,
        limit: "100",
      });
      const res = await fetch(`/api/ids/forensics/tshark?${params.toString()}`);
      if (res.ok) {
        const json = (await res.json()) as TsharkCaptureResponse;
        setTsharkRes(json);
        setSelectedPkt((prev) =>
          prev && json.packets?.some((p) => p.frame === prev.frame) ? prev : json.packets?.[0] || null
        );
      }
    } finally {
      setTsharkLoading(false);
    }
  }, []);

  useEffect(() => {
    if (kind === "tshark") {
      void runArkimeTshark(query, pcapSource);
    }
  }, [kind, query, pcapSource, runArkimeTshark]);

  const unifiedDocs = useMemo<UnifiedDoc[]>(() => {
    const out: UnifiedDoc[] = [];
    if (kind === "all" || kind === "alerts") {
      for (const a of alerts) {
        out.push({
          uid: `alert-${a.alert_id}`,
          kind: "ALERT",
          timestamp: a.timestamp,
          rule_or_msg: a.rule_id,
          severity: a.severity,
          source_ip: a.supporting_data?.source_ip || "127.0.0.1",
          source_port: Number(a.supporting_data?.source_port || 0),
          source_host: a.supporting_data?.source_host || "unknown",
          sysid: Number(a.supporting_data?.system_id || 1),
          compid: Number(a.supporting_data?.component_id || 1),
          mode: String(a.supporting_data?.flight_mode || "—"),
          summary: a.description,
          raw: a as unknown as Record<string, unknown>,
        });
      }
    }
    if (kind === "all" || kind === "packets") {
      for (const e of events) {
        out.push({
          uid: `pkt-${e.event_id}`,
          kind: "PACKET",
          timestamp: e.timestamp,
          rule_or_msg: e.message_type || e.event_type,
          severity: e.severity || "INFO",
          source_ip: e.source_ip || "127.0.0.1",
          source_port: Number(e.source_port || 0),
          source_host: e.source_host || "localhost",
          sysid: Number(e.system_id || 0),
          compid: Number(e.component_id || 0),
          mode: e.flight_mode || "—",
          summary: `${e.event_type} · system ${e.system_id}/${e.component_id}${e.position ? ` · (${e.position.lat.toFixed(4)}, ${e.position.lon.toFixed(4)})` : ""}`,
          raw: e as unknown as Record<string, unknown>,
        });
      }
    }
    out.sort((a, b) => b.timestamp - a.timestamp);
    return out;
  }, [alerts, events, kind]);

  const filtered = useMemo(() => unifiedDocs.filter((d) => matchesQuery(d, query)), [unifiedDocs, query]);

  const facets = useMemo(() => {
    const countMap = (fn: (d: UnifiedDoc) => string) => {
      const m: Record<string, number> = {};
      for (const d of filtered) {
        const key = fn(d) || "—";
        m[key] = (m[key] || 0) + 1;
      }
      return Object.entries(m).sort((a, b) => b[1] - a[1]).slice(0, 6);
    };
    return [
      { title: "Source IP Address", prefix: "ip:", items: countMap((d) => d.source_ip) },
      { title: "Rule or Message Type", prefix: "type:", items: countMap((d) => d.rule_or_msg) },
      { title: "Severity Level", prefix: "severity:", items: countMap((d) => d.severity) },
      { title: "Flight Mode", prefix: "mode:", items: countMap((d) => d.mode) },
    ];
  }, [filtered]);

  const appendFilter = (token: string) => {
    const cur = query.trim();
    if (cur.includes(token)) return;
    if (kind === "tshark") {
      onQueryChange(cur ? `${cur} && ${token}` : token);
    } else {
      onQueryChange(cur ? `${cur} ${token}` : token);
    }
  };

  return (
    <div className="space-y-5">
      {/* Calm Stream Selector & Drawer Toggle Bar */}
      <div className="soc-surface flex flex-wrap items-center justify-between gap-3 p-4">
        <div className="soc-pill-tabs">
          {(
            [
              ["all", "All Traffic"],
              ["alerts", "Security Alerts"],
              ["packets", "Drone Telemetry"],
              ["tshark", "TShark PCAP"],
            ] as [StreamKind, string][]
          ).map(([k, label]) => (
            <button
              key={k}
              onClick={() => setKind(k)}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                kind === k
                  ? k === "tshark"
                    ? "bg-emerald-500 text-slate-950"
                    : "bg-sky-500 text-slate-950"
                  : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs">
          <span className="font-mono text-sky-300">
            {kind === "tshark" ? `${tsharkRes?.packet_count ?? 0} frames matched` : `${filtered.length} records shown`}
          </span>
          <button
            onClick={() => setShowFilters((s) => !s)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-[#080f1e] px-3 py-1.5 font-medium text-slate-200 hover:border-sky-400"
          >
            {showFilters ? <PanelLeftClose size={14} /> : <PanelLeftOpen size={14} />}
            {showFilters ? "Hide Field Facets" : "Show Field Facets"}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {showFilters && (
          <aside className="soc-surface space-y-4 p-5 xl:col-span-3">
            <div className="flex items-center justify-between border-b border-slate-800/80 pb-2.5">
              <span className="flex items-center gap-1.5 text-xs font-semibold text-white">
                <Filter size={13} className="text-sky-400" /> {kind === "tshark" ? "Packet Facets" : "Quick Filters"}
              </span>
              {query && (
                <button onClick={() => onQueryChange("")} className="text-[11px] text-sky-400 hover:underline">
                  Clear
                </button>
              )}
            </div>

            {kind === "tshark" ? (
              <>
                <div className="flex gap-1 rounded-xl border border-slate-800 bg-[#080f1e] p-1 text-xs">
                  <button
                    onClick={() => setPcapSource("live")}
                    className={`flex-1 rounded-lg py-1.5 font-semibold transition ${
                      pcapSource === "live" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    Live Ring
                  </button>
                  <button
                    onClick={() => setPcapSource("tlog")}
                    className={`flex-1 rounded-lg py-1.5 font-semibold transition ${
                      pcapSource === "tlog" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    MAVProxy .tlog
                  </button>
                </div>
                {(["ip.src", "port.dst", "mavlink.msg", "mavlink.sysid", "protocols"] as const).map((field) => {
                  const items = tsharkRes?.spi_facets?.[field] || [];
                  if (items.length === 0) return null;
                  return (
                    <div key={field} className="soc-surface-muted p-3">
                      <div className="mb-2 font-mono text-[11px] font-semibold text-sky-300">{field}</div>
                      <div className="space-y-1.5">
                        {items.map((b) => (
                          <div key={b.value} className="group flex items-center justify-between gap-1 text-xs">
                            <button
                              onClick={() => appendFilter(`${field} == ${b.value}`)}
                              className="truncate font-mono text-[11px] text-slate-300 hover:text-emerald-300"
                            >
                              {b.value}
                            </button>
                            <div className="flex items-center gap-1">
                              <span className="font-mono text-[10px] text-slate-500">{b.count}</span>
                              <button
                                onClick={() => appendFilter(`${field} == ${b.value}`)}
                                title="Include (==)"
                                className="text-slate-600 opacity-0 hover:text-emerald-400 group-hover:opacity-100"
                              >
                                <PlusCircle size={12} />
                              </button>
                              <button
                                onClick={() => appendFilter(`${field} != ${b.value}`)}
                                title="Exclude (!=)"
                                className="text-slate-600 opacity-0 hover:text-rose-400 group-hover:opacity-100"
                              >
                                <MinusCircle size={12} />
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </>
            ) : (
              facets.map((f) => (
                <div key={f.title} className="soc-surface-muted p-3.5">
                  <div className="mb-2 text-xs font-semibold text-slate-300">{f.title}</div>
                  {f.items.length === 0 ? (
                    <div className="text-[11px] text-slate-500">No values recorded yet</div>
                  ) : (
                    <div className="space-y-1.5">
                      {f.items.map(([val, cnt]) => (
                        <div key={val} className="group flex items-center justify-between gap-1 text-xs">
                          <button
                            onClick={() => appendFilter(`${f.prefix}${val}`)}
                            className="truncate font-mono text-[11px] text-slate-300 hover:text-sky-300"
                            title={`Show only ${val}`}
                          >
                            {val}
                          </button>
                          <div className="flex items-center gap-1">
                            <span className="font-mono text-[10px] text-slate-500">{cnt}</span>
                            <button
                              onClick={() => appendFilter(`${f.prefix}${val}`)}
                              title="Include in filter"
                              className="text-slate-600 opacity-0 hover:text-emerald-400 group-hover:opacity-100"
                            >
                              <PlusCircle size={12} />
                            </button>
                            <button
                              onClick={() => appendFilter(`-${f.prefix}${val}`)}
                              title="Hide this value"
                              className="text-slate-600 opacity-0 hover:text-rose-400 group-hover:opacity-100"
                            >
                              <MinusCircle size={12} />
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))
            )}
          </aside>
        )}

        <div className={`soc-surface p-6 ${showFilters ? "xl:col-span-9" : "xl:col-span-12"}`}>
          {kind === "tshark" ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="flex items-center gap-2 text-base font-semibold text-white">
                    <Terminal size={16} className="text-emerald-400" />
                    TShark MAVLink Packet &amp; Session Filter ({tsharkRes?.packet_count ?? 0} frames · {tsharkRes?.sessions?.length ?? 0} sessions)
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Use packet filter syntax in the search bar above:{" "}
                    <span className="font-mono text-slate-300">ip.src == 10.13.0.4 && mavlink.msg == [SET_MODE, COMMAND_LONG]</span>
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <a
                    href={`/api/ids/forensics/pcap?source=${pcapSource}`}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/20"
                  >
                    <Download size={13} /> .pcap
                  </a>
                  <button
                    onClick={() => void runArkimeTshark(query, pcapSource)}
                    disabled={tsharkLoading}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-sky-400"
                  >
                    <RefreshCw size={13} /> {tsharkLoading ? "Filtering..." : "Run TShark"}
                  </button>
                </div>
              </div>

              {tsharkRes?.compiled_tshark_filter && (
                <div className="rounded-xl border border-slate-800 bg-[#060b16] px-4 py-2 font-mono text-[11px] text-sky-300">
                  Compiled tshark -Y: <span className="text-emerald-300">{tsharkRes.compiled_tshark_filter}</span>
                </div>
              )}
              {tsharkRes?.filter_error && (
                <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-2.5 font-mono text-xs text-rose-200">
                  {tsharkRes.filter_error}
                </div>
              )}

              {(tsharkRes?.sessions || []).length > 0 && (
                <div className="overflow-x-auto rounded-xl border border-slate-800 bg-[#080f1e]">
                  <table className="w-full text-left font-mono text-xs">
                    <thead className="bg-[#0b1325] text-[11px] font-semibold text-slate-300">
                      <tr>
                        <th className="px-3 py-2.5">Session Flow</th>
                        <th className="px-3 py-2.5">Proto</th>
                        <th className="px-3 py-2.5">Packets</th>
                        <th className="px-3 py-2.5">Bytes</th>
                        <th className="px-3 py-2.5">SysIDs</th>
                        <th className="px-3 py-2.5">MAVLink Messages</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {(tsharkRes?.sessions || []).slice(0, 6).map((s) => (
                        <tr key={s.session_id} className="hover:bg-sky-500/5">
                          <td className="px-3 py-2 text-sky-300">{s.session_id}</td>
                          <td className="px-3 py-2 text-slate-300">{s.protocol}</td>
                          <td className="px-3 py-2 text-white">{s.packets}</td>
                          <td className="px-3 py-2 text-slate-300">{s.bytes}</td>
                          <td className="px-3 py-2 text-amber-300">{s.sysids.join(", ")}</td>
                          <td className="px-3 py-2 text-emerald-300">{s.msg_names.slice(0, 5).join(", ")}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                <div className="max-h-[460px] overflow-auto rounded-xl border border-slate-800 bg-[#080f1e] lg:col-span-7">
                  <table className="w-full text-left font-mono text-xs">
                    <thead className="sticky top-0 bg-[#0b1325] text-[11px] font-semibold text-slate-300">
                      <tr>
                        <th className="px-3 py-2.5">No.</th>
                        <th className="px-3 py-2.5">Time</th>
                        <th className="px-3 py-2.5">Source → Dest</th>
                        <th className="px-3 py-2.5">Msg (ID)</th>
                        <th className="px-3 py-2.5">Sys:Comp</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {(tsharkRes?.packets || []).map((p) => (
                        <tr
                          key={`${p.frame}-${p.timestamp}`}
                          onClick={() => setSelectedPkt(p)}
                          className={`cursor-pointer transition ${
                            selectedPkt?.frame === p.frame ? "bg-emerald-500/15 text-white" : "text-slate-300 hover:bg-sky-500/10"
                          }`}
                        >
                          <td className="px-3 py-2">{p.frame}</td>
                          <td className="px-3 py-2">{formatIstTime(p.timestamp)}</td>
                          <td className="px-3 py-2">{p.src_ip}:{p.src_port} → :{p.dst_port}</td>
                          <td className="px-3 py-2 font-semibold text-emerald-300">{p.msg_name} ({p.msg_id ?? "—"})</td>
                          <td className="px-3 py-2">{p.sysid}:{p.compid}</td>
                        </tr>
                      ))}
                      {(tsharkRes?.packets || []).length === 0 && (
                        <tr>
                          <td colSpan={5} className="px-4 py-12 text-center font-sans text-xs text-slate-400">
                            No TShark frames matched filter &ldquo;{query}&rdquo;.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
                <div className="max-h-[460px] overflow-auto rounded-xl border border-slate-800 bg-[#060b16] p-4 lg:col-span-5">
                  {selectedPkt ? (
                    <pre className="whitespace-pre-wrap font-mono text-[10px] leading-relaxed text-emerald-200">
                      {selectedPkt.tree_text || JSON.stringify(selectedPkt.fields, null, 2)}
                    </pre>
                  ) : (
                    <div className="py-16 text-center text-xs text-slate-500">Select a packet frame to inspect its Wireshark tree.</div>
                  )}
                </div>
              </div>
            </div>
          ) : (
            <>
              <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold text-white">
                    Live Traffic &amp; Alert Explorer ({filtered.length} matching records)
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Click any row to inspect details. Examples:{" "}
                    <span className="font-mono text-slate-300">ip:10.13.0.4</span>,{" "}
                    <span className="font-mono text-slate-300">severity:CRITICAL</span>, or{" "}
                    <span className="font-mono text-slate-300">-type:HEARTBEAT</span>.
                  </p>
                </div>
                {query && (
                  <button
                    onClick={() => onQueryChange("")}
                    className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-300 hover:border-sky-400"
                  >
                    Reset Filter
                  </button>
                )}
              </div>

              <div className="max-h-[680px] overflow-auto rounded-xl border border-slate-800/80 bg-[#080f1e]">
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 bg-[#0b1325] text-[11px] font-semibold text-slate-400">
                    <tr>
                      <th className="w-8 px-3 py-3" />
                      <th className="px-3 py-3">Time</th>
                      <th className="px-3 py-3">Type</th>
                      <th className="px-3 py-3">Sender IP &amp; Port</th>
                      <th className="px-3 py-3">Rule / Message</th>
                      <th className="px-3 py-3">Severity</th>
                      <th className="px-3 py-3">What Happened</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono text-xs">
                    {filtered.slice(0, 120).map((doc) => {
                      const isOpen = expandedId === doc.uid;
                      return (
                        <React.Fragment key={doc.uid}>
                          <tr
                            onClick={() => setExpandedId(isOpen ? null : doc.uid)}
                            className={`cursor-pointer transition hover:bg-sky-500/10 ${isOpen ? "bg-sky-500/10" : ""}`}
                          >
                            <td className="px-3 py-2.5 text-slate-400">
                              {isOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                            </td>
                            <td className="whitespace-nowrap px-3 py-2.5 text-slate-400">
                              {formatIstTime(doc.timestamp)}
                            </td>
                            <td className="px-3 py-2.5">
                              <span
                                className={`rounded-md px-2 py-0.5 text-[10px] font-semibold ${
                                  doc.kind === "ALERT"
                                    ? "bg-rose-500/20 text-rose-300"
                                    : "bg-slate-800 text-sky-300"
                                }`}
                              >
                                {doc.kind === "ALERT" ? "Alert" : "Telemetry"}
                              </span>
                            </td>
                            <td className="whitespace-nowrap px-3 py-2.5 text-slate-200">
                              {doc.source_ip}
                              {doc.source_port ? `:${doc.source_port}` : ""}
                            </td>
                            <td className="px-3 py-2.5 font-semibold text-white">{doc.rule_or_msg}</td>
                            <td className="px-3 py-2.5">
                              <span
                                className={
                                  doc.severity === "CRITICAL"
                                    ? "text-rose-400"
                                    : doc.severity === "HIGH"
                                    ? "text-orange-300"
                                    : doc.severity === "MEDIUM"
                                    ? "text-amber-300"
                                    : "text-slate-400"
                                }
                              >
                                {doc.severity}
                              </span>
                            </td>
                            <td className="max-w-md truncate px-3 py-2.5 font-sans text-slate-300">{doc.summary}</td>
                          </tr>
                          {isOpen && (
                            <tr>
                              <td colSpan={7} className="bg-[#060b16] px-5 py-4">
                                <div className="mb-3 flex items-center justify-between">
                                  <div className="flex flex-wrap items-center gap-2 font-sans text-xs font-semibold text-sky-300">
                                    <span>Packet &amp; Alert Details</span>
                                    <button
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        appendFilter(`ip:${doc.source_ip}`);
                                      }}
                                      className="rounded-lg border border-slate-700 px-2.5 py-0.5 font-mono text-[10px] text-slate-300 hover:border-sky-400"
                                    >
                                      Filter by {doc.source_ip}
                                    </button>
                                    {doc.kind === "ALERT" && onOpenInvestigation && (
                                      <button
                                        type="button"
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          onOpenInvestigation({
                                            ruleId: doc.rule_or_msg,
                                            alertId: String(doc.raw.alert_id || ""),
                                            srcIp: doc.source_ip,
                                            tab: "events",
                                            originLabel: "Traffic Search",
                                          });
                                        }}
                                        className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-sky-200 hover:bg-sky-500/25"
                                      >
                                        Investigate {doc.rule_or_msg} Chain →
                                      </button>
                                    )}
                                  </div>
                                  <div className="flex rounded-lg border border-slate-700 bg-slate-900 p-0.5 font-sans text-[11px]">
                                    <button
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setDocViewMode("table");
                                      }}
                                      className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 ${
                                        docViewMode === "table" ? "bg-sky-500 text-slate-950 font-semibold" : "text-slate-400"
                                      }`}
                                    >
                                      <Table2 size={11} /> Readable
                                    </button>
                                    <button
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setDocViewMode("json");
                                      }}
                                      className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 ${
                                        docViewMode === "json" ? "bg-sky-500 text-slate-950 font-semibold" : "text-slate-400"
                                      }`}
                                    >
                                      <Code2 size={11} /> Raw JSON
                                    </button>
                                  </div>
                                </div>
                                {docViewMode === "json" ? (
                                  <pre className="max-h-60 overflow-auto rounded-xl border border-slate-800 bg-[#080f1e] p-3 text-[11px] text-emerald-300">
                                    {JSON.stringify(doc.raw, null, 2)}
                                  </pre>
                                ) : (
                                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                                    {Object.entries(doc.raw).map(([k, v]) => (
                                      <div key={k} className="flex gap-2 rounded-lg border border-slate-800/70 bg-[#080f1e] px-3 py-1.5 text-[11px]">
                                        <span className="w-36 shrink-0 font-bold text-slate-400">{k}</span>
                                        <span className="break-all text-slate-200">
                                          {typeof v === "object" && v !== null ? JSON.stringify(v) : String(v)}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })}
                    {filtered.length === 0 && (
                      <tr>
                        <td colSpan={7} className="px-4 py-12 text-center font-sans text-xs text-slate-400">
                          Nothing matched your search &ldquo;{query}&rdquo;.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
