import { formatIstTime, formatIstTimeFromMs } from "./utils/time";
import React, { Suspense, lazy, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Compass,
  ExternalLink,
  FileCode2,
  Fingerprint,
  Monitor,
  Moon,
  Pause,
  Play,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  Terminal,
  type LucideIcon,
} from "lucide-react";
import { ActiveIncidentsView } from "./components/ActiveIncidentsView";
import { ArkimeHuntingView } from "./components/ArkimeHuntingView";
import { DigitalForensicsView } from "./components/DigitalForensicsView";
import { FlightLifecycleView } from "./components/FlightLifecycleView";
import { LiveDvdSitesView } from "./components/LiveDvdSitesView";
import { RealtimeLogsView } from "./components/RealtimeLogsView";
import { ReplayBenchmarkView } from "./components/ReplayBenchmarkView";
import { RulesMissionView } from "./components/RulesMissionView";
import { SiemOverviewView } from "./components/SiemOverviewView";
import { SystemConfigView } from "./components/SystemConfigView";
import { VulnerabilityAssessmentView } from "./components/VulnerabilityAssessmentView";
import { useRealtimeIds } from "./hooks/useRealtimeIds";
import { apiFetch } from "./utils/api";
import type { InvestigationPivot } from "./types/soc";

const MavproxyPlotterView = lazy(() =>
  import("./components/MavproxyPlotterView").then((m) => ({ default: m.MavproxyPlotterView }))
);

type TabId =
  | "overview"
  | "assessment"
  | "forensics"
  | "system_config"
  | "flight_lifecycle"
  | "realtime_logs"
  | "mavproxy"
  | "dvd_live"
  | "discover"
  | "incidents"
  | "sources"
  | "rules_mission"
  | "replay_bench"
  | "attacks"
  | "ports";

interface NavSubTab {
  id: TabId;
  label: string;
  badge?: string | number;
}

interface NavItem {
  id: TabId;
  label: string;
  icon: LucideIcon;
  badge?: string | number;
  members?: TabId[];
  subTabs?: NavSubTab[];
}

const TAB_TITLES: Record<TabId, string> = {
  overview: "Security Overview",
  assessment: "Vulnerability Assessment",
  forensics: "Digital Forensics",
  system_config: "System Configuration",
  flight_lifecycle: "Flight Lifecycle",
  realtime_logs: "Live Monitoring & Logs",
  mavproxy: "Flight Sensor Plots",
  dvd_live: "Drone Simulator (8000)",
  discover: "Live Traffic Search",
  incidents: "Incident Investigation",
  sources: "Network Sources",
  rules_mission: "Threat Detection",
  replay_bench: "Replay & Benchmark",
  attacks: "Attack Simulator",
  ports: "Services & Controls",
};

export default function App() {
  const { data, mode, paused, setPaused, error, history, lastFrameAt, refreshNow } = useRealtimeIds();
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [railCollapsed, setRailCollapsed] = useState<boolean>(() =>
    typeof window !== "undefined" ? window.innerWidth < 1024 : false
  );
  const [actionsMenuOpen, setActionsMenuOpen] = useState<boolean>(false);
  const actionsMenuRef = useRef<HTMLDivElement | null>(null);
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    if (typeof window === "undefined") return "dark";
    return window.localStorage.getItem("aeroshield-theme") === "light" ? "light" : "dark";
  });

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.classList.toggle("theme-light", theme === "light");
    }
    if (typeof window !== "undefined") {
      window.localStorage.setItem("aeroshield-theme", theme);
    }
  }, [theme]);

  // Tab sub-pan states so dense panels spread cleanly across dedicated canvases
  const [sourceFilterMode, setSourceFilterMode] = useState<"all" | "flagged">("all");
  const [attackFilterMode, setAttackFilterMode] = useState<"all" | "detected" | "ready">("all");
  const [expandedAttackId, setExpandedAttackId] = useState<string | null>(null);
  const [portsPane, setPortsPane] = useState<"services" | "controls">("services");

  useEffect(() => {
    const onResize = () => {
      if (window.innerWidth < 1024) {
        setRailCollapsed(true);
      }
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (actionsMenuRef.current && !actionsMenuRef.current.contains(e.target as Node)) {
        setActionsMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const [searchQuery, setSearchQuery] = useState<string>("");
  const [statusFilter, setStatusFilter] = useState<string>("ALL");
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [investigationPivot, setInvestigationPivot] = useState<InvestigationPivot | null>(null);
  const [busyAction, setBusyAction] = useState<string>("");
  const [banner, setBanner] = useState<string | null>(null);
  const [dvdSyncNonce, setDvdSyncNonce] = useState<number>(0);

  const summary = data?.summary ?? null;
  const telemetry = data?.telemetry ?? null;
  const events = data?.events ?? [];
  const alerts = useMemo(() => (data?.alerts ?? []).slice().reverse(), [data?.alerts]);
  const incidents = data?.incidents ?? [];
  const sources = data?.sources ?? [];
  const attacks = data?.attacks ?? [];
  const dvdPorts = data?.dvd_ports?.ports ?? [];
  const telemetryLogs = data?.telemetry_logs ?? [];
  const captureStatus = data?.capture || data?.status?.capture;

  // Show only port 8000 for HTTP web UI in service listing
  const displayPorts = useMemo(
    () => dvdPorts.filter((p) => p.proto !== "HTTP" || p.port === 8000),
    [dvdPorts]
  );

  const attackerIps = useMemo(() => sources.filter((s) => s.alert_count > 0), [sources]);
  const detectedCount = useMemo(() => attacks.filter((a) => a.detected).length, [attacks]);
  const onlinePortsCount = useMemo(() => displayPorts.filter((p) => p.reachable).length, [displayPorts]);
  const openIncidentsCount = summary?.incident_status?.OPEN ?? 0;

  const visibleSources = useMemo(
    () => (sourceFilterMode === "flagged" ? attackerIps : sources),
    [sourceFilterMode, attackerIps, sources]
  );

  const visibleAttacks = useMemo(() => {
    if (attackFilterMode === "detected") return attacks.filter((a) => a.detected);
    if (attackFilterMode === "ready") return attacks.filter((a) => !a.detected);
    return attacks;
  }, [attackFilterMode, attacks]);

  const activeRulesCount = (data?.rules || []).filter((r) => r.active).length;

  const navGroups: { title: string; items: NavItem[] }[] = [
    {
      title: "COMMAND",
      items: [
        { id: "overview", label: "Overview", icon: Activity },
        {
          id: "flight_lifecycle",
          label: "Flight Ops",
          icon: Compass,
          badge: data?.flight?.session_active ? "LIVE" : "IDLE",
          members: ["flight_lifecycle", "mavproxy"],
          subTabs: [
            { id: "flight_lifecycle", label: "Lifecycle & Reports" },
            { id: "mavproxy", label: "Sensor Plots" },
          ],
        },
        { id: "dvd_live", label: "Simulator (8000)", icon: Monitor },
      ],
    },
    {
      title: "SECURITY",
      items: [
        {
          id: "incidents",
          label: "Threats & Incidents",
          icon: AlertTriangle,
          badge: openIncidentsCount || activeRulesCount || undefined,
          members: ["incidents", "rules_mission"],
          subTabs: [
            { id: "incidents", label: "Incidents", badge: openIncidentsCount || undefined },
            { id: "rules_mission", label: "Threat Rules", badge: `${activeRulesCount}/14` },
          ],
        },
        { id: "assessment", label: "Vulnerabilities", icon: ShieldAlert },
        { id: "forensics", label: "Forensics", icon: Fingerprint },
      ],
    },
    {
      title: "TRAFFIC & LAB",
      items: [
        {
          id: "realtime_logs",
          label: "Logs & Traffic",
          icon: Terminal,
          badge: attackerIps.length || undefined,
          members: ["realtime_logs", "discover", "sources"],
          subTabs: [
            { id: "realtime_logs", label: "Live Logs", badge: telemetryLogs.length || undefined },
            { id: "discover", label: "Traffic Search", badge: alerts.length + events.length || undefined },
            { id: "sources", label: "Network Sources", badge: attackerIps.length || undefined },
          ],
        },
        {
          id: "attacks",
          label: "Lab & System",
          icon: Settings,
          badge: `${detectedCount}/${attacks.length || 14}`,
          members: ["attacks", "replay_bench", "ports", "system_config"],
          subTabs: [
            { id: "attacks", label: "Attack Simulator", badge: `${detectedCount}/${attacks.length || 14}` },
            { id: "replay_bench", label: "Evaluation & Replay" },
            { id: "ports", label: "Services & Controls", badge: `${onlinePortsCount}/${displayPorts.length || 11}` },
            { id: "system_config", label: "System Config" },
          ],
        },
      ],
    },
  ];

  const activeNavItem = navGroups
    .flatMap((g) => g.items)
    .find((item) => item.id === activeTab || (item.members || []).includes(activeTab));

  const postAction = async (label: string, url: string, body?: unknown) => {
    setBusyAction(label);
    try {
      const opts: RequestInit = { method: "POST" };
      if (body !== undefined) {
        opts.headers = { "Content-Type": "application/json" };
        opts.body = JSON.stringify(body);
      }
      const res = await apiFetch(url, opts);
      const rawText = await res.text();
      let json: Record<string, unknown> = {};
      try {
        json = JSON.parse(rawText) as Record<string, unknown>;
      } catch {
        json = { detail: rawText.slice(0, 180) };
      }
      if (!res.ok || json.status === "error") {
        const errMsg = String(json.detail || json.message || `HTTP ${res.status}`);
        setBanner(`${label} error: ${errMsg}`);
      } else if (typeof json.message === "string" && json.message) {
        setBanner(`${label}: ${json.message}`);
      } else if (json.attack_id) {
        const alertsHit = Number(json.alerts_triggered || 0);
        const ips = Array.isArray(json.detected_source_ips) ? json.detected_source_ips.join(", ") : "";
        setBanner(
          `${label}: ${json.name || json.attack_id} — ${alertsHit} alert${alertsHit === 1 ? "" : "s"}${
            ips ? ` from ${ips}` : ""
          }`
        );
      } else {
        setBanner(`${label}: ${String(json.status || "Done")}`);
      }
      if (url.includes("/api/ids/dvd/stage/")) {
        setDvdSyncNonce((n) => n + 1);
      }
      await refreshNow();
    } catch (err) {
      setBanner(`${label} could not finish: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusyAction("");
    }
  };

  const applySearchAndOpenDiscover = (q: string) => {
    setSearchQuery(q);
    setActiveTab("discover");
  };

  const openInvestigation = (pivot: InvestigationPivot) => {
    setInvestigationPivot(pivot);
    setActiveTab("incidents");
  };

  const fmtTime = (ts?: number | null) => formatIstTime(ts);

  return (
    <div className="flex h-screen w-full overflow-hidden bg-[#0a0f1c] text-slate-100">
      {/* Left Navigation Rail (Splunk-clean faceted navigation) */}
      <aside
        className={`flex h-full shrink-0 flex-col border-r border-[#1f2a40] bg-[#0d1524] transition-all duration-200 ${
          railCollapsed ? "w-16" : "w-64"
        }`}
      >
        <div
          className={`flex border-b border-[#1f2a40] ${
            railCollapsed
              ? "flex-col items-center justify-center gap-1.5 py-2.5 px-1"
              : "h-16 items-center justify-between px-3.5"
          }`}
        >
          <div className="flex items-center gap-3 overflow-hidden">
            <div
              className={`grid shrink-0 place-items-center rounded-lg bg-[#0070ba] text-white shadow-sm ${
                railCollapsed ? "h-8 w-8" : "h-8 w-8"
              }`}
              title="AERO-SHIELD"
            >
              <Shield size={17} strokeWidth={2.5} />
            </div>
            {!railCollapsed && (
              <div className="truncate">
                <div className="text-xs font-bold tracking-wider text-white">AERO-SHIELD</div>
                <div className="text-[11px] font-medium text-sky-400">Drone Security Console</div>
              </div>
            )}
          </div>
          <button
            onClick={() => setRailCollapsed((c) => !c)}
            className={`grid place-items-center rounded-lg text-slate-400 transition hover:bg-slate-800 hover:text-slate-200 ${
              railCollapsed ? "h-7 w-7" : "p-1.5"
            }`}
            title={railCollapsed ? "Expand menu" : "Collapse menu"}
            aria-label={railCollapsed ? "Expand menu" : "Collapse menu"}
          >
            {railCollapsed ? <ChevronRight size={15} /> : <ChevronLeft size={15} />}
          </button>
        </div>

        <nav className={`flex-1 overflow-y-auto ${railCollapsed ? "space-y-3 px-2 py-3" : "space-y-6 px-2.5 py-5"}`}>
          {navGroups.map((grp, grpIdx) => (
            <div
              key={grp.title}
              className={railCollapsed && grpIdx > 0 ? "border-t border-[#1f2a40] pt-3" : ""}
            >
              {!railCollapsed && (
                <div className="mb-2 px-3 text-[10px] font-semibold tracking-widest text-slate-500">{grp.title}</div>
              )}
              <div className={railCollapsed ? "flex flex-col items-center gap-1.5" : "space-y-1"}>
                {grp.items.map((item) => {
                  const Icon = item.icon;
                  const active = activeTab === item.id || Boolean(item.members?.includes(activeTab));
                  return (
                    <button
                      key={item.id}
                      onClick={() => setActiveTab(item.id)}
                      title={item.label}
                      aria-label={item.label}
                      className={
                        railCollapsed
                          ? `relative grid h-10 w-10 shrink-0 place-items-center rounded-lg transition ${
                              active
                                ? "bg-[#0070ba]/20 text-sky-300 ring-1 ring-[#009cde]/45"
                                : "text-slate-400 hover:bg-[#152035] hover:text-slate-100"
                            }`
                          : `flex w-full items-center justify-between rounded-lg px-3 py-2 text-xs font-medium transition ${
                              active
                                ? "border-l-2 border-[#009cde] bg-[#0070ba]/15 text-sky-200"
                                : "border-l-2 border-transparent text-slate-400 hover:bg-[#152035] hover:text-slate-100"
                            }`
                      }
                    >
                      {railCollapsed ? (
                        <Icon size={18} strokeWidth={2} className="block shrink-0" />
                      ) : (
                        <>
                          <span className="flex items-center gap-2.5 truncate">
                            <Icon size={16} className="shrink-0" />
                            <span className="truncate">{item.label}</span>
                          </span>
                          {item.badge !== undefined && (
                            <span className="rounded-md bg-slate-800/90 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                              {item.badge}
                            </span>
                          )}
                        </>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        {railCollapsed ? (
          <div
            className="flex flex-col items-center justify-center border-t border-[#1f2a40] py-3"
            title={mode === "WS_LIVE" ? "Live stream connected" : mode === "PAUSED" ? "Stream paused" : "Updating"}
          >
            <span
              className={`h-2.5 w-2.5 rounded-full ${
                mode === "WS_LIVE" ? "bg-emerald-400" : "bg-amber-400"
              }`}
            />
          </div>
        ) : (
          <div className="m-3 space-y-2 rounded-xl border border-slate-800/75 bg-[#060b16] p-3 text-[11px]">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Connection</span>
              <span className={mode === "WS_LIVE" ? "font-semibold text-emerald-400" : "font-semibold text-amber-300"}>
                {mode === "WS_LIVE" ? "● Live" : mode === "PAUSED" ? "Paused" : "Updating"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Flight Session</span>
              <span className={data?.flight?.session_active ? "font-mono font-semibold text-emerald-300" : "font-mono text-slate-400"}>
                {data?.flight?.session_active ? "ACTIVE" : "NOT ACTIVE"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Flight Mode</span>
              <span className="font-mono text-sky-300">
                {telemetry?.flight_mode || "Waiting"} · {telemetry?.armed ? "Armed" : "Safe"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Sensor Stream</span>
              <span className="font-mono text-slate-200">{data?.mavproxy?.status?.message_rate_hz ?? 0} Hz</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">TShark IDS</span>
              <span className={captureStatus?.is_running ? "font-mono text-emerald-300" : "font-mono text-slate-500"}>
                {captureStatus?.is_running ? `${captureStatus.dissect_rate_pps} pps` : "Stopped"}
              </span>
            </div>
          </div>
        )}
      </aside>

      {/* Main Workspace */}
      <div className="flex min-w-0 flex-1 flex-col overflow-x-hidden">
        <header className="sticky top-0 z-20 flex h-16 shrink-0 items-center justify-between gap-4 border-b border-[#1f2a40] bg-[#0d1524]/95 px-4 backdrop-blur sm:px-6">
          <div className="flex min-w-0 flex-1 items-center gap-4">
            <h1 className="hidden shrink-0 text-sm font-semibold tracking-tight text-white md:block">
              {TAB_TITLES[activeTab]}
            </h1>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (activeTab === "incidents") {
                  setInvestigationPivot({ query: searchQuery, originLabel: "Header Search" });
                } else {
                  setActiveTab("discover");
                }
              }}
              className="flex min-w-[160px] max-w-xl flex-1 items-center gap-2.5 rounded-full border border-slate-800 bg-[#060b16] px-4 py-1.5 transition focus-within:border-sky-400"
            >
              <Search size={14} className="shrink-0 text-slate-400" />
              <input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search alerts or packet filter (e.g. ip.src == 10.13.0.4)"
                className="w-full bg-transparent text-xs text-slate-100 placeholder-slate-500 focus:outline-none"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery("")}
                  className="text-[11px] text-slate-400 hover:text-slate-200"
                >
                  Clear
                </button>
              )}
            </form>
          </div>

          <div className="flex shrink-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
              title={theme === "dark" ? "Switch to Light Mode (PayPal style)" : "Switch to Dark Mode (SOC style)"}
              aria-label={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
              className="inline-flex items-center gap-1.5 rounded-full border border-[#26344f] bg-[#0d1526] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-[#009cde]"
            >
              {theme === "dark" ? <Sun size={13} className="text-amber-300" /> : <Moon size={13} className="text-[#0070ba]" />}
              <span>{theme === "dark" ? "Light" : "Dark"}</span>
            </button>

            <button
              onClick={() => setPaused((p) => !p)}
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-semibold transition ${
                paused
                  ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                  : "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
              }`}
            >
              {paused ? <Play size={12} /> : <Pause size={12} />}
              {paused ? "Paused" : "Live"}
            </button>

            {/* Consolidated Actions Popover Menu to keep Header Uncrowded */}
            <div ref={actionsMenuRef} className="relative">
              <button
                type="button"
                onClick={() => setActionsMenuOpen((o) => !o)}
                className="inline-flex items-center gap-1.5 rounded-full border border-slate-700/80 bg-[#0d1526] px-3.5 py-1.5 text-xs font-medium text-slate-200 hover:border-sky-400"
              >
                Lab Controls <ChevronDown size={13} />
              </button>
              {actionsMenuOpen && (
                <div className="absolute right-0 mt-2 w-60 space-y-1 rounded-xl border border-slate-700/80 bg-[#0d1526] p-2 shadow-2xl">
                  <div className="px-2.5 py-1 text-[10px] font-medium text-slate-400">
                    Updated {lastFrameAt ? formatIstTimeFromMs(lastFrameAt) : "—"}
                  </div>
                  <button
                    disabled={!!busyAction}
                    onClick={() => {
                      setActionsMenuOpen(false);
                      void postAction("Start TShark Wire Capture", "/api/ids/capture/start");
                    }}
                    className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs text-slate-200 hover:bg-slate-800/70 disabled:opacity-50"
                  >
                    <Terminal size={13} className="text-emerald-400" /> Restart TShark Wire IDS
                  </button>
                  <button
                    disabled={!!busyAction}
                    onClick={() => {
                      setActionsMenuOpen(false);
                      void postAction("Connect Drone Feed", "/api/ids/dvd/wire");
                    }}
                    className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs text-slate-200 hover:bg-slate-800/70 disabled:opacity-50"
                  >
                    <Radio size={13} className="text-sky-400" /> Connect Drone Feed
                  </button>
                  <button
                    disabled={!!busyAction}
                    onClick={() => {
                      setActionsMenuOpen(false);
                      void postAction("Launch QGroundControl", "/api/ids/dvd/qgc");
                    }}
                    className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs text-slate-200 hover:bg-slate-800/70 disabled:opacity-50"
                  >
                    <ExternalLink size={13} className="text-emerald-400" /> Launch QGroundControl
                  </button>
                  <button
                    onClick={() => {
                      setActionsMenuOpen(false);
                      void refreshNow();
                    }}
                    className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs text-slate-200 hover:bg-slate-800/70"
                  >
                    <RefreshCw size={13} className="text-slate-400" /> Refresh Data
                  </button>
                  <button
                    onClick={() => {
                      setActionsMenuOpen(false);
                      setActiveTab("dvd_live");
                    }}
                    className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs text-slate-200 hover:bg-slate-800/70"
                  >
                    <Monitor size={13} className="text-sky-400" /> Open Simulator (8000)
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main
          className={`flex min-h-0 min-w-0 flex-1 flex-col overflow-y-auto overflow-x-hidden ${
            activeTab === "dvd_live" ? "p-2 sm:p-3" : "space-y-4 p-4 sm:p-5"
          }`}
        >
          {(banner || error) && (
            <div
              className={`flex items-center justify-between rounded-xl border px-4 py-2.5 text-xs ${
                error
                  ? "border-rose-500/40 bg-rose-950/30 text-rose-200"
                  : "border-sky-500/35 bg-sky-950/30 text-sky-200"
              }`}
            >
              <span className="truncate font-mono">{error || banner}</span>
              <button onClick={() => setBanner(null)} className="ml-4 rounded-lg border border-slate-600 px-2.5 py-0.5 text-[11px]">
                Dismiss
              </button>
            </div>
          )}

          {activeNavItem?.subTabs && activeTab !== "dvd_live" && (
            <div className="soc-pill-tabs w-fit">
              {activeNavItem.subTabs.map((st) => {
                const isSubActive = activeTab === st.id;
                return (
                  <button
                    key={st.id}
                    type="button"
                    onClick={() => setActiveTab(st.id)}
                    className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                      isSubActive
                        ? "bg-[#0070ba] text-white"
                        : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-100"
                    }`}
                  >
                    <span>{st.label}</span>
                    {st.badge !== undefined && (
                      <span
                        className={`inline-block min-w-[1.6rem] rounded px-1.5 py-0.5 text-center font-mono text-[10px] tabular-nums ${
                          isSubActive ? "bg-white/20 text-white" : "bg-slate-800/80 text-slate-300"
                        }`}
                      >
                        {st.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          )}

          {activeTab === "overview" && (
            <SiemOverviewView
              summary={summary}
              status={data?.status}
              capture={captureStatus}
              mission={data?.mission}
              telemetry={telemetry}
              flight={data?.flight}
              events={events}
              alerts={alerts}
              incidents={incidents}
              sources={sources}
              attacks={attacks}
              telemetryLogs={telemetryLogs}
              history={history}
              onAcknowledge={(id) => void postAction(`Acknowledged alert`, `/api/ids/acknowledge/${id}`)}
              onFilterQuery={applySearchAndOpenDiscover}
              onOpenInvestigation={openInvestigation}
              onNavigate={(tab) => setActiveTab(tab)}
            />
          )}

          {activeTab === "flight_lifecycle" && (
            <FlightLifecycleView
              flight={data?.flight}
              telemetry={telemetry}
              dvdStages={data?.dvd_ports?.stages}
              theme={theme}
              onNavigate={(tab) => setActiveTab(tab)}
              onOpenInvestigation={openInvestigation}
            />
          )}

          {activeTab === "realtime_logs" && (
            <RealtimeLogsView
              logs={telemetryLogs}
              capture={captureStatus}
              telemetry={telemetry}
              busyAction={busyAction}
              onInspectInArkime={applySearchAndOpenDiscover}
              onOpenInvestigation={openInvestigation}
              onStartCapture={() => void postAction("Start TShark Capture", "/api/ids/capture/start")}
              onStopCapture={() => void postAction("Stop TShark Capture", "/api/ids/capture/stop")}
            />
          )}

          {activeTab === "rules_mission" && (
            <RulesMissionView rules={data?.rules || []} mission={data?.mission} alerts={alerts} />
          )}

          {activeTab === "assessment" && <VulnerabilityAssessmentView onOpenInvestigation={openInvestigation} />}

          {activeTab === "forensics" && <DigitalForensicsView onOpenInvestigation={openInvestigation} />}

          {activeTab === "system_config" && <SystemConfigView />}

          {activeTab === "replay_bench" && <ReplayBenchmarkView />}

          {activeTab === "discover" && (
            <ArkimeHuntingView
              alerts={alerts}
              events={events}
              query={searchQuery}
              onQueryChange={setSearchQuery}
              onOpenInvestigation={openInvestigation}
            />
          )}

          {activeTab === "mavproxy" && (
            <Suspense fallback={<div className="soc-surface p-6 text-xs text-slate-400">Loading flight sensor plots...</div>}>
              <MavproxyPlotterView
                mavproxy={data?.mavproxy}
                flight={data?.flight}
                alerts={alerts}
                onOpenLifecycle={() => setActiveTab("flight_lifecycle")}
                theme={theme}
                onAction={postAction}
                busyAction={busyAction}
              />
            </Suspense>
          )}

          {/* Keep Port 8000 simulator pre-mounted so switching tabs is instantaneous with zero reload delay */}
          <div className={activeTab === "dvd_live" ? "flex min-h-0 min-w-0 flex-1 flex-col" : "hidden"}>
            <LiveDvdSitesView active={activeTab === "dvd_live"} syncNonce={dvdSyncNonce} />
          </div>

          {activeTab === "incidents" && (
            <ActiveIncidentsView
              incidents={incidents}
              totalIncidentsCount={incidents.length}
              statusFilter={statusFilter}
              severityFilter={severityFilter}
              globalSearchQuery={searchQuery}
              pivot={investigationPivot}
              onConsumePivot={() => setInvestigationPivot(null)}
              onStatusFilterChange={setStatusFilter}
              onSeverityFilterChange={setSeverityFilter}
              onClearGlobalSearch={() => setSearchQuery("")}
              onSearchIp={applySearchAndOpenDiscover}
              onOpenForensics={() => setActiveTab("forensics")}
              onAction={postAction}
              busyAction={busyAction}
            />
          )}

          {activeTab === "sources" && (
            <div className="soc-surface p-6">
              <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-semibold text-white">Network Sources &amp; Sender IPs</h2>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Every device and container sending packets into AeroShield. Click any IP address to inspect its traffic.
                  </p>
                </div>
                <div className="soc-pill-tabs">
                  <button
                    onClick={() => setSourceFilterMode("all")}
                    className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                      sourceFilterMode === "all" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    All Devices ({sources.length})
                  </button>
                  <button
                    onClick={() => setSourceFilterMode("flagged")}
                    className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                      sourceFilterMode === "flagged" ? "bg-rose-500 text-white" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    Flagged Only ({attackerIps.length})
                  </button>
                </div>
              </div>

              <div className="overflow-x-auto rounded-xl border border-slate-800/80">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#080f1e] text-[11px] font-semibold text-slate-400">
                    <tr>
                      <th className="px-4 py-3">IP Address</th>
                      <th className="px-4 py-3">Device Name</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3">Ports Used</th>
                      <th className="px-4 py-3">Packets</th>
                      <th className="px-4 py-3">Alerts</th>
                      <th className="px-4 py-3">Rules Triggered</th>
                      <th className="px-4 py-3">Last Seen</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {visibleSources.map((src) => (
                      <tr key={src.ip} className="hover:bg-slate-800/40">
                        <td className="px-4 py-3.5">
                          <button
                            onClick={() => applySearchAndOpenDiscover(`ip:${src.ip}`)}
                            className={`rounded-lg border px-2.5 py-1 ${
                              src.is_attacker
                                ? "border-rose-500/35 bg-rose-500/10 text-rose-200 hover:bg-rose-500/20"
                                : "border-slate-700 bg-slate-900 text-sky-300 hover:border-sky-400"
                            }`}
                          >
                            {src.ip}
                          </button>
                        </td>
                        <td className="px-4 py-3.5 text-slate-200">{src.host}</td>
                        <td className="px-4 py-3.5 font-sans">
                          {src.is_attacker ? (
                            <span className="rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-[10px] font-semibold text-rose-300">
                              Flagged Source
                            </span>
                          ) : (
                            <span className="rounded-full border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                              Normal Traffic
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3.5 text-slate-400">{src.ports.join(", ") || "—"}</td>
                        <td className="px-4 py-3.5 text-slate-200">{src.packet_count}</td>
                        <td className="px-4 py-3.5 text-rose-300">{src.alert_count}</td>
                        <td className="px-4 py-3.5">
                          <div className="flex flex-wrap gap-1.5">
                            {src.rules_triggered.map((r) => (
                              <span key={r} className="rounded-lg border border-orange-500/35 bg-orange-500/10 px-2 py-0.5 text-[10px] text-orange-200">
                                {r}
                              </span>
                            ))}
                            {src.rules_triggered.length === 0 && "—"}
                          </div>
                        </td>
                        <td className="px-4 py-3.5 text-slate-400">{fmtTime(src.last_seen)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {activeTab === "attacks" && (
            <div className="soc-surface p-6">
              <div className="mb-5 flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="text-base font-semibold text-white">
                    Attack Simulator — Test All 14 Security Rules
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Launch attack scenarios against the live drone; effects appear immediately on Port 8000 while AeroShield captures the sender IP.
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                  <button
                    onClick={() => setActiveTab("dvd_live")}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-sky-500/35 bg-sky-500/10 px-3.5 py-2 text-xs font-semibold text-sky-200 hover:bg-sky-500/20"
                  >
                    <Terminal size={14} /> Watch on Port 8000
                  </button>
                  <button
                    disabled={!!busyAction}
                    onClick={() => void postAction("Restore Healthy Drone State", "/api/ids/dvd/stage/reset-faults")}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-50"
                  >
                    <RotateCcw size={14} /> Restore Drone State
                  </button>
                  <button
                    disabled={!!busyAction}
                    onClick={() => {
                      if (!window.confirm("Run all 14 attack scenarios against the live DVD drone?")) return;
                      void postAction("Test All 14 Attacks", "/api/ids/dvd/attack/run-all");
                    }}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
                  >
                    <Play size={14} />{" "}
                    {busyAction === "Test All 14 Attacks" ? "Running All Tests..." : `Run All 14 (${detectedCount}/14 Caught)`}
                  </button>
                </div>
              </div>

              <div className="mb-5">
                <div className="soc-pill-tabs">
                  <button
                    onClick={() => setAttackFilterMode("all")}
                    className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                      attackFilterMode === "all" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    All Scenarios ({attacks.length || 14})
                  </button>
                  <button
                    onClick={() => setAttackFilterMode("detected")}
                    className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                      attackFilterMode === "detected" ? "bg-emerald-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    Caught ({detectedCount})
                  </button>
                  <button
                    onClick={() => setAttackFilterMode("ready")}
                    className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                      attackFilterMode === "ready" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    Ready ({Math.max(0, (attacks.length || 14) - detectedCount)})
                  </button>
                </div>
              </div>

              <div className="overflow-x-auto rounded-xl border border-slate-800/80">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#080f1e] text-[11px] font-semibold text-slate-400">
                    <tr>
                      <th className="px-4 py-3">Rule</th>
                      <th className="px-4 py-3">Scenario</th>
                      <th className="px-4 py-3">Attacker Origin</th>
                      <th className="px-4 py-3">Result</th>
                      <th className="px-4 py-3">Caught Source IPs</th>
                      <th className="px-4 py-3">Alerts</th>
                      <th className="px-4 py-3 text-right">Run</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {visibleAttacks.map((atk) => {
                      const isExpanded = expandedAttackId === atk.id;
                      return (
                        <React.Fragment key={atk.id}>
                          <tr className="hover:bg-slate-800/40">
                            <td className="px-4 py-3.5 font-mono font-bold text-white">{atk.rule_id}</td>
                            <td className="px-4 py-3.5">
                              <div className="font-semibold text-slate-100">{atk.name}</div>
                              <div className="mt-0.5 text-[11px] text-slate-400">
                                {atk.tactic} · {atk.target}
                              </div>
                              {atk.dvd_vector && (
                                <div className="mt-0.5 font-mono text-[10px] text-sky-400/90">
                                  DVD Vector: {atk.dvd_vector}
                                </div>
                              )}
                            </td>
                            <td className="px-4 py-3.5 font-mono text-slate-300">{atk.origin}</td>
                            <td className="px-4 py-3.5">
                              {atk.detected ? (
                                <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                                  <CheckCircle2 size={12} /> Caught
                                </span>
                              ) : (
                                <span className="rounded-full border border-sky-500/35 bg-sky-500/15 px-2.5 py-0.5 text-[10px] font-semibold text-sky-300">
                                  Ready
                                </span>
                              )}
                            </td>
                            <td className="px-4 py-3.5 font-mono">
                              <div className="flex flex-wrap gap-1.5">
                                {atk.detected_source_ips.map((ip) => (
                                  <button
                                    key={ip}
                                    onClick={() => applySearchAndOpenDiscover(`ip:${ip} rule:${atk.rule_id}`)}
                                    className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-2 py-0.5 text-rose-200 hover:bg-rose-500/20"
                                  >
                                    {ip}
                                  </button>
                                ))}
                                {atk.detected_source_ips.length === 0 && <span className="text-slate-500">—</span>}
                              </div>
                            </td>
                            <td className="px-4 py-3.5 font-mono text-slate-200">{atk.alert_count}</td>
                            <td className="px-4 py-3.5 text-right">
                              <div className="inline-flex items-center gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => setExpandedAttackId(isExpanded ? null : atk.id)}
                                  className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                                    isExpanded
                                      ? "border-sky-400 bg-sky-500/15 text-sky-200"
                                      : "border-slate-700 bg-slate-900 text-slate-300 hover:border-sky-400"
                                  }`}
                                  title="View official DVD vector & solution script"
                                >
                                  <FileCode2 size={12} /> Solution
                                </button>
                                <button
                                  disabled={!!busyAction}
                                  onClick={() => void postAction(`Test ${atk.rule_id}`, `/api/ids/dvd/attack/${atk.id}`)}
                                  className="inline-flex items-center gap-1 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                                >
                                  <Play size={12} /> Run
                                </button>
                              </div>
                            </td>
                          </tr>
                          {isExpanded && (
                            <tr>
                              <td colSpan={7} className="bg-[#060b16] px-5 py-4">
                                <div className="space-y-2.5 text-xs">
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <span className="font-semibold text-sky-300">
                                      Official DVD Reference: {atk.dvd_title || atk.name} ({atk.dvd_vector || atk.id})
                                    </span>
                                    <span className="font-mono text-[11px] text-slate-400">
                                      Target: {atk.target} · Rule: {atk.rule_id}
                                    </span>
                                  </div>
                                  {atk.dvd_summary && (
                                    <p className="text-slate-300">{atk.dvd_summary}</p>
                                  )}
                                  {atk.dvd_script && (
                                    <pre className="max-h-56 overflow-auto rounded-xl border border-slate-800 bg-[#080f1e] p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
                                      {atk.dvd_script}
                                    </pre>
                                  )}
                                </div>
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {activeTab === "ports" && (
            <div className="space-y-6">
              <div className="soc-surface flex flex-wrap items-center justify-between gap-3 p-5">
                <div className="soc-pill-tabs">
                  <button
                    onClick={() => setPortsPane("services")}
                    className={`rounded-lg px-4 py-2 text-xs font-semibold transition ${
                      portsPane === "services" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    Live Services &amp; Ports ({onlinePortsCount}/{displayPorts.length || 11})
                  </button>
                  <button
                    onClick={() => setPortsPane("controls")}
                    className={`rounded-lg px-4 py-2 text-xs font-semibold transition ${
                      portsPane === "controls" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    Simulator Flight Controls
                  </button>
                </div>
                <span className="font-mono text-xs text-slate-400">
                  Port 8000 Arena · MAVLink UDP 14550/14552
                </span>
              </div>

              {portsPane === "services" ? (
                <div className="space-y-6">
                  <div className="soc-surface p-6">
                    <div className="flex flex-wrap items-center justify-between gap-4">
                      <div>
                        <h2 className="text-base font-semibold text-white">Independent DVD Bridge &amp; TShark Capture</h2>
                        <p className="mt-0.5 text-xs text-slate-400">
                          Passive wire dissection across{" "}
                          <span className="font-mono text-sky-300">
                            {captureStatus?.bridge_interface || data?.dvd_ports?.dvd_network?.bridge_interface || "br-simulator"}
                          </span>{" "}
                          ({captureStatus?.dvd_network?.subnet || "10.13.0.0/24"}) · Mode:{" "}
                          <span className="font-mono text-emerald-300">{captureStatus?.mode || "stopped"}</span>
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        {captureStatus?.is_running ? (
                          <button
                            disabled={!!busyAction}
                            onClick={() => void postAction("Stop TShark Capture", "/api/ids/capture/stop")}
                            className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/20 disabled:opacity-50"
                          >
                            Stop Capture
                          </button>
                        ) : (
                          <button
                            disabled={!!busyAction}
                            onClick={() => void postAction("Start TShark Capture", "/api/ids/capture/start")}
                            className="rounded-lg bg-sky-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                          >
                            Start TShark Capture
                          </button>
                        )}
                        <button
                          onClick={() => setActiveTab("realtime_logs")}
                          className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-slate-200 hover:border-sky-400"
                        >
                          Telemetry Logs →
                        </button>
                      </div>
                    </div>

                    {(data?.dvd_ports?.dvd_network?.containers || captureStatus?.dvd_network?.containers || []).length > 0 && (
                      <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                        {(data?.dvd_ports?.dvd_network?.containers || captureStatus?.dvd_network?.containers || []).map((c) => (
                          <div key={c.id || c.name} className="soc-surface-muted p-3.5 text-xs">
                            <div className="font-semibold text-white">{c.name}</div>
                            <div className="mt-1 font-mono text-sky-300">{c.ip}</div>
                            <div className="mt-1 truncate text-[11px] text-slate-400">{c.status || c.role}</div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="soc-surface p-6">
                    <h2 className="mb-1 text-base font-semibold text-white">Connected Services &amp; Ports</h2>
                    <p className="mb-5 text-xs text-slate-400">
                      Port 8000 hosts the interactive simulator console; telemetry links feed AeroShield directly.
                    </p>
                  <div className="overflow-x-auto rounded-xl border border-slate-800/80">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-[#080f1e] text-[11px] font-semibold text-slate-400">
                        <tr>
                          <th className="px-4 py-3">Port</th>
                          <th className="px-4 py-3">Service</th>
                          <th className="px-4 py-3">Type</th>
                          <th className="px-4 py-3">Status</th>
                          <th className="px-4 py-3 text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {displayPorts.map((p) => (
                          <tr key={p.id} className="hover:bg-slate-800/40">
                            <td className="px-4 py-3.5 font-mono text-sky-300">:{p.port}</td>
                            <td className="px-4 py-3.5">
                              <div className="font-semibold text-white">{p.service}</div>
                              <div className="mt-0.5 text-[11px] text-slate-400">{p.role}</div>
                            </td>
                            <td className="px-4 py-3.5 font-mono text-slate-300">{p.proto}</td>
                            <td className="px-4 py-3.5">
                              <span
                                className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold ${
                                  p.reachable
                                    ? "border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
                                    : "border-rose-500/45 bg-rose-500/15 text-rose-300"
                                }`}
                              >
                                {p.reachable ? "Online" : "Offline"}
                              </span>
                            </td>
                            <td className="px-4 py-3.5 text-right">
                              {p.port === 8000 ? (
                                <button
                                  onClick={() => setActiveTab("dvd_live")}
                                  className="inline-flex items-center gap-1 rounded-lg border border-sky-500/35 bg-sky-500/10 px-3 py-1.5 text-xs font-semibold text-sky-200 hover:bg-sky-500/20"
                                >
                                  <Monitor size={12} /> Open Console
                                </button>
                              ) : p.mavlink_conn ? (
                                <button
                                  disabled={!!busyAction}
                                  onClick={() =>
                                    void postAction(`Switch feed to ${p.mavlink_conn}`, "/api/ids/switch_source", {
                                      connection_string: p.mavlink_conn,
                                      drone_id: "UAV-01",
                                    })
                                  }
                                  className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-sky-400 disabled:opacity-50"
                                >
                                  Switch Feed
                                </button>
                              ) : (
                                <span className="font-mono text-slate-400">{p.target}</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
                </div>
              ) : (() => {
                const stagesList = data?.dvd_ports?.stages || [];
                const stageMap = new Map(stagesList.map((s) => [s.code.toLowerCase(), s.status.toLowerCase()]));
                const hasStages = stagesList.length > 0;
                const getStageState = (code: string): "active" | "enabled" | "disabled" => {
                  if (!hasStages) return "enabled";
                  const raw = stageMap.get(code) || "disabled";
                  if (raw === "active") return "active";
                  if (raw === "enabled") return "enabled";
                  return "disabled";
                };
                const stageMeta = (state: "active" | "enabled" | "disabled") => {
                  if (state === "active") {
                    return {
                      label: "Active",
                      cls: "border-emerald-500/50 bg-emerald-500/10 opacity-90 cursor-not-allowed",
                      badge: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
                    };
                  }
                  if (state === "disabled") {
                    return {
                      label: "Locked",
                      cls: "opacity-55 cursor-not-allowed",
                      badge: "bg-slate-800 text-slate-400 border-slate-700",
                    };
                  }
                  return {
                    label: "Ready",
                    cls: "hover:border-sky-400",
                    badge: "bg-sky-500/15 text-sky-300 border-sky-500/40",
                  };
                };
                const battV = telemetry?.battery?.voltage;
                const lowBattWarn = typeof battV === "number" && battV > 0 && battV < 10.0;
                const stageCards = [
                  { code: "stage1", title: "Stage 1 · Initial Boot", desc: "Start ArduCopter SITL and companion MAVLink router", label: "Initial Boot (Stage 1)" },
                  { code: "stage2", title: "Stage 2 · Arm & Take-Off", desc: "Switch to GUIDED, arm rotors, and take off to 2.75 m", label: "Arm & Take-Off (Stage 2)" },
                  { code: "stage3", title: "Stage 3 · Autopilot Flight", desc: "Engage AUTO mode waypoint mission execution", label: "Autopilot Flight (Stage 3)" },
                  { code: "stage4", title: "Stage 4 · Emergency/RTH Landing", desc: "Command RTL return-to-launch and touch down", label: "Emergency/RTH Landing (Stage 4)" },
                ];
                return (
                <div className="soc-surface p-6">
                  <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                    <h2 className="text-base font-semibold text-white">Simulator Flight Controls</h2>
                    <span className="rounded-full border border-slate-700 bg-slate-900/70 px-2.5 py-0.5 text-[10px] font-medium text-slate-300">
                      {hasStages ? "Synced with DVD Simulator (:8000)" : "Waiting for DVD stage status..."}
                    </span>
                  </div>
                  <p className="mb-4 text-xs text-slate-400">
                    Live stage availability mirrors the Simulator (8000) tab. Attacks are never started automatically.
                  </p>
                  {lowBattWarn && (
                    <div className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
                      Last reported FC battery is <span className="font-mono font-semibold">{battV.toFixed(2)} V</span> (&lt; 10.0 V).
                      ArduCopter may refuse Stage 2 arming until you run <span className="font-semibold">Restore Drone State</span> under Attack Simulator.
                    </div>
                  )}
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
                    {stageCards.map((sc) => {
                      const st = getStageState(sc.code);
                      const meta = stageMeta(st);
                      return (
                        <button
                          key={sc.code}
                          disabled={!!busyAction || st !== "enabled"}
                          onClick={() => void postAction(sc.label, `/api/ids/dvd/stage/${sc.code}`)}
                          className={`soc-surface-muted border p-4 text-left transition ${meta.cls}`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-white">{sc.title}</span>
                            {hasStages && (
                              <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${meta.badge}`}>
                                {meta.label}
                              </span>
                            )}
                          </div>
                          <div className="mt-1 text-[11px] text-slate-400">{sc.desc}</div>
                        </button>
                      );
                    })}
                    <button
                      disabled={!!busyAction}
                      onClick={() => void postAction("Connect Drone Feed", "/api/ids/dvd/wire")}
                      className="rounded-xl border border-sky-500/40 bg-sky-500/10 p-4 text-left transition hover:bg-sky-500/20"
                    >
                      <div className="text-xs font-semibold text-sky-200">Connect Drone Feed</div>
                      <div className="mt-1 text-[11px] text-sky-300/80">Bind UDP telemetry tap to simulator stream</div>
                    </button>
                    <button
                      disabled={!!busyAction}
                      onClick={() => void postAction("Launch QGroundControl", "/api/ids/dvd/qgc")}
                      className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-left transition hover:bg-emerald-500/20"
                    >
                      <div className="text-xs font-semibold text-emerald-200">Launch QGroundControl</div>
                      <div className="mt-1 text-[11px] text-emerald-300/80">Open ground station container session</div>
                    </button>
                    <button
                      disabled={!!busyAction}
                      onClick={() => void postAction("Reset Simulator", "/api/ids/dvd/stage/reset")}
                      className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-center text-xs font-semibold text-rose-200 hover:bg-rose-500/20 sm:col-span-2 lg:col-span-3"
                    >
                      Reset Simulator
                    </button>
                  </div>
                </div>
                );
              })()}
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
