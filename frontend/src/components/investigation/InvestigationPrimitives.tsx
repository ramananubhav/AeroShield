import { formatIstTime } from "../../utils/time";
import React, { useMemo, useState } from "react";
import {
  BookmarkPlus,
  ChevronLeft,
  ChevronRight,
  Clock,
  Filter,
  MinusCircle,
  PlusCircle,
  Search,
  X,
} from "lucide-react";
import type { ArkimeFacetBucket, TimelineBucket } from "../../types/soc";

const SAVED_QUERIES_KEY = "aeroshield-saved-queries";

const DEFAULT_SAVED_QUERIES: { label: string; query: string }[] = [
  { label: "Critical Active", query: "severity == CRITICAL" },
  { label: "Nav Spoofing", query: "rule.id == R001" },
  { label: "Command Hijack", query: "rule.id == R008" },
  { label: "Replay / Clock", query: "rule.id == R010" },
];

const FIELD_SNIPPETS = [
  "ip.src == ",
  "rule.id == ",
  "severity == CRITICAL",
  "mavlink.msg == ",
  "flight.session == ",
];

const FACET_LABELS: Record<string, string> = {
  "ip.src": "Source IP",
  "rule.id": "Rule ID",
  severity: "Severity",
  "mavlink.msg": "MAVLink Message",
  "flight.session": "Flight Session",
  "flight.mode": "Flight Mode",
};

function fmtClock(ts: number): string {
  return formatIstTime(ts);
}

export interface PivotCrumb {
  label: string;
  mono?: boolean;
  onClick?: () => void;
}

export const PivotTrail: React.FC<{ crumbs: PivotCrumb[]; onBack?: () => void }> = ({
  crumbs,
  onBack,
}) => (
  <div className="flex flex-wrap items-center gap-1.5 text-xs">
    {onBack && (
      <button
        type="button"
        onClick={onBack}
        className="soc-btn-ghost mr-1 px-2.5 py-1 text-[11px]"
      >
        <ChevronLeft size={12} /> Back
      </button>
    )}
    {crumbs.map((c, idx) => {
      const isLast = idx === crumbs.length - 1;
      return (
        <React.Fragment key={`${c.label}-${idx}`}>
          {idx > 0 && <ChevronRight size={12} className="text-slate-500" />}
          {c.onClick && !isLast ? (
            <button
              type="button"
              onClick={c.onClick}
              className={`rounded-md px-1.5 py-0.5 transition hover:bg-[#0070ba]/15 hover:text-sky-400 ${
                c.mono ? "font-mono text-[11px] text-sky-400" : "font-medium text-slate-300"
              }`}
            >
              {c.label}
            </button>
          ) : (
            <span
              className={`rounded-md px-1.5 py-0.5 ${
                isLast
                  ? "bg-[#0070ba]/15 font-semibold text-sky-300"
                  : "text-slate-400"
              } ${c.mono ? "font-mono text-[11px]" : ""}`}
            >
              {c.label}
            </span>
          )}
        </React.Fragment>
      );
    })}
  </div>
);

export const ExpressionBar: React.FC<{
  value: string;
  onChange: (v: string) => void;
  onSubmit: (v?: string) => void;
  timeWindow: "5m" | "15m" | "1h" | "all";
  onTimeWindowChange: (w: "5m" | "15m" | "1h" | "all") => void;
  loading?: boolean;
  placeholder?: string;
}> = ({
  value,
  onChange,
  onSubmit,
  timeWindow,
  onTimeWindowChange,
  loading,
  placeholder,
}) => {
  const [savedQueries, setSavedQueries] = useState<{ label: string; query: string }[]>(() => {
    if (typeof window === "undefined") return DEFAULT_SAVED_QUERIES;
    try {
      const raw = window.localStorage.getItem(SAVED_QUERIES_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      // ignore storage errors
    }
    return DEFAULT_SAVED_QUERIES;
  });

  const saveCurrentQuery = () => {
    const q = value.trim();
    if (!q) return;
    if (savedQueries.some((s) => s.query === q)) return;
    const next = [{ label: q.length > 22 ? `${q.slice(0, 20)}…` : q, query: q }, ...savedQueries].slice(0, 8);
    setSavedQueries(next);
    try {
      window.localStorage.setItem(SAVED_QUERIES_KEY, JSON.stringify(next));
    } catch {
      // ignore
    }
  };

  const removeSaved = (q: string) => {
    const next = savedQueries.filter((s) => s.query !== q);
    setSavedQueries(next);
    try {
      window.localStorage.setItem(SAVED_QUERIES_KEY, JSON.stringify(next));
    } catch {
      // ignore
    }
  };

  return (
  <div className="space-y-2">
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit(value);
      }}
      className="flex flex-wrap items-center gap-2"
    >
      <div className="flex min-w-[260px] flex-1 items-center gap-2 rounded-lg border border-[#26344f] bg-[#060b16] px-3 py-1.5 focus-within:border-[#009cde]">
        <Filter size={13} className="shrink-0 text-sky-400" />
        <input
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder={
            placeholder ||
            "Expression filter (e.g. ip.src == 10.13.0.5 && severity == CRITICAL)"
          }
          className="w-full bg-transparent font-mono text-xs text-slate-100 placeholder-slate-500 focus:outline-none"
        />
        {value && (
          <>
            <button
              type="button"
              onClick={saveCurrentQuery}
              className="text-slate-400 hover:text-sky-300"
              title="Bookmark this expression"
            >
              <BookmarkPlus size={13} />
            </button>
            <button
              type="button"
              onClick={() => {
                onChange("");
                onSubmit("");
              }}
              className="text-slate-400 hover:text-slate-200"
              title="Clear expression"
            >
              <X size={13} />
            </button>
          </>
        )}
      </div>

      <div className="soc-pill-tabs py-0.5">
        <Clock size={12} className="mx-1.5 text-slate-400" />
        {(["5m", "15m", "1h", "all"] as const).map((w) => (
          <button
            key={w}
            type="button"
            onClick={() => onTimeWindowChange(w)}
            className={`rounded-md px-2 py-1 font-mono text-[11px] font-semibold transition ${
              timeWindow === w
                ? "bg-[#0070ba] text-white"
                : "text-slate-400 hover:text-slate-100"
            }`}
          >
            {w === "all" ? "All" : w}
          </button>
        ))}
      </div>

      <button
        type="submit"
        disabled={loading}
        className="soc-btn-primary px-3.5 py-1.5"
      >
        <Search size={12} /> {loading ? "Querying..." : "Apply"}
      </button>
    </form>

    <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
      <span className="text-slate-500">Insert:</span>
      {FIELD_SNIPPETS.map((snippet) => (
        <button
          key={snippet}
          type="button"
          onClick={() => {
            const cur = value.trim();
            const next = cur
              ? cur.endsWith("&&")
                ? `${cur} ${snippet}`
                : `${cur} && ${snippet}`
              : snippet;
            onChange(next);
          }}
          className="rounded-md border border-[#1f2a40] bg-[#0b1220] px-2 py-0.5 font-mono text-[10px] text-slate-300 transition hover:border-[#009cde] hover:text-sky-300"
        >
          {snippet.trim()}
        </button>
      ))}
      <span className="ml-2 text-slate-500">Saved:</span>
      {savedQueries.map((sq) => (
        <span
          key={sq.query}
          className="inline-flex items-center gap-1 rounded-md border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[10px] text-sky-300"
        >
          <button
            type="button"
            onClick={() => {
              onChange(sq.query);
              onSubmit(sq.query);
            }}
            className="font-medium hover:underline"
            title={sq.query}
          >
            {sq.label}
          </button>
          {!DEFAULT_SAVED_QUERIES.some((d) => d.query === sq.query) && (
            <button
              type="button"
              onClick={() => removeSaved(sq.query)}
              className="text-slate-400 hover:text-rose-300"
              title="Remove bookmark"
            >
              ×
            </button>
          )}
        </span>
      ))}
    </div>
  </div>
  );
};

export const TimelineHistogram: React.FC<{
  buckets: TimelineBucket[];
  selectedRange?: { start: number; end: number } | null;
  onSelectRange?: (range: { start: number; end: number } | null) => void;
}> = ({ buckets, selectedRange, onSelectRange }) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const maxTel = useMemo(
    () => Math.max(1, ...buckets.map((b) => b.telemetry_count)),
    [buckets]
  );
  const maxAlert = useMemo(
    () => Math.max(1, ...buckets.map((b) => b.alert_count)),
    [buckets]
  );

  const totalTel = useMemo(
    () => buckets.reduce((acc, b) => acc + b.telemetry_count, 0),
    [buckets]
  );
  const totalAlerts = useMemo(
    () => buckets.reduce((acc, b) => acc + b.alert_count, 0),
    [buckets]
  );

  if (buckets.length === 0) {
    return (
      <div className="soc-surface-muted flex h-[88px] items-center justify-center text-xs text-slate-400">
        Waiting for telemetry &amp; detection timeline data...
      </div>
    );
  }

  const hovered = hoverIdx !== null ? buckets[hoverIdx] : null;
  const W = 720;
  const H = 64;
  const barW = W / buckets.length;

  return (
    <div className="soc-surface-muted px-3.5 py-2.5">
      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div className="flex flex-wrap items-center gap-3">
          <span className="font-semibold text-slate-200">Activity Timeline</span>
          <span className="inline-flex items-center gap-1.5 text-slate-400">
            <span className="inline-block h-2 w-2 rounded-sm bg-[#009cde]/60" />
            Telemetry ({totalTel})
          </span>
          <span className="inline-flex items-center gap-1.5 text-slate-400">
            <span className="inline-block h-2 w-2 rounded-sm bg-rose-500" />
            Alerts ({totalAlerts})
          </span>
        </div>
        <div className="flex items-center gap-2 font-mono text-[10px] text-slate-400">
          {hovered ? (
            <span className="text-sky-300">
              {fmtClock(hovered.start_ts)}–{fmtClock(hovered.end_ts)} · {hovered.telemetry_count} frames ·{" "}
              <strong className={hovered.alert_count > 0 ? "text-rose-400" : "text-slate-300"}>
                {hovered.alert_count} alerts
              </strong>
            </span>
          ) : (
            <span>
              {fmtClock(buckets[0].start_ts)} → {fmtClock(buckets[buckets.length - 1].end_ts)} · Click any bar to zoom
            </span>
          )}
          {selectedRange && onSelectRange && (
            <button
              type="button"
              onClick={() => onSelectRange(null)}
              className="rounded border border-sky-500/40 bg-sky-500/15 px-1.5 py-0.5 text-sky-300 hover:bg-sky-500/25"
            >
              Reset zoom ×
            </button>
          )}
        </div>
      </div>

      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="h-[64px] w-full cursor-pointer select-none overflow-visible"
        preserveAspectRatio="none"
        onMouseLeave={() => setHoverIdx(null)}
      >
        <line x1={0} y1={H - 1} x2={W} y2={H - 1} stroke="rgba(100,116,139,0.28)" strokeWidth={1} />
        {buckets.map((b, i) => {
          const x = i * barW;
          const telH = b.telemetry_count > 0 ? Math.max(4, (b.telemetry_count / maxTel) * (H - 8)) : 0;
          const alertH = b.alert_count > 0 ? Math.max(6, (b.alert_count / maxAlert) * (H - 6)) : 0;
          const inRange =
            selectedRange &&
            b.end_ts >= selectedRange.start &&
            b.start_ts <= selectedRange.end;
          const isHover = hoverIdx === i;
          return (
            <g
              key={b.idx}
              onMouseEnter={() => setHoverIdx(i)}
              onClick={() => {
                if (!onSelectRange) return;
                if (inRange) onSelectRange(null);
                else onSelectRange({ start: b.start_ts, end: b.end_ts });
              }}
            >
              <rect
                x={x}
                y={0}
                width={Math.max(1, barW)}
                height={H}
                fill={
                  inRange
                    ? "rgba(0, 156, 222, 0.16)"
                    : isHover
                    ? "rgba(148, 163, 184, 0.12)"
                    : "transparent"
                }
              />
              {telH > 0 && (
                <rect
                  x={x + 1.5}
                  y={H - 1 - telH}
                  width={Math.max(2, barW - 3)}
                  height={telH}
                  rx={2}
                  fill="rgba(0, 156, 222, 0.42)"
                />
              )}
              {alertH > 0 && (
                <rect
                  x={x + Math.max(2, barW * 0.22)}
                  y={H - 1 - alertH}
                  width={Math.max(3, barW * 0.56)}
                  height={alertH}
                  rx={2}
                  fill={b.critical_count > 0 ? "#f43f5e" : "#f59e0b"}
                />
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
};

export const SpiPivotRail: React.FC<{
  facets: Record<string, ArkimeFacetBucket[]>;
  activeQuery: string;
  onInclude: (clause: string) => void;
  onExclude: (clause: string) => void;
  onClear?: () => void;
}> = ({ facets, activeQuery, onInclude, onExclude, onClear }) => {
  const orderedKeys = ["ip.src", "rule.id", "severity", "mavlink.msg", "flight.session"];
  return (
    <aside className="soc-surface space-y-3.5 p-3.5 text-xs">
      <div className="flex items-center justify-between border-b border-[#1f2a40] pb-2">
        <span className="flex items-center gap-1.5 font-semibold text-white">
          <Filter size={13} className="text-sky-400" /> Pivot Facets
        </span>
        {activeQuery && onClear && (
          <button type="button" onClick={onClear} className="text-[11px] font-medium text-sky-400 hover:underline">
            Clear
          </button>
        )}
      </div>

      {orderedKeys.map((key) => {
        const items = facets[key] || [];
        if (items.length === 0) return null;
        return (
          <div key={key} className="space-y-1">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              {FACET_LABELS[key] || key}
            </div>
            <div className="space-y-0.5">
              {items.slice(0, 6).map((b) => (
                <div
                  key={b.value}
                  className="group flex items-center justify-between gap-1 rounded-md px-1.5 py-1 hover:bg-[#162033]/75"
                >
                  <button
                    type="button"
                    onClick={() => onInclude(`${key} == ${b.value}`)}
                    className="truncate font-mono text-[11px] text-slate-200 hover:text-sky-300"
                    title={`Include ${key} == ${b.value}`}
                  >
                    {b.value}
                  </button>
                  <div className="flex shrink-0 items-center gap-1">
                    <span className="font-mono text-[10px] text-slate-400">{b.count}</span>
                    <button
                      type="button"
                      onClick={() => onInclude(`${key} == ${b.value}`)}
                      title={`Include ${key} == ${b.value}`}
                      className="text-slate-500 opacity-0 transition hover:text-emerald-400 group-hover:opacity-100"
                    >
                      <PlusCircle size={12} />
                    </button>
                    <button
                      type="button"
                      onClick={() => onExclude(`${key} != ${b.value}`)}
                      title={`Exclude ${key} != ${b.value}`}
                      className="text-slate-500 opacity-0 transition hover:text-rose-400 group-hover:opacity-100"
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
    </aside>
  );
};
