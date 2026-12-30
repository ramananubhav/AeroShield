import React, { useEffect, useMemo, useRef, useState } from "react";
import Plotly from "plotly.js-dist-min";
import { Activity, Layers, LayoutGrid, MapPin, ShieldAlert } from "lucide-react";
import type { FlightEventRecord, FlightTelemetrySample } from "../types/soc";
import { formatIstTime } from "../utils/time";

interface ModeTransition {
  timestamp: number;
  from_mode?: string | null;
  to_mode: string;
  rel_alt?: number | null;
}

interface RiskPoint {
  timestamp: number;
  risk_score: number;
  rule_id: string;
  severity: string;
}

interface Props {
  sessionId: string;
  samples: FlightTelemetrySample[];
  alerts: FlightEventRecord[];
  modeTransitions: ModeTransition[];
  riskProgression: RiskPoint[];
  loading?: boolean;
  theme?: "dark" | "light";
}

interface ChannelDef {
  id: string;
  group: string;
  label: string;
  unit: string;
  color: string;
  getValue: (s: FlightTelemetrySample) => number | null;
}

const RAD2DEG = 180 / Math.PI;

function numOrNull(v: unknown): number | null {
  if (typeof v !== "number" || !Number.isFinite(v)) return null;
  return v;
}

const CHANNELS: ChannelDef[] = [
  { id: "rel_alt", group: "Altitude", label: "Rel Alt AGL", unit: "m", color: "#38bdf8", getValue: (s) => numOrNull(s.rel_alt) },
  { id: "alt_amsl", group: "Altitude", label: "Alt AMSL", unit: "m", color: "#0ea5e9", getValue: (s) => numOrNull(s.alt_amsl) },
  { id: "groundspeed", group: "Velocity", label: "Groundspeed", unit: "m/s", color: "#34d399", getValue: (s) => numOrNull(s.groundspeed) },
  { id: "airspeed", group: "Velocity", label: "Airspeed", unit: "m/s", color: "#2dd4bf", getValue: (s) => numOrNull(s.airspeed) },
  { id: "climb_rate", group: "Velocity", label: "Climb Rate", unit: "m/s", color: "#a3e635", getValue: (s) => numOrNull(s.climb_rate) },
  { id: "vx", group: "Velocity", label: "Vel X (N)", unit: "m/s", color: "#60a5fa", getValue: (s) => numOrNull(s.vx) },
  { id: "vy", group: "Velocity", label: "Vel Y (E)", unit: "m/s", color: "#818cf8", getValue: (s) => numOrNull(s.vy) },
  { id: "vz", group: "Velocity", label: "Vel Z (D)", unit: "m/s", color: "#fb923c", getValue: (s) => numOrNull(s.vz) },
  { id: "roll_deg", group: "Attitude", label: "Roll", unit: "°", color: "#38bdf8", getValue: (s) => (numOrNull(s.roll) != null ? (s.roll as number) * RAD2DEG : null) },
  { id: "pitch_deg", group: "Attitude", label: "Pitch", unit: "°", color: "#f472b6", getValue: (s) => (numOrNull(s.pitch) != null ? (s.pitch as number) * RAD2DEG : null) },
  { id: "yaw_deg", group: "Attitude", label: "Yaw", unit: "°", color: "#a78bfa", getValue: (s) => (numOrNull(s.yaw) != null ? (s.yaw as number) * RAD2DEG : null) },
  { id: "heading", group: "Attitude", label: "Heading", unit: "°", color: "#c084fc", getValue: (s) => numOrNull(s.heading) },
  { id: "voltage", group: "Power", label: "Voltage", unit: "V", color: "#22c55e", getValue: (s) => numOrNull(s.voltage) },
  { id: "current", group: "Power", label: "Current", unit: "A", color: "#f59e0b", getValue: (s) => numOrNull(s.current) },
  { id: "remaining", group: "Power", label: "Remaining", unit: "%", color: "#06b6d4", getValue: (s) => numOrNull(s.remaining) },
  { id: "satellites", group: "GPS", label: "Satellites", unit: "sat", color: "#34d399", getValue: (s) => numOrNull(s.satellites) },
  { id: "hdop", group: "GPS", label: "HDOP", unit: "", color: "#f87171", getValue: (s) => numOrNull(s.hdop) },
  { id: "gps_fix", group: "GPS", label: "GPS Fix", unit: "", color: "#60a5fa", getValue: (s) => numOrNull(s.gps_fix) },
  { id: "current_waypoint", group: "Mission", label: "Waypoint", unit: "", color: "#fbbf24", getValue: (s) => numOrNull(s.current_waypoint) },
];

const CHANNEL_MAP: Record<string, ChannelDef> = Object.fromEntries(CHANNELS.map((c) => [c.id, c]));

const PRESETS: { id: string; label: string; channels: string[] }[] = [
  { id: "alt", label: "Altitude & Climb", channels: ["rel_alt", "alt_amsl", "climb_rate"] },
  { id: "vel", label: "Speed & Velocity", channels: ["groundspeed", "airspeed", "climb_rate"] },
  { id: "att", label: "Attitude (°)", channels: ["roll_deg", "pitch_deg", "yaw_deg"] },
  { id: "pwr", label: "Power (V / A / %)", channels: ["voltage", "current", "remaining"] },
  { id: "gps", label: "GPS & Waypoint", channels: ["satellites", "hdop", "gps_fix", "current_waypoint"] },
];

const SUMMARY_IDS = [
  "rel_alt",
  "alt_amsl",
  "groundspeed",
  "airspeed",
  "climb_rate",
  "roll_deg",
  "pitch_deg",
  "voltage",
  "current",
  "remaining",
  "satellites",
  "hdop",
  "gps_fix",
];

function fmtIst(ts: number): string {
  return formatIstTime(ts);
}

function fmtDuration(sec: number): string {
  if (!Number.isFinite(sec) || sec <= 0) return "0.0 s";
  if (sec < 60) return `${sec.toFixed(1)} s`;
  const m = Math.floor(sec / 60);
  const s = sec - m * 60;
  return `${m}m ${s.toFixed(1)}s (${sec.toFixed(1)} s)`;
}

function nearestSample(samples: FlightTelemetrySample[], ts: number): FlightTelemetrySample | null {
  if (samples.length === 0) return null;
  let lo = 0;
  let hi = samples.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (samples[mid].timestamp < ts) lo = mid + 1;
    else hi = mid;
  }
  const cand = samples[lo];
  if (lo > 0 && Math.abs(samples[lo - 1].timestamp - ts) < Math.abs(cand.timestamp - ts)) {
    return samples[lo - 1];
  }
  return cand;
}

export const FlightSensorPlots: React.FC<Props> = ({
  sessionId,
  samples,
  alerts,
  modeTransitions,
  riskProgression,
  loading = false,
  theme = "dark",
}) => {
  const isLight = theme === "light";
  const plotBg = isLight ? "#ffffff" : "#060b16";
  const plotGrid = isLight ? "#e2e8f0" : "rgba(148,163,184,0.14)";
  const plotText = isLight ? "#1e293b" : "#cbd5e1";

  const [viewMode, setViewMode] = useState<"subplots" | "overlay">("subplots");
  const [selectedChannels, setSelectedChannels] = useState<string[]>(["rel_alt", "groundspeed", "roll_deg"]);
  const [showModes, setShowModes] = useState<boolean>(true);
  const [showAlerts, setShowAlerts] = useState<boolean>(true);

  const mainPlotRef = useRef<HTMLDivElement | null>(null);
  const trackPlotRef = useRef<HTMLDivElement | null>(null);

  const sortedSamples = useMemo(
    () => [...samples].sort((a, b) => a.timestamp - b.timestamp),
    [samples]
  );

  const { t0, durationS, relTimes, utcTimes } = useMemo(() => {
    const firstTs = sortedSamples[0]?.timestamp ?? alerts[0]?.timestamp ?? riskProgression[0]?.timestamp ?? 0;
    const lastTs = Math.max(
      sortedSamples[sortedSamples.length - 1]?.timestamp ?? firstTs,
      alerts[alerts.length - 1]?.timestamp ?? firstTs,
      riskProgression[riskProgression.length - 1]?.timestamp ?? firstTs
    );
    const rts = sortedSamples.map((s) => Number((s.timestamp - firstTs).toFixed(2)));
    const uts = sortedSamples.map((s) => fmtIst(s.timestamp));
    return { t0: firstTs, durationS: Math.max(0, lastTs - firstTs), relTimes: rts, utcTimes: uts };
  }, [sortedSamples, alerts, riskProgression]);

  const { shapes, annotations } = useMemo(() => {
    const outShapes: Record<string, unknown>[] = [];
    const outAnn: Record<string, unknown>[] = [];
    const minLabelGap = Math.max(durationS * 0.06, 2.0);

    if (showModes) {
      let lastModeX = -Infinity;
      for (const mt of modeTransitions) {
        const x = mt.timestamp - t0;
        if (x < -0.5 || x > durationS + 0.5) continue;
        outShapes.push({
          type: "line",
          x0: x,
          x1: x,
          yref: "paper",
          y0: 0,
          y1: 1,
          line: { color: isLight ? "#0284c7" : "#38bdf8", width: 1.1, dash: "dot" },
        });
        if (x - lastModeX >= minLabelGap * 0.7 || outAnn.length === 0) {
        outAnn.push({
          x,
          y: 1.005,
          yref: "paper",
          text: mt.to_mode,
          showarrow: false,
          font: { size: 9, color: isLight ? "#0369a1" : "#7dd3fc" },
          bgcolor: isLight ? "rgba(224,242,254,0.95)" : "rgba(15,23,42,0.9)",
          borderpad: 2,
          yanchor: "bottom",
        });
          lastModeX = x;
        }
      }
    }

    if (showAlerts) {
      let lastAlertX = -Infinity;
      for (const al of alerts) {
        const x = al.timestamp - t0;
        if (x < -0.5 || x > durationS + 0.5) continue;
        outShapes.push({
          type: "line",
          x0: x,
          x1: x,
          yref: "paper",
          y0: 0,
          y1: 1,
          line: { color: "rgba(244,63,94,0.65)", width: 1, dash: "dash" },
        });
        if (x - lastAlertX >= minLabelGap) {
          outAnn.push({
            x,
            y: 0.005,
            yref: "paper",
            text: al.rule_id || "ALT",
            showarrow: false,
            font: { size: 8.5, color: isLight ? "#be123c" : "#fda4af" },
            bgcolor: isLight ? "rgba(255,228,230,0.95)" : "rgba(136,19,55,0.85)",
            borderpad: 1.5,
            yanchor: "bottom",
          });
          lastAlertX = x;
        }
      }
    }

    return { shapes: outShapes, annotations: outAnn.slice(0, 28) };
  }, [showModes, showAlerts, modeTransitions, alerts, t0, durationS, isLight]);

  const sensorStats = useMemo(() => {
    return SUMMARY_IDS.map((id) => {
      const def = CHANNEL_MAP[id];
      const vals: number[] = [];
      for (const s of sortedSamples) {
        const v = def.getValue(s);
        if (v !== null) vals.push(v);
      }
      if (vals.length === 0) return null;
      let min = vals[0];
      let max = vals[0];
      let sum = 0;
      for (const v of vals) {
        if (v < min) min = v;
        if (v > max) max = v;
        sum += v;
      }
      return {
        id,
        label: def.label,
        unit: def.unit,
        color: def.color,
        min,
        max,
        avg: sum / vals.length,
        count: vals.length,
      };
    }).filter((r): r is NonNullable<typeof r> => r !== null);
  }, [sortedSamples]);

  const validTrackPoints = useMemo(
    () =>
      sortedSamples.filter(
        (s) =>
          typeof s.lat === "number" &&
          typeof s.lon === "number" &&
          Number.isFinite(s.lat) &&
          Number.isFinite(s.lon) &&
          !(Math.abs(s.lat) < 0.0001 && Math.abs(s.lon) < 0.0001)
      ),
    [sortedSamples]
  );

  // Main synchronized time-series plot spanning 0 -> durationS
  useEffect(() => {
    const el = mainPlotRef.current;
    if (!el || sortedSamples.length === 0) return;

    const makeTrace = (cid: string, xaxis?: string, yaxis?: string) => {
      const def = CHANNEL_MAP[cid];
      return {
        type: "scatter",
        mode: "lines",
        name: `${def.label}${def.unit ? ` (${def.unit})` : ""}`,
        x: relTimes,
        y: sortedSamples.map((s) => def.getValue(s)),
        customdata: utcTimes,
        hovertemplate: `%{y:.2f}${def.unit ? ` ${def.unit}` : ""} · %{customdata}<extra>${def.label}</extra>`,
        line: { color: def.color, width: 1.75 },
        connectgaps: true,
        ...(xaxis ? { xaxis } : {}),
        ...(yaxis ? { yaxis } : {}),
      };
    };

    const xMax = Math.max(durationS, 1);

    if (viewMode === "subplots") {
      const riskX = riskProgression.map((r) => Number((r.timestamp - t0).toFixed(2)));
      const riskY = riskProgression.map((r) => r.risk_score);
      const riskText = riskProgression.map((r) => `${r.rule_id} (${r.severity}) · ${fmtIst(r.timestamp)}`);

      const traces: Record<string, unknown>[] = [
        makeTrace("rel_alt", "x", "y"),
        makeTrace("groundspeed", "x", "y2"),
        makeTrace("airspeed", "x", "y2"),
        makeTrace("climb_rate", "x", "y2"),
        makeTrace("roll_deg", "x", "y3"),
        makeTrace("pitch_deg", "x", "y3"),
        makeTrace("voltage", "x", "y4"),
        makeTrace("current", "x", "y4"),
        makeTrace("satellites", "x", "y5"),
        makeTrace("gps_fix", "x", "y5"),
        makeTrace("hdop", "x", "y5"),
        {
          type: "scatter",
          mode: riskX.length > 1 ? "lines+markers" : "markers",
          name: "Risk Score (/100)",
          x: riskX,
          y: riskY,
          customdata: riskText,
          hovertemplate: "%{y:.1f}/100 · %{customdata}<extra>Risk Score</extra>",
          line: { color: "#fb7185", width: 1.75, shape: "hv" },
          marker: { color: "#fb7185", size: 4.5 },
          xaxis: "x",
          yaxis: "y6",
        },
      ];

      void Plotly.react(
        el,
        traces,
        {
          paper_bgcolor: plotBg,
          plot_bgcolor: plotBg,
          margin: { t: 66, r: 18, b: 44, l: 68 },
          font: { color: plotText, size: 10, family: "ui-monospace, monospace" },
          xaxis: {
            title: { text: `Elapsed Flight Time (s) — ${sessionId} (${fmtDuration(durationS)})`, font: { size: 10.5 } },
            range: [0, xMax],
            gridcolor: plotGrid,
            zerolinecolor: plotGrid,
            anchor: "y6",
          },
          yaxis: { title: { text: "Alt (m)", font: { size: 9.5 } }, gridcolor: plotGrid, zerolinecolor: plotGrid, domain: [0.85, 1.0] },
          yaxis2: { title: { text: "Speed (m/s)", font: { size: 9.5 } }, gridcolor: plotGrid, zerolinecolor: plotGrid, domain: [0.68, 0.82] },
          yaxis3: { title: { text: "Att (°)", font: { size: 9.5 } }, gridcolor: plotGrid, zerolinecolor: plotGrid, domain: [0.51, 0.65] },
          yaxis4: { title: { text: "Power", font: { size: 9.5 } }, gridcolor: plotGrid, zerolinecolor: plotGrid, domain: [0.34, 0.48] },
          yaxis5: { title: { text: "GPS", font: { size: 9.5 } }, gridcolor: plotGrid, zerolinecolor: plotGrid, domain: [0.17, 0.31] },
          yaxis6: { title: { text: "Risk", font: { size: 9.5 } }, gridcolor: plotGrid, zerolinecolor: plotGrid, range: [0, 105], domain: [0.0, 0.14] },
          legend: {
            orientation: "h",
            x: 0,
            y: 1.08,
            yanchor: "bottom",
            bgcolor: "rgba(0,0,0,0)",
            font: { size: 9.5, color: plotText },
          },
          hovermode: "x unified",
          shapes,
          annotations,
        },
        { responsive: true, displaylogo: false }
      );
      return;
    }

    const overlayTraces = selectedChannels
      .filter((cid) => Boolean(CHANNEL_MAP[cid]))
      .map((cid) => makeTrace(cid));

    void Plotly.react(
      el,
      overlayTraces.length > 0
        ? overlayTraces
        : [{ type: "scatter", x: [0], y: [0], name: "Select sensor channels below" }],
      {
        paper_bgcolor: plotBg,
        plot_bgcolor: plotBg,
        margin: { t: 66, r: 18, b: 44, l: 68 },
        font: { color: plotText, size: 10.5, family: "ui-monospace, monospace" },
        xaxis: {
          title: { text: `Elapsed Flight Time (s) — ${sessionId} (${fmtDuration(durationS)})`, font: { size: 10.5 } },
          range: [0, xMax],
          gridcolor: plotGrid,
          zerolinecolor: plotGrid,
        },
        yaxis: { title: { text: "Value", font: { size: 10 } }, gridcolor: plotGrid, zerolinecolor: plotGrid, autorange: true },
        legend: { orientation: "h", x: 0, y: 1.18, yanchor: "bottom", bgcolor: "rgba(0,0,0,0)", font: { size: 10, color: plotText } },
        hovermode: "x unified",
        shapes,
        annotations,
      },
      { responsive: true, displaylogo: false }
    );
  }, [
    viewMode,
    selectedChannels,
    sortedSamples,
    relTimes,
    utcTimes,
    riskProgression,
    t0,
    durationS,
    sessionId,
    shapes,
    annotations,
    plotBg,
    plotGrid,
    plotText,
  ]);

  // 2D Ground Track plot colored by altitude + alert locations
  useEffect(() => {
    const el = trackPlotRef.current;
    if (!el || validTrackPoints.length === 0) return;

    const alts = validTrackPoints.map((p) => Number(p.rel_alt ?? 0));
    const startPt = validTrackPoints[0];
    const endPt = validTrackPoints[validTrackPoints.length - 1];

    const alertLons: number[] = [];
    const alertLats: number[] = [];
    const alertLabels: string[] = [];
    for (const al of alerts) {
      const sp = nearestSample(validTrackPoints, al.timestamp);
      if (!sp || typeof sp.lat !== "number" || typeof sp.lon !== "number") continue;
      alertLons.push(sp.lon);
      alertLats.push(sp.lat);
      alertLabels.push(`${al.rule_id || "ALERT"} (${al.severity}) · ${fmtIst(al.timestamp)}`);
    }

    const traces: Record<string, unknown>[] = [
      {
        type: "scatter",
        mode: "lines+markers",
        name: "Ground Track",
        x: validTrackPoints.map((p) => p.lon),
        y: validTrackPoints.map((p) => p.lat),
        line: { color: isLight ? "#0284c7" : "#38bdf8", width: 2 },
        marker: {
          size: 3.5,
          color: alts,
          colorscale: "Viridis",
          showscale: true,
          colorbar: { title: { text: "Alt (m)", side: "right", font: { size: 9, color: plotText } }, thickness: 10, tickfont: { size: 9, color: plotText } },
        },
        customdata: validTrackPoints.map((p) => `${(p.rel_alt ?? 0).toFixed(2)} m · ${p.flight_mode || "—"} · ${fmtIst(p.timestamp)}`),
        hovertemplate: "Lon %{x:.5f}, Lat %{y:.5f}<br>%{customdata}<extra>Track</extra>",
      },
      {
        type: "scatter",
        mode: "markers",
        name: "Start",
        x: [startPt.lon],
        y: [startPt.lat],
        marker: { size: 9, color: "#10b981", symbol: "circle", line: { color: "#ffffff", width: 1.5 } },
        hovertemplate: `Start (${fmtIst(startPt.timestamp)})<extra></extra>`,
      },
      {
        type: "scatter",
        mode: "markers",
        name: "End",
        x: [endPt.lon],
        y: [endPt.lat],
        marker: { size: 9, color: "#0ea5e9", symbol: "square", line: { color: "#ffffff", width: 1.5 } },
        hovertemplate: `End (${fmtIst(endPt.timestamp)})<extra></extra>`,
      },
    ];

    if (alertLons.length > 0) {
      traces.push({
        type: "scatter",
        mode: "markers",
        name: `Alerts (${alertLons.length})`,
        x: alertLons,
        y: alertLats,
        text: alertLabels,
        marker: { size: 8, color: "#f43f5e", symbol: "diamond", line: { color: "#ffffff", width: 1 } },
        hovertemplate: "%{text}<br>Lon %{x:.5f}, Lat %{y:.5f}<extra>Alert</extra>",
      });
    }

    void Plotly.react(
      el,
      traces,
      {
        paper_bgcolor: plotBg,
        plot_bgcolor: plotBg,
        margin: { t: 32, r: 16, b: 44, l: 66 },
        font: { color: plotText, size: 9.5, family: "ui-monospace, monospace" },
        xaxis: { title: { text: "Longitude", font: { size: 9.5 } }, gridcolor: plotGrid, zerolinecolor: plotGrid },
        yaxis: { title: { text: "Latitude", font: { size: 9.5 } }, gridcolor: plotGrid, zerolinecolor: plotGrid, scaleanchor: "x", scaleratio: 1 },
        legend: { orientation: "h", x: 0, y: 1.12, bgcolor: "rgba(0,0,0,0)", font: { size: 9.5, color: plotText } },
      },
      { responsive: true, displaylogo: false }
    );
  }, [validTrackPoints, alerts, isLight, plotBg, plotGrid, plotText]);

  // Clean up Plotly instances on unmount
  useEffect(() => {
    const mainEl = mainPlotRef.current;
    const trackEl = trackPlotRef.current;
    return () => {
      if (mainEl) Plotly.purge(mainEl);
      if (trackEl) Plotly.purge(trackEl);
    };
  }, []);

  const toggleChannel = (id: string) => {
    setViewMode("overlay");
    setSelectedChannels((prev) => (prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id]));
  };

  if (loading && sortedSamples.length === 0) {
    return (
      <div className="soc-surface p-6 text-center text-xs text-slate-400">
        Loading full-duration sensor telemetry for {sessionId}...
      </div>
    );
  }

  if (sortedSamples.length === 0) {
    return (
      <div className="soc-surface p-6 text-center text-xs text-slate-400">
        No telemetry samples recorded for {sessionId} — sensor plots require recorded flight samples.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="soc-surface overflow-hidden">
        {/* Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#1f2a40] px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold text-white">
              <Activity size={14} className="text-sky-400" />
              Post-Flight Sensor Plots
            </h3>
            <span className="rounded-md border border-slate-700 bg-[#060b16] px-2 py-0.5 font-mono text-[10px] text-slate-300">
              {fmtDuration(durationS)} · {sortedSamples.length.toLocaleString()} samples
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center rounded-lg border border-slate-700 bg-[#060b16] p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setViewMode("subplots")}
                className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition ${
                  viewMode === "subplots" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <LayoutGrid size={12} /> Stacked Subplots
              </button>
              <button
                type="button"
                onClick={() => setViewMode("overlay")}
                className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition ${
                  viewMode === "overlay" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <Layers size={12} /> Channel Overlay
              </button>
            </div>

            <button
              type="button"
              onClick={() => setShowModes((v) => !v)}
              className={`rounded-lg border px-2.5 py-1 font-mono text-[10px] font-semibold transition ${
                showModes
                  ? "border-sky-500/45 bg-sky-500/15 text-sky-300"
                  : "border-slate-700 bg-[#060b16] text-slate-400"
              }`}
            >
              Modes ({modeTransitions.length})
            </button>
            <button
              type="button"
              onClick={() => setShowAlerts((v) => !v)}
              className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 font-mono text-[10px] font-semibold transition ${
                showAlerts
                  ? "border-rose-500/45 bg-rose-500/15 text-rose-300"
                  : "border-slate-700 bg-[#060b16] text-slate-400"
              }`}
            >
              <ShieldAlert size={11} /> Alerts ({alerts.length})
            </button>
          </div>
        </div>

        {/* Channel Picker (visible in Overlay mode or quick jump via presets) */}
        <div className="flex flex-wrap items-center gap-1.5 border-b border-[#1f2a40] px-4 py-2.5">
          <span className="mr-1 font-mono text-[10px] uppercase tracking-wide text-slate-400">Presets:</span>
          {PRESETS.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => {
                setViewMode("overlay");
                setSelectedChannels(p.channels);
              }}
              className="rounded-md border border-slate-700 bg-[#060b16] px-2 py-0.5 text-[10px] font-medium text-slate-300 transition hover:border-sky-400 hover:text-sky-300"
            >
              {p.label}
            </button>
          ))}
          {viewMode === "overlay" && (
            <div className="mt-1 flex w-full flex-wrap gap-1 pt-1">
              {CHANNELS.map((c) => {
                const active = selectedChannels.includes(c.id);
                return (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => toggleChannel(c.id)}
                    className={`rounded-md border px-2 py-0.5 font-mono text-[10px] transition ${
                      active
                        ? "border-sky-400 bg-sky-500/20 text-sky-200"
                        : "border-slate-800 bg-[#060b16] text-slate-400 hover:border-slate-600"
                    }`}
                  >
                    <span
                      className="mr-1 inline-block h-1.5 w-1.5 rounded-full"
                      style={{ backgroundColor: c.color }}
                    />
                    {c.label}
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Main Synchronized Plotly Chart */}
        <div className="p-3">
          <div
            ref={mainPlotRef}
            className="w-full"
            style={{ height: viewMode === "subplots" ? "640px" : "360px" }}
          />
          <p className="mt-1 text-center font-mono text-[10px] text-slate-400">
            Drag to zoom any time window across all sensors · Double-click to reset full flight duration ({fmtDuration(durationS)}) · Camera icon exports PNG
          </p>
        </div>
      </div>

      {/* 2D Ground Track + Sensor Min/Max/Avg Summary */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="soc-surface overflow-hidden lg:col-span-6">
          <div className="flex items-center justify-between border-b border-[#1f2a40] px-4 py-2.5">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold text-white">
              <MapPin size={13} className="text-sky-400" /> Flight Ground Track (Colored by Altitude)
            </h3>
            <span className="font-mono text-[10px] text-slate-400">{validTrackPoints.length} GPS pts</span>
          </div>
          {validTrackPoints.length === 0 ? (
            <div className="flex h-64 items-center justify-center p-4 text-xs text-slate-400">
              No valid GPS coordinates recorded for this flight.
            </div>
          ) : (
            <div className="p-2">
              <div ref={trackPlotRef} className="h-[296px] w-full" />
            </div>
          )}
        </div>

        <div className="soc-surface overflow-hidden lg:col-span-6">
          <div className="flex items-center justify-between border-b border-[#1f2a40] px-4 py-2.5">
            <h3 className="text-xs font-semibold text-white">Sensor Range Summary (Full Flight)</h3>
            <span className="font-mono text-[10px] text-slate-400">Exact unsampled values</span>
          </div>
          <div className="max-h-[290px] overflow-auto">
            <table className="soc-table font-mono text-[11px]">
              <thead className="sticky top-0 z-10 bg-[#0b1220]">
                <tr>
                  <th>Sensor</th>
                  <th className="text-right">Min</th>
                  <th className="text-right">Avg</th>
                  <th className="text-right">Max</th>
                  <th className="text-right">Unit</th>
                </tr>
              </thead>
              <tbody>
                {sensorStats.map((st) => (
                  <tr key={st.id}>
                    <td className="whitespace-nowrap font-sans font-medium text-slate-200">
                      <span
                        className="mr-1.5 inline-block h-2 w-2 rounded-full"
                        style={{ backgroundColor: st.color }}
                      />
                      {st.label}
                    </td>
                    <td className="text-right tabular-nums text-slate-300">{st.min.toFixed(2)}</td>
                    <td className="text-right tabular-nums text-slate-400">{st.avg.toFixed(2)}</td>
                    <td className="text-right tabular-nums font-semibold text-sky-300">{st.max.toFixed(2)}</td>
                    <td className="text-right text-slate-400">{st.unit || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
