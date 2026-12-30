import React, { useEffect, useMemo, useRef, useState } from "react";
import Plotly from "plotly.js-dist-min";
import { Download, LayoutGrid, Layers, Maximize2, Play, Radio, Square, TrendingUp } from "lucide-react";
import type { FlightStateSnapshot, MAVProxyTelemetryPayload, SecurityAlert } from "../types/soc";

interface Props {
  mavproxy?: MAVProxyTelemetryPayload;
  flight?: FlightStateSnapshot;
  alerts: SecurityAlert[];
  onOpenLifecycle?: () => void;
  theme?: "dark" | "light";
  onAction: (label: string, url: string, body?: unknown) => Promise<void>;
  busyAction: string;
}

interface ChannelSpec {
  id: string;
  msg: string;
  field: string;
  label: string;
  color: string;
}

const CHANNEL_GROUPS: { msg: string; fields: { field: string; label: string; color: string }[] }[] = [
  {
    msg: "ATTITUDE",
    fields: [
      { field: "roll_deg", label: "Roll (°)", color: "#38bdf8" },
      { field: "pitch_deg", label: "Pitch (°)", color: "#f472b6" },
      { field: "yaw_deg", label: "Yaw (°)", color: "#a78bfa" },
      { field: "rollspeed_dps", label: "Roll Rate (°/s)", color: "#22d3ee" },
      { field: "pitchspeed_dps", label: "Pitch Rate (°/s)", color: "#fb7185" },
    ],
  },
  {
    msg: "RAW_IMU",
    fields: [
      { field: "acc_x", label: "Accel X (m/s²)", color: "#38bdf8" },
      { field: "acc_y", label: "Accel Y (m/s²)", color: "#34d399" },
      { field: "acc_z", label: "Accel Z (m/s²)", color: "#fb7185" },
      { field: "gyro_x", label: "Gyro X (°/s)", color: "#facc15" },
      { field: "gyro_y", label: "Gyro Y (°/s)", color: "#c084fc" },
      { field: "gyro_z", label: "Gyro Z (°/s)", color: "#fb923c" },
    ],
  },
  {
    msg: "GLOBAL_POSITION_INT",
    fields: [
      { field: "alt_m", label: "GPS Alt AMSL (m)", color: "#38bdf8" },
      { field: "rel_alt_m", label: "Rel Alt AGL (m)", color: "#34d399" },
      { field: "ground_speed_ms", label: "NED Speed (m/s)", color: "#facc15" },
      { field: "vz_ms", label: "Vz Down (m/s)", color: "#fb923c" },
    ],
  },
  {
    msg: "SCALED_PRESSURE",
    fields: [
      { field: "baro_alt_m", label: "Baro Alt (m)", color: "#f43f5e" },
      { field: "press_abs_hpa", label: "Pressure (hPa)", color: "#94a3b8" },
      { field: "temperature_c", label: "Baro Temp (°C)", color: "#fbbf24" },
    ],
  },
  {
    msg: "VFR_HUD",
    fields: [
      { field: "groundspeed", label: "HUD Groundspeed (m/s)", color: "#38bdf8" },
      { field: "airspeed", label: "HUD Airspeed (m/s)", color: "#2dd4bf" },
      { field: "climb", label: "Climb Rate (m/s)", color: "#a3e635" },
      { field: "throttle", label: "Throttle (%)", color: "#f97316" },
    ],
  },
  {
    msg: "SYS_STATUS",
    fields: [
      { field: "voltage_v", label: "Battery Voltage (V)", color: "#22c55e" },
      { field: "current_a", label: "Battery Current (A)", color: "#f59e0b" },
      { field: "remaining_pct", label: "Battery Remaining (%)", color: "#06b6d4" },
      { field: "cpu_load_pct", label: "FC CPU Load (%)", color: "#c084fc" },
    ],
  },
  {
    msg: "GPS_RAW_INT",
    fields: [
      { field: "satellites", label: "Satellites Visible", color: "#34d399" },
      { field: "hdop", label: "HDOP", color: "#f87171" },
      { field: "fix_type", label: "GPS Fix Type", color: "#60a5fa" },
    ],
  },
  {
    msg: "VIBRATION",
    fields: [
      { field: "vibe_x", label: "Vibration X", color: "#38bdf8" },
      { field: "vibe_y", label: "Vibration Y", color: "#facc15" },
      { field: "vibe_z", label: "Vibration Z", color: "#fb7185" },
    ],
  },
  {
    msg: "EKF_STATUS_REPORT",
    fields: [
      { field: "velocity_var", label: "Velocity Var", color: "#38bdf8" },
      { field: "pos_horiz_var", label: "Pos Horiz Var", color: "#34d399" },
      { field: "pos_vert_var", label: "Pos Vert Var", color: "#f472b6" },
      { field: "compass_var", label: "Compass Var", color: "#f59e0b" },
    ],
  },
  {
    msg: "SERVO_OUTPUT_RAW",
    fields: [
      { field: "servo1", label: "Motor 1 PWM", color: "#38bdf8" },
      { field: "servo2", label: "Motor 2 PWM", color: "#34d399" },
      { field: "servo3", label: "Motor 3 PWM", color: "#fbbf24" },
      { field: "servo4", label: "Motor 4 PWM", color: "#f472b6" },
    ],
  },
  {
    msg: "RC_CHANNELS",
    fields: [
      { field: "ch1", label: "RC1 Roll", color: "#38bdf8" },
      { field: "ch2", label: "RC2 Pitch", color: "#a78bfa" },
      { field: "ch3", label: "RC3 Throttle", color: "#fb923c" },
      { field: "ch4", label: "RC4 Yaw", color: "#34d399" },
    ],
  },
  {
    msg: "NAV_CONTROLLER_OUTPUT",
    fields: [
      { field: "nav_roll", label: "Target Roll (°)", color: "#38bdf8" },
      { field: "nav_pitch", label: "Target Pitch (°)", color: "#f472b6" },
      { field: "alt_error", label: "Alt Error (m)", color: "#facc15" },
      { field: "xtrack_error", label: "XTrack Error (m)", color: "#fb7185" },
    ],
  },
  {
    msg: "LOCAL_POSITION_NED",
    fields: [
      { field: "x_m", label: "Local North X (m)", color: "#38bdf8" },
      { field: "y_m", label: "Local East Y (m)", color: "#34d399" },
      { field: "z_m", label: "Local Down Z (m)", color: "#fb7185" },
    ],
  },
];

const ALL_CHANNELS: Record<string, ChannelSpec> = {};
for (const g of CHANNEL_GROUPS) {
  for (const f of g.fields) {
    const id = `${g.msg}.${f.field}`;
    ALL_CHANNELS[id] = { id, msg: g.msg, field: f.field, label: `${g.msg} · ${f.label}`, color: f.color };
  }
}

const PRESETS: { id: string; label: string; channels: string[] }[] = [
  { id: "attitude", label: "Attitude (Roll / Pitch / Rates)", channels: ["ATTITUDE.roll_deg", "ATTITUDE.pitch_deg", "ATTITUDE.rollspeed_dps"] },
  { id: "imu", label: "IMU Accel X/Y/Z (RAW_IMU)", channels: ["RAW_IMU.acc_x", "RAW_IMU.acc_y", "RAW_IMU.acc_z"] },
  { id: "altitude", label: "GPS vs Baro Altitude & Climb", channels: ["GLOBAL_POSITION_INT.rel_alt_m", "SCALED_PRESSURE.baro_alt_m", "VFR_HUD.climb"] },
  { id: "velocity", label: "Navigation Speed & Throttle", channels: ["VFR_HUD.groundspeed", "VFR_HUD.airspeed", "GLOBAL_POSITION_INT.ground_speed_ms", "VFR_HUD.throttle"] },
  { id: "power", label: "Power, GNSS Sats & CPU", channels: ["SYS_STATUS.voltage_v", "SYS_STATUS.current_a", "GPS_RAW_INT.satellites", "SYS_STATUS.cpu_load_pct"] },
  { id: "motors", label: "Motors & RC PWM", channels: ["SERVO_OUTPUT_RAW.servo1", "SERVO_OUTPUT_RAW.servo2", "SERVO_OUTPUT_RAW.servo3", "SERVO_OUTPUT_RAW.servo4"] },
  { id: "ekf", label: "Vibration & EKF Variance", channels: ["VIBRATION.vibe_x", "VIBRATION.vibe_y", "VIBRATION.vibe_z", "EKF_STATUS_REPORT.pos_horiz_var"] },
];

export const MavproxyPlotterView: React.FC<Props> = ({ mavproxy, flight, alerts, onOpenLifecycle, theme = "dark", onAction, busyAction }) => {
  const isLight = theme === "light";
  const plotBg = isLight ? "#ffffff" : "#0b1220";
  const plotGrid = isLight ? "#e2e8f0" : "#1b263b";
  const plotText = isLight ? "#1e293b" : "#cbd5e1";
  const [viewMode, setViewMode] = useState<"subplots" | "overlay">("subplots");
  const [selectedChannels, setSelectedChannels] = useState<string[]>(PRESETS[0].channels);
  const [showModeAnnotations, setShowModeAnnotations] = useState<boolean>(true);
  const [showAlertAnnotations, setShowAlertAnnotations] = useState<boolean>(true);
  const [windowSeconds, setWindowSeconds] = useState<number>(60);
  const [activePreset, setActivePreset] = useState<string>(PRESETS[0].id);

  const mainPlotRef = useRef<HTMLDivElement | null>(null);
  const traj3dRef = useRef<HTMLDivElement | null>(null);
  const motorBarRef = useRef<HTMLDivElement | null>(null);
  const lastTrajSigRef = useRef<string>("");

  const status = mavproxy?.status;
  const series = mavproxy?.series ?? {};
  const latest = mavproxy?.latest ?? {};
  const modeEvents = mavproxy?.mode_events ?? [];

  const toggleChannel = (id: string) => {
    setViewMode("overlay");
    setActivePreset("custom");
    setSelectedChannels((prev) => (prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id]));
  };

  const applyPreset = (presetId: string) => {
    const p = PRESETS.find((item) => item.id === presetId);
    if (!p) return;
    setViewMode("overlay");
    setActivePreset(presetId);
    setSelectedChannels(p.channels);
  };

  const minPlotTs = useMemo(() => {
    if (windowSeconds <= 0) return 0;
    let maxT = 0;
    for (const rows of Object.values(series)) {
      const last = rows[rows.length - 1];
      if (last && typeof last.t === "number" && last.t > maxT) maxT = last.t;
    }
    return Math.max(0, maxT - windowSeconds);
  }, [series, windowSeconds]);

  const { shapes, annotations } = useMemo(() => {
    const outShapes: Record<string, unknown>[] = [];
    const outAnn: Record<string, unknown>[] = [];
    if (showModeAnnotations) {
      for (const me of modeEvents) {
        if (me.t < minPlotTs) continue;
        outShapes.push({ type: "line", x0: me.t, x1: me.t, yref: "paper", y0: 0, y1: 1, line: { color: "#38bdf8", width: 1, dash: "dot" } });
        outAnn.push({ x: me.t, y: 1, yref: "paper", text: me.mode, showarrow: false, font: { size: 9, color: "#7dd3fc" }, bgcolor: "rgba(15,23,42,0.85)", yanchor: "top" });
      }
    }
    if (showAlertAnnotations && series.ATTITUDE && series.ATTITUDE.length > 0) {
      const firstPt = series.ATTITUDE[0];
      const baseWallOffset = firstPt.ts - firstPt.t;
      for (const a of alerts.slice(0, 10)) {
        const relT = Number((a.timestamp - baseWallOffset).toFixed(2));
        if (relT < minPlotTs || relT < 0) continue;
        outShapes.push({ type: "line", x0: relT, x1: relT, yref: "paper", y0: 0, y1: 1, line: { color: "#ef4444", width: 1.2, dash: "dash" } });
        outAnn.push({ x: relT, y: 0.04, yref: "paper", text: a.rule_id, showarrow: false, font: { size: 9, color: "#fca5a5" }, bgcolor: "rgba(127,29,29,0.85)" });
      }
    }
    return { shapes: outShapes, annotations: outAnn.slice(-16) };
  }, [modeEvents, alerts, series.ATTITUDE, minPlotTs, showModeAnnotations, showAlertAnnotations]);

  // Synchronized Plotly Chart (either 4-panel Multi-Sensor Subplots OR Custom Channel Overlay)
  useEffect(() => {
    const el = mainPlotRef.current;
    if (!el) return;

    const traceFor = (cid: string, xaxis?: string, yaxis?: string) => {
      const spec = ALL_CHANNELS[cid];
      const rows = (series[spec.msg] || []).filter((r) => r.t >= minPlotTs);
      return {
        type: "scatter",
        mode: "lines",
        name: spec.label,
        x: rows.map((r) => r.t),
        y: rows.map((r) => r[spec.field]),
        line: { color: spec.color, width: 1.9 },
        ...(xaxis ? { xaxis } : {}),
        ...(yaxis ? { yaxis } : {}),
      };
    };

    if (viewMode === "subplots") {
      const traces = [
        traceFor("ATTITUDE.roll_deg", "x", "y"),
        traceFor("ATTITUDE.pitch_deg", "x", "y"),
        traceFor("GLOBAL_POSITION_INT.rel_alt_m", "x", "y2"),
        traceFor("SCALED_PRESSURE.baro_alt_m", "x", "y2"),
        traceFor("RAW_IMU.acc_x", "x", "y3"),
        traceFor("RAW_IMU.acc_y", "x", "y3"),
        traceFor("SYS_STATUS.voltage_v", "x", "y4"),
        traceFor("GPS_RAW_INT.satellites", "x", "y4"),
      ];

      void Plotly.react(
        el,
        traces,
        {
          paper_bgcolor: plotBg,
          plot_bgcolor: plotBg,
          grid: { rows: 4, columns: 1, subplots: [["xy"], ["xy2"], ["xy3"], ["xy4"]], roworder: "top to bottom" },
          margin: { t: 92, r: 22, b: 44, l: 58 },
          font: { color: plotText, size: 10, family: "ui-monospace, monospace" },
          xaxis: { title: "Flight Time (s)", gridcolor: plotGrid, anchor: "y4" },
          yaxis: { title: "Att (°)", gridcolor: plotGrid, domain: [0.77, 0.99] },
          yaxis2: { title: "Alt (m)", gridcolor: plotGrid, domain: [0.51, 0.72] },
          yaxis3: { title: "IMU (m/s²)", gridcolor: plotGrid, domain: [0.25, 0.46] },
          yaxis4: { title: "Volt / Sats", gridcolor: plotGrid, domain: [0.0, 0.20] },
          legend: {
            orientation: "h",
            x: 0,
            y: 1.24,
            yanchor: "top",
            bgcolor: "rgba(0,0,0,0)",
            font: { size: 10, color: plotText },
          },
          hovermode: "x unified",
          shapes,
          annotations,
        },
        { responsive: true, displaylogo: false }
      );
      return;
    }

    const traces = selectedChannels.filter((cid) => Boolean(ALL_CHANNELS[cid])).map((cid) => traceFor(cid));
    void Plotly.react(
      el,
      traces.length > 0 ? traces : [{ type: "scatter", x: [0], y: [0], name: "Select sensor channels" }],
      {
        paper_bgcolor: plotBg,
        plot_bgcolor: plotBg,
        margin: { t: 54, r: 22, b: 42, l: 58 },
        font: { color: plotText, size: 11, family: "ui-monospace, monospace" },
        xaxis: { title: "Flight Time (s)", gridcolor: plotGrid, zerolinecolor: plotGrid },
        yaxis: { gridcolor: plotGrid, zerolinecolor: plotGrid, autorange: true },
        legend: { orientation: "h", x: 0, y: 1.15, bgcolor: "rgba(0,0,0,0)", font: { color: plotText } },
        hovermode: "x unified",
        shapes,
        annotations,
      },
      { responsive: true, displaylogo: false }
    );
  }, [viewMode, selectedChannels, series, minPlotTs, shapes, annotations, plotBg, plotGrid, plotText]);

  // Interactive 3D Trajectory Plot (redraw only when GPS point sequence changes)
  useEffect(() => {
    const el = traj3dRef.current;
    if (!el) return;
    const pts = series.GLOBAL_POSITION_INT || [];
    const lastPt = pts[pts.length - 1];
    const sig = `${pts.length}:${lastPt ? `${lastPt.t}:${lastPt.rel_alt_m}` : ""}:${plotBg}`;
    if (sig === lastTrajSigRef.current) return;
    lastTrajSigRef.current = sig;
    void Plotly.react(
      el,
      [
        {
          type: "scatter3d",
          mode: "lines+markers",
          name: "3D Flight Track",
          x: pts.map((p) => p.lon),
          y: pts.map((p) => p.lat),
          z: pts.map((p) => p.rel_alt_m),
          line: { color: "#0070ba", width: 4 },
          marker: { size: 3, color: pts.map((p) => p.rel_alt_m), colorscale: "Viridis" },
        },
      ],
      {
        paper_bgcolor: plotBg,
        margin: { t: 10, r: 8, b: 8, l: 8 },
        font: { color: plotText, size: 10 },
        scene: {
          bgcolor: plotBg,
          xaxis: { title: "Lon", gridcolor: plotGrid },
          yaxis: { title: "Lat", gridcolor: plotGrid },
          zaxis: { title: "Rel Alt (m)", gridcolor: plotGrid },
        },
      },
      { responsive: true, displaylogo: false }
    );
  }, [series.GLOBAL_POSITION_INT, plotBg, plotGrid, plotText]);

  // Live Motor Output PWM Bar Chart
  useEffect(() => {
    const el = motorBarRef.current;
    if (!el) return;
    const s = latest.SERVO_OUTPUT_RAW;
    const values = s ? [s.servo1 || 0, s.servo2 || 0, s.servo3 || 0, s.servo4 || 0] : [0, 0, 0, 0];
    void Plotly.react(
      el,
      [
        {
          type: "bar",
          x: ["Motor 1", "Motor 2", "Motor 3", "Motor 4"],
          y: values,
          marker: { color: ["#38bdf8", "#34d399", "#fbbf24", "#f472b6"] },
          text: values.map((v) => `${v} µs`),
          textposition: "auto",
        },
      ],
      {
        paper_bgcolor: plotBg,
        plot_bgcolor: plotBg,
        margin: { t: 20, r: 16, b: 36, l: 48 },
        font: { color: plotText, size: 11, family: "ui-monospace, monospace" },
        yaxis: { title: "PWM (µs)", range: [800, 2100], gridcolor: plotGrid },
      },
      { responsive: true, displaylogo: false }
    );
  }, [latest.SERVO_OUTPUT_RAW, plotBg, plotGrid, plotText]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-socborder bg-socpanel p-3.5">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <TrendingUp size={16} className="text-sky-400" />
            <h2 className="text-sm font-bold text-white">
              Live Flight Sensor Plots
            </h2>
            <span
              className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${
                status?.is_running
                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                  : "border-rose-500/40 bg-rose-500/15 text-rose-300"
              }`}
            >
              {status?.is_running ? `Streaming · ${status.message_rate_hz} msg/s` : "Paused"}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Streaming live sensors via MAVProxy · {status?.message_count ?? 0} samples · Log file{" "}
            {((status?.tlog_bytes ?? 0) / 1024).toFixed(1)} KB · Mode: {status?.heartbeat?.mode || "Waiting"}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex rounded-lg border border-slate-700 bg-slate-950 p-0.5 text-xs">
            <button
              onClick={() => setViewMode("subplots")}
              className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 font-medium ${
                viewMode === "subplots" ? "bg-sky-600 text-white" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <LayoutGrid size={12} /> 4-Panel View
            </button>
            <button
              onClick={() => setViewMode("overlay")}
              className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 font-medium ${
                viewMode === "overlay" ? "bg-sky-600 text-white" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Maximize2 size={12} /> Custom Overlay
            </button>
          </div>

          <button
            disabled={!!busyAction}
            onClick={() => void onAction("Start Flight Telemetry", "/api/ids/mavproxy/start")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/50 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
          >
            <Play size={13} /> {status?.is_running ? "Restart Stream" : "Start Stream"}
          </button>
          <button
            disabled={!!busyAction || !status?.is_running}
            onClick={() => void onAction("Stop Flight Telemetry", "/api/ids/mavproxy/stop")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-semibold text-slate-300 hover:border-rose-400 disabled:opacity-40"
          >
            <Square size={12} /> Stop
          </button>
          <a
            href="/api/ids/mavproxy/live.tlog"
            className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/50 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 hover:bg-sky-500/25"
          >
            <Download size={13} /> Download Flight Log (.tlog)
          </a>
        </div>
      </div>

      {flight && !flight.session_active && (
        <div className="soc-surface flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center gap-2 text-slate-300">
            <span className="rounded border border-[#26344f] bg-[#0b1220] px-2 py-0.5 font-mono text-[10px] font-bold text-slate-200">
              {flight.display_status}
            </span>
            <span>
              {(status?.message_count ?? 0) > 0
                ? `Showing buffered flight waveform (${status?.message_count ?? 0} samples). Drone is currently IDLE — live recording resumes on next arm.`
                : "No active flight session. Telemetry plots populate automatically once the drone arms."}
            </span>
          </div>
          {onOpenLifecycle && (
            <button onClick={onOpenLifecycle} className="soc-btn-ghost shrink-0">
              View Flight Sessions &amp; Reports →
            </button>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <aside className="max-h-[700px] overflow-y-auto rounded-xl border border-socborder bg-soccard p-3.5 xl:col-span-3">
          <div className="mb-2 flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-bold text-slate-200">
              <Layers size={14} className="text-sky-400" /> Available Sensors
            </span>
            <span className="font-mono text-[11px] text-sky-300">{selectedChannels.length} picked</span>
          </div>

          <div className="mb-3 space-y-1">
            {PRESETS.map((p) => (
              <button
                key={p.id}
                onClick={() => applyPreset(p.id)}
                className={`w-full rounded-lg border px-2.5 py-1.5 text-left text-xs font-medium transition ${
                  viewMode === "overlay" && activePreset === p.id
                    ? "border-sky-400 bg-sky-500/15 text-sky-200"
                    : "border-slate-800 bg-slate-900/60 text-slate-300 hover:border-slate-600"
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>

          <div className="space-y-2 border-t border-slate-800 pt-2.5">
            {CHANNEL_GROUPS.map((grp) => {
              const latestRow = latest[grp.msg];
              const count = (series[grp.msg] || []).length;
              return (
                <div key={grp.msg} className="rounded-lg border border-slate-800/80 bg-[#091020] p-2">
                  <div className="mb-1 flex items-center justify-between text-[11px] font-bold text-slate-200">
                    <span className="font-mono">{grp.msg}</span>
                    <span className="font-mono text-[10px] text-slate-500">{count} pts</span>
                  </div>
                  <div className="space-y-1">
                    {grp.fields.map((f) => {
                      const cid = `${grp.msg}.${f.field}`;
                      const checked = selectedChannels.includes(cid);
                      const val = latestRow ? latestRow[f.field] : undefined;
                      return (
                        <label
                          key={cid}
                          className="flex cursor-pointer items-center justify-between rounded px-1.5 py-0.5 text-[11px] hover:bg-slate-800/60"
                        >
                          <span className="flex items-center gap-1.5 text-slate-300">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleChannel(cid)}
                              className="accent-sky-400"
                            />
                            <span className="h-2 w-2 rounded-full" style={{ backgroundColor: f.color }} />
                            <span>{f.label}</span>
                          </span>
                          <span className="font-mono text-[10px] text-slate-400">
                            {typeof val === "number" ? val.toFixed(2) : "—"}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
        </aside>

        <div className="space-y-4 xl:col-span-9">
          <div className="rounded-xl border border-socborder bg-soccard p-3.5">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-bold text-white">
                <Radio size={14} className="text-emerald-400" />
                {viewMode === "subplots"
                  ? "Live Flight Sensors (Attitude, Altitude, IMU, Power & GPS)"
                  : "Selected Sensor Curves"}
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <label className="flex items-center gap-1.5 text-slate-300">
                  <input
                    type="checkbox"
                    checked={showModeAnnotations}
                    onChange={(e) => setShowModeAnnotations(e.target.checked)}
                    className="accent-sky-400"
                  />
                  Flight Mode Changes
                </label>
                <label className="flex items-center gap-1.5 text-slate-300">
                  <input
                    type="checkbox"
                    checked={showAlertAnnotations}
                    onChange={(e) => setShowAlertAnnotations(e.target.checked)}
                    className="accent-rose-500"
                  />
                  Attack Alerts
                </label>
                <select
                  value={windowSeconds}
                  onChange={(e) => setWindowSeconds(Number(e.target.value))}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200"
                >
                  <option value={30}>Last 30s</option>
                  <option value={60}>Last 60s</option>
                  <option value={120}>Last 120s</option>
                  <option value={0}>Full Session</option>
                </select>
              </div>
            </div>
            <div ref={mainPlotRef} className={viewMode === "subplots" ? "h-[540px] w-full" : "h-[380px] w-full"} />
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-socborder bg-soccard p-3.5">
              <div className="mb-1 text-xs font-bold text-white">3D Flight Path</div>
              <div ref={traj3dRef} className="h-[250px] w-full" />
            </div>
            <div className="rounded-xl border border-socborder bg-soccard p-3.5">
              <div className="mb-1 text-xs font-bold text-white">Live Motor Outputs</div>
              <div ref={motorBarRef} className="h-[250px] w-full" />
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
