import React, { useMemo } from "react";
import type { MAVEvent, MetricSample, TelemetrySnapshot } from "../types/soc";

export const LiveWaveformChart: React.FC<{ history: MetricSample[] }> = ({ history }) => {
  const width = 520;
  const height = 160;

  const { epsPath, riskPath, maxEps } = useMemo(() => {
    const pts = history.length > 1 ? history : [{ t: 0, eps: 0, risk: 0, alerts: 0 }, { t: 1, eps: 0, risk: 0, alerts: 0 }];
    const peakEps = Math.max(10, ...pts.map((p) => p.eps));
    const stepX = (width - 28) / Math.max(pts.length - 1, 1);

    const toEps = pts.map((p, idx) => {
      const x = 14 + idx * stepX;
      const y = height - 18 - (Math.min(p.eps, peakEps) / peakEps) * (height - 36);
      return `${idx === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
    });

    const toRisk = pts.map((p, idx) => {
      const x = 14 + idx * stepX;
      const y = height - 18 - (Math.min(Math.max(p.risk, 0), 100) / 100) * (height - 36);
      return `${idx === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
    });

    return { epsPath: toEps.join(" "), riskPath: toRisk.join(" "), maxEps: peakEps };
  }, [history]);

  const latest = history[history.length - 1];

  return (
    <div className="rounded-xl border border-slate-800 bg-[#080e1d] p-3">
      <div className="mb-2 flex items-center justify-between text-xs text-slate-400">
        <span className="font-semibold text-slate-200">
          Telemetry Activity
        </span>
        <div className="flex items-center gap-3 font-mono">
          <span className="text-sky-400">● {latest?.eps?.toFixed(1) ?? "0.0"} msgs/s (peak {maxEps.toFixed(0)})</span>
          <span className="text-rose-400">● Risk {latest?.risk?.toFixed(0) ?? "0"}/100</span>
        </div>
      </div>
      <svg viewBox={`0 0 ${width} ${height}`} className="h-36 w-full">
        {[0.25, 0.5, 0.75].map((f) => (
          <line key={f} x1={12} y1={height * f} x2={width - 12} y2={height * f} stroke="#17243f" strokeDasharray="3 4" />
        ))}
        <path d={epsPath} fill="none" stroke="#38bdf8" strokeWidth="2.2" />
        <path d={riskPath} fill="none" stroke="#f43f5e" strokeWidth="2" strokeDasharray="4 2" />
      </svg>
    </div>
  );
};

export const AttitudeHorizon: React.FC<{ telemetry: TelemetrySnapshot | null }> = ({ telemetry }) => {
  const roll = telemetry?.attitude?.roll ?? 0;
  const pitch = telemetry?.attitude?.pitch ?? 0;
  const heading = telemetry?.heading ?? 0;

  return (
    <div className="flex flex-col items-center gap-3 rounded-xl border border-slate-800/80 bg-[#080f1e] p-3 sm:flex-row xl:flex-col 2xl:flex-row">
      <svg viewBox="0 0 120 120" className="h-20 w-20 shrink-0">
        <defs>
          <clipPath id="horizonClip">
            <circle cx="60" cy="60" r="52" />
          </clipPath>
        </defs>
        <g clipPath="url(#horizonClip)">
          <g transform={`translate(60 60) rotate(${(-roll).toFixed(1)}) translate(0 ${Math.max(-30, Math.min(30, pitch * 1.4)).toFixed(1)})`}>
            <rect x="-100" y="-120" width="200" height="120" fill="#075985" opacity="0.65" />
            <rect x="-100" y="0" width="200" height="120" fill="#451a03" opacity="0.7" />
            <line x1="-90" y1="0" x2="90" y2="0" stroke="#7dd3fc" strokeWidth="1.8" />
          </g>
        </g>
        <circle cx="60" cy="60" r="52" fill="none" stroke="#334155" strokeWidth="2" />
        <path d="M40 60 L53 60 L60 65 L67 60 L80 60" fill="none" stroke="#facc15" strokeWidth="2.2" />
      </svg>
      <div className="grid w-full flex-1 grid-cols-2 gap-2.5 font-mono text-xs">
        <div className="rounded-lg border border-slate-800/70 bg-[#0d1526] px-3 py-2">
          <div className="text-[10px] font-sans text-slate-400">Tilt (Roll / Pitch)</div>
          <div className="mt-0.5 whitespace-nowrap text-slate-100">{roll.toFixed(1)}° / {pitch.toFixed(1)}°</div>
        </div>
        <div className="rounded-lg border border-slate-800/70 bg-[#0d1526] px-3 py-2">
          <div className="text-[10px] font-sans text-slate-400">Heading</div>
          <div className="mt-0.5 whitespace-nowrap text-slate-100">{heading.toFixed(0)}°</div>
        </div>
        <div className="rounded-lg border border-slate-800/70 bg-[#0d1526] px-3 py-2">
          <div className="text-[10px] font-sans text-slate-400">Speed &amp; Climb</div>
          <div className="mt-0.5 whitespace-nowrap text-sky-300">
            {(telemetry?.groundspeed ?? 0).toFixed(1)} m/s · {(telemetry?.climb_rate ?? 0).toFixed(1)}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800/70 bg-[#0d1526] px-3 py-2">
          <div className="text-[10px] font-sans text-slate-400">Battery &amp; GPS</div>
          <div className="mt-0.5 whitespace-nowrap text-emerald-300">
            {telemetry?.battery?.voltage != null ? `${telemetry.battery.voltage.toFixed(1)}V` : "—"} · {telemetry?.gps_quality?.satellites ?? "—"} sats
          </div>
        </div>
      </div>
    </div>
  );
};

export const FlightRadarTrack: React.FC<{
  events: MAVEvent[];
  telemetry: TelemetrySnapshot | null;
  attackerIps: Set<string>;
}> = ({ events, telemetry, attackerIps }) => {
  const width = 520;
  const height = 210;

  const coords = useMemo(() => {
    const out: { lat: number; lon: number; ip: string }[] = [];
    for (const ev of events) {
      if (ev.position && ev.position.lat != null && ev.position.lon != null) {
        out.push({ lat: ev.position.lat, lon: ev.position.lon, ip: ev.source_ip || "127.0.0.1" });
      }
    }
    if (telemetry?.position?.lat != null && telemetry?.position?.lon != null) {
      out.push({
        lat: telemetry.position.lat,
        lon: telemetry.position.lon,
        ip: telemetry.last_source_ip || "10.13.0.3",
      });
    }
    return out;
  }, [events, telemetry]);

  if (coords.length === 0) {
    return (
      <div className="flex h-52 items-center justify-center rounded-xl border border-slate-800 bg-[#080e1d] text-xs text-slate-400">
        Waiting for MAVLink GPS coordinates...
      </div>
    );
  }

  const lats = coords.map((p) => p.lat);
  const lons = coords.map((p) => p.lon);
  const minLat = Math.min(...lats);
  const maxLat = Math.max(...lats);
  const minLon = Math.min(...lons);
  const maxLon = Math.max(...lons);
  const spanLat = Math.max(maxLat - minLat, 0.002);
  const spanLon = Math.max(maxLon - minLon, 0.002);

  const projected = coords.map((p) => ({
    ...p,
    x: 24 + ((p.lon - minLon) / spanLon) * (width - 48),
    y: height - 24 - ((p.lat - minLat) / spanLat) * (height - 48),
  }));
  const pathStr = projected.map((p, idx) => `${idx === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const latest = projected[projected.length - 1];

  return (
    <div className="rounded-xl border border-slate-800 bg-[#080e1d] p-2">
      <svg viewBox={`0 0 ${width} ${height}`} className="h-48 w-full">
        {[0.25, 0.5, 0.75].map((f) => (
          <g key={f}>
            <line x1={0} y1={height * f} x2={width} y2={height * f} stroke="#132038" strokeDasharray="3 4" />
            <line x1={width * f} y1={0} x2={width * f} y2={height} stroke="#132038" strokeDasharray="3 4" />
          </g>
        ))}
        <path d={pathStr} fill="none" stroke="#38bdf8" strokeWidth="2" strokeOpacity="0.7" />
        {projected.map((p, i) => (
          <circle
            key={i}
            cx={p.x}
            cy={p.y}
            r={3.2}
            fill={attackerIps.has(p.ip) && p.ip !== "10.13.0.3" ? "#ef4444" : "#38bdf8"}
          />
        ))}
        <circle cx={latest.x} cy={latest.y} r={7.5} fill="none" stroke="#22c55e" strokeWidth="2" />
        <text x={12} y={18} fill="#94a3b8" fontSize="11" fontFamily="monospace">
          GPS: {telemetry?.position?.lat?.toFixed(5) ?? "—"}, {telemetry?.position?.lon?.toFixed(5) ?? "—"} · Alt:{" "}
          {telemetry?.position?.alt != null ? `${telemetry.position.alt.toFixed(1)}m` : "—"}
        </text>
      </svg>
    </div>
  );
};
