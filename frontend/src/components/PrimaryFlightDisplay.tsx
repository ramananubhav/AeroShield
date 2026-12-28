import React, { useEffect, useRef } from "react";
import type { TelemetrySnapshot } from "../types/soc";

interface Props {
  telemetry: TelemetrySnapshot | null;
}

const STALE_AFTER_S = 3.5;

type DialState = "LIVE" | "STALE" | "OFF";

function drawBezel(ctx: CanvasRenderingContext2D, cx: number, cy: number, r: number) {
  ctx.save();
  const outer = ctx.createRadialGradient(cx, cy, r * 0.85, cx, cy, r);
  outer.addColorStop(0, "#141920");
  outer.addColorStop(0.7, "#2e3640");
  outer.addColorStop(1, "#0b0f14");
  ctx.beginPath();
  ctx.arc(cx, cy, r, 0, Math.PI * 2);
  ctx.fillStyle = outer;
  ctx.fill();

  ctx.beginPath();
  ctx.arc(cx, cy, r * 0.9, 0, Math.PI * 2);
  ctx.fillStyle = "#0a0e13";
  ctx.fill();
  ctx.lineWidth = 1;
  ctx.strokeStyle = "#334155";
  ctx.stroke();
  ctx.restore();
}

function drawFlag(ctx: CanvasRenderingContext2D, cx: number, cy: number, state: DialState) {
  if (state === "LIVE") return;
  const label = state === "STALE" ? "STALE" : "OFF";
  ctx.save();
  ctx.fillStyle = state === "STALE" ? "#d97706" : "#dc2626";
  ctx.fillRect(cx - 20, cy - 8, 40, 16);
  ctx.fillStyle = "#ffffff";
  ctx.font = "700 9px ui-monospace, SFMono-Regular, monospace";
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(label, cx, cy + 0.5);
  ctx.restore();
}

function drawTitle(ctx: CanvasRenderingContext2D, cx: number, cy: number, r: number, title: string, value: string, pill = false) {
  ctx.save();
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  if (pill) {
    ctx.fillStyle = "rgba(2, 6, 23, 0.72)";
    ctx.fillRect(cx - 24, cy - r * 0.42 - 6, 48, 12);
    ctx.fillRect(cx - 26, cy + r * 0.48 - 7, 52, 14);
  }
  ctx.fillStyle = pill ? "#cbd5e1" : "#94a3b8";
  ctx.font = "600 8px ui-monospace, SFMono-Regular, monospace";
  ctx.fillText(title, cx, cy - r * 0.42);
  ctx.fillStyle = "#e2e8f0";
  ctx.font = "700 10px ui-monospace, SFMono-Regular, monospace";
  ctx.fillText(value, cx, cy + r * 0.48);
  ctx.restore();
}

function drawNeedle(ctx: CanvasRenderingContext2D, cx: number, cy: number, angleRad: number, len: number, color = "#f8fafc") {
  ctx.save();
  ctx.translate(cx, cy);
  ctx.rotate(angleRad);
  ctx.beginPath();
  ctx.moveTo(0, 8);
  ctx.lineTo(0, -len);
  ctx.strokeStyle = color;
  ctx.lineWidth = 2.2;
  ctx.lineCap = "round";
  ctx.stroke();
  ctx.beginPath();
  ctx.arc(0, 0, 3.2, 0, Math.PI * 2);
  ctx.fillStyle = "#cbd5e1";
  ctx.fill();
  ctx.restore();
}

/**
 * Six-pack Primary Flight Display ported from Aswasth's PrimaryFlightDisplay.java:
 * SPEED | ATTITUDE | ALTIMETER | TURN COORDINATOR | HEADING | VERTICAL SPEED
 */
export const PrimaryFlightDisplay: React.FC<Props> = ({ telemetry }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const prevHdgRef = useRef<{ hdg: number; ts: number; rate: number }>({ hdg: 0, ts: 0, rate: 0 });

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const dpr = Math.max(1, window.devicePixelRatio || 1);
    const cssW = 840;
    const cssH = 156;
    canvas.width = cssW * dpr;
    canvas.height = cssH * dpr;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);

    const nowS = Date.now() / 1000;
    const lastTs = telemetry?.last_event_time ?? 0;
    const hasRecent = lastTs > 0 && nowS - lastTs < STALE_AFTER_S;
    const baseState: DialState = lastTs === 0 ? "OFF" : hasRecent ? "LIVE" : "STALE";

    const hasAtt = telemetry?.attitude != null;
    const attState: DialState = !hasAtt ? "OFF" : baseState;
    const rollDeg = hasAtt ? (telemetry!.attitude!.roll * 180) / Math.PI : 0;
    const pitchDeg = hasAtt ? (telemetry!.attitude!.pitch * 180) / Math.PI : 0;

    const airspeed = telemetry?.airspeed;
    const gspeed = telemetry?.groundspeed;
    const hasSpeed = airspeed != null || gspeed != null;
    const speedVal = airspeed != null && airspeed > 0.1 ? airspeed : gspeed ?? 0;
    const speedLabel = airspeed != null && airspeed > 0.1 ? "ASPD" : "GSPD";
    const speedState: DialState = !hasSpeed ? "OFF" : baseState;

    const relAlt = telemetry?.relative_alt;
    const altState: DialState = relAlt == null ? "OFF" : baseState;
    const altVal = relAlt ?? 0;

    const climb = telemetry?.climb_rate;
    const vsiState: DialState = climb == null ? "OFF" : baseState;
    const vsiVal = climb ?? 0;

    const hdg = telemetry?.heading;
    const hdgState: DialState = hdg == null ? "OFF" : baseState;
    const hdgVal = hdg != null ? ((hdg % 360) + 360) % 360 : 0;

    if (hdg != null && lastTs > prevHdgRef.current.ts) {
      const dt = lastTs - prevHdgRef.current.ts;
      if (dt > 0.05 && dt < 2.0) {
        let delta = hdgVal - prevHdgRef.current.hdg;
        if (delta > 180) delta -= 360;
        if (delta < -180) delta += 360;
        prevHdgRef.current.rate = Math.max(-10, Math.min(10, delta / dt));
      }
      prevHdgRef.current.hdg = hdgVal;
      prevHdgRef.current.ts = lastTs;
    }
    const turnRate = hdgState === "LIVE" ? prevHdgRef.current.rate : 0;

    const r = 56;
    const cy = 66;
    const xs = [72, 210, 348, 486, 624, 762];

    // 1. SPEED (0..20 m/s)
    {
      const cx = xs[0];
      drawBezel(ctx, cx, cy, r);
      ctx.save();
      for (let i = 0; i <= 20; i += 2) {
        const a = -Math.PI * 0.75 + (i / 20) * Math.PI * 1.5;
        ctx.beginPath();
        ctx.moveTo(cx + Math.sin(a) * (r * 0.72), cy - Math.cos(a) * (r * 0.72));
        ctx.lineTo(cx + Math.sin(a) * (r * 0.84), cy - Math.cos(a) * (r * 0.84));
        ctx.strokeStyle = i % 4 === 0 ? "#e2e8f0" : "#64748b";
        ctx.lineWidth = i % 4 === 0 ? 1.5 : 1;
        ctx.stroke();
      }
      ctx.restore();
      drawTitle(ctx, cx, cy, r, speedLabel, speedState === "OFF" ? "—" : `${speedVal.toFixed(1)} m/s`);
      if (speedState !== "OFF") {
        const clamped = Math.max(0, Math.min(20, speedVal));
        const ang = -Math.PI * 0.75 + (clamped / 20) * Math.PI * 1.5;
        drawNeedle(ctx, cx, cy, ang, r * 0.7);
      }
      drawFlag(ctx, cx, cy - 8, speedState);
    }

    // 2. ATTITUDE (artificial horizon + roll ticks)
    {
      const cx = xs[1];
      drawBezel(ctx, cx, cy, r);
      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, r * 0.86, 0, Math.PI * 2);
      ctx.clip();
      ctx.translate(cx, cy);
      ctx.rotate((-rollDeg * Math.PI) / 180);
      const pitchPx = Math.max(-32, Math.min(32, pitchDeg * 1.1));
      const sky = ctx.createLinearGradient(0, -r, 0, pitchPx);
      sky.addColorStop(0, "#1d4ed8");
      sky.addColorStop(1, "#38bdf8");
      ctx.fillStyle = sky;
      ctx.fillRect(-r * 1.5, -r * 1.5, r * 3, r * 1.5 + pitchPx);
      const gnd = ctx.createLinearGradient(0, pitchPx, 0, r);
      gnd.addColorStop(0, "#7c4a1d");
      gnd.addColorStop(1, "#3f240e");
      ctx.fillStyle = gnd;
      ctx.fillRect(-r * 1.5, pitchPx, r * 3, r * 1.5);
      ctx.beginPath();
      ctx.moveTo(-r, pitchPx);
      ctx.lineTo(r, pitchPx);
      ctx.strokeStyle = "#f8fafc";
      ctx.lineWidth = 1.6;
      ctx.stroke();
      for (const deg of [-20, -10, 10, 20]) {
        const y = pitchPx - deg * 1.1;
        ctx.beginPath();
        ctx.moveTo(-12, y);
        ctx.lineTo(12, y);
        ctx.strokeStyle = "rgba(248,250,252,0.75)";
        ctx.lineWidth = 1;
        ctx.stroke();
      }
      ctx.restore();
      // Fixed aircraft reticle
      ctx.save();
      ctx.strokeStyle = "#f59e0b";
      ctx.lineWidth = 2.2;
      ctx.beginPath();
      ctx.moveTo(cx - 18, cy);
      ctx.lineTo(cx - 5, cy);
      ctx.moveTo(cx + 5, cy);
      ctx.lineTo(cx + 18, cy);
      ctx.moveTo(cx - 3, cy);
      ctx.lineTo(cx + 3, cy);
      ctx.stroke();
      ctx.restore();
      drawTitle(ctx, cx, cy, r, "ATTITUDE", attState === "OFF" ? "—" : `${rollDeg.toFixed(0)}°/${pitchDeg.toFixed(0)}°`, true);
      drawFlag(ctx, cx, cy - 10, attState);
    }

    // 3. ALTIMETER (AGL m, 100m/rev + 1000m small hand)
    {
      const cx = xs[2];
      drawBezel(ctx, cx, cy, r);
      for (let i = 0; i < 10; i++) {
        const a = (i / 10) * Math.PI * 2;
        ctx.beginPath();
        ctx.moveTo(cx + Math.sin(a) * (r * 0.72), cy - Math.cos(a) * (r * 0.72));
        ctx.lineTo(cx + Math.sin(a) * (r * 0.84), cy - Math.cos(a) * (r * 0.84));
        ctx.strokeStyle = "#e2e8f0";
        ctx.lineWidth = 1.4;
        ctx.stroke();
      }
      drawTitle(ctx, cx, cy, r, "ALT AGL", altState === "OFF" ? "—" : `${altVal.toFixed(1)} m`);
      if (altState !== "OFF") {
        drawNeedle(ctx, cx, cy, ((altVal % 1000) / 1000) * Math.PI * 2, r * 0.44, "#94a3b8");
        drawNeedle(ctx, cx, cy, ((altVal % 100) / 100) * Math.PI * 2, r * 0.72);
      }
      drawFlag(ctx, cx, cy - 8, altState);
    }

    // 4. TURN COORDINATOR (standard rate = 3 deg/s)
    {
      const cx = xs[3];
      drawBezel(ctx, cx, cy, r);
      ctx.save();
      ctx.strokeStyle = "#64748b";
      ctx.lineWidth = 1.5;
      for (const ang of [-0.45, 0, 0.45]) {
        ctx.beginPath();
        ctx.moveTo(cx - Math.cos(ang) * (r * 0.7), cy + Math.sin(ang) * (r * 0.7));
        ctx.lineTo(cx - Math.cos(ang) * (r * 0.84), cy + Math.sin(ang) * (r * 0.84));
        ctx.moveTo(cx + Math.cos(ang) * (r * 0.7), cy + Math.sin(ang) * (r * 0.7));
        ctx.lineTo(cx + Math.cos(ang) * (r * 0.84), cy + Math.sin(ang) * (r * 0.84));
        ctx.stroke();
      }
      const bankRad = Math.max(-0.55, Math.min(0.55, (turnRate / 3.0) * 0.45));
      ctx.translate(cx, cy);
      ctx.rotate(bankRad);
      ctx.strokeStyle = "#e2e8f0";
      ctx.lineWidth = 2.5;
      ctx.beginPath();
      ctx.moveTo(-22, 0);
      ctx.lineTo(22, 0);
      ctx.moveTo(0, -10);
      ctx.lineTo(0, 4);
      ctx.stroke();
      ctx.restore();
      drawTitle(ctx, cx, cy, r, "TURN", hdgState === "OFF" ? "—" : `${turnRate.toFixed(1)} °/s`);
      drawFlag(ctx, cx, cy - 8, hdgState);
    }

    // 5. HEADING INDICATOR (rotating compass rose)
    {
      const cx = xs[4];
      drawBezel(ctx, cx, cy, r);
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate((-hdgVal * Math.PI) / 180);
      for (let d = 0; d < 360; d += 30) {
        const a = (d * Math.PI) / 180;
        ctx.beginPath();
        ctx.moveTo(Math.sin(a) * (r * 0.7), -Math.cos(a) * (r * 0.7));
        ctx.lineTo(Math.sin(a) * (r * 0.84), -Math.cos(a) * (r * 0.84));
        ctx.strokeStyle = d === 0 ? "#f97316" : "#cbd5e1";
        ctx.lineWidth = d % 90 === 0 ? 1.8 : 1;
        ctx.stroke();
      }
      ctx.font = "700 9px ui-monospace, SFMono-Regular, monospace";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      const cardinals: [number, string][] = [
        [0, "N"],
        [90, "E"],
        [180, "S"],
        [270, "W"],
      ];
      for (const [deg, lbl] of cardinals) {
        const a = (deg * Math.PI) / 180;
        ctx.fillStyle = deg === 0 ? "#fb923c" : "#e2e8f0";
        ctx.fillText(lbl, Math.sin(a) * (r * 0.56), -Math.cos(a) * (r * 0.56));
      }
      ctx.restore();
      // Fixed lubber line
      ctx.beginPath();
      ctx.moveTo(cx, cy - r * 0.88);
      ctx.lineTo(cx - 4, cy - r * 0.75);
      ctx.lineTo(cx + 4, cy - r * 0.75);
      ctx.closePath();
      ctx.fillStyle = "#f97316";
      ctx.fill();
      drawTitle(ctx, cx, cy, r, "HEADING", hdgState === "OFF" ? "—" : `${String(Math.round(hdgVal)).padStart(3, "0")}°`);
      drawFlag(ctx, cx, cy - 8, hdgState);
    }

    // 6. VERTICAL SPEED (-10..+10 m/s)
    {
      const cx = xs[5];
      drawBezel(ctx, cx, cy, r);
      for (let v = -10; v <= 10; v += 2) {
        const a = -Math.PI / 2 + (v / 10) * (Math.PI * 0.8);
        ctx.beginPath();
        ctx.moveTo(cx + Math.sin(a) * (r * 0.72), cy - Math.cos(a) * (r * 0.72));
        ctx.lineTo(cx + Math.sin(a) * (r * 0.84), cy - Math.cos(a) * (r * 0.84));
        ctx.strokeStyle = v === 0 ? "#38bdf8" : "#cbd5e1";
        ctx.lineWidth = v === 0 ? 1.8 : 1;
        ctx.stroke();
      }
      drawTitle(ctx, cx, cy, r, "VERT SPD", vsiState === "OFF" ? "—" : `${vsiVal >= 0 ? "+" : ""}${vsiVal.toFixed(1)} m/s`);
      if (vsiState !== "OFF") {
        const clamped = Math.max(-10, Math.min(10, vsiVal));
        const ang = -Math.PI / 2 + (clamped / 10) * (Math.PI * 0.8);
        drawNeedle(ctx, cx, cy, ang, r * 0.7);
      }
      drawFlag(ctx, cx, cy - 8, vsiState);
    }

    // Status strip below six dials (mirrors Aswasth PFD footer)
    const modeText = telemetry?.flight_mode || "UNKNOWN";
    const armed = Boolean(telemetry?.armed);
    ctx.fillStyle = "rgba(8,15,30,0.9)";
    ctx.fillRect(18, 130, cssW - 36, 20);
    ctx.strokeStyle = "#1e293b";
    ctx.strokeRect(18, 130, cssW - 36, 20);
    ctx.font = "700 10px ui-monospace, SFMono-Regular, monospace";
    ctx.textBaseline = "middle";
    ctx.textAlign = "left";
    ctx.fillStyle = "#38bdf8";
    ctx.fillText(`MODE: ${modeText}`, 28, 140);
    ctx.textAlign = "center";
    ctx.fillStyle = armed ? "#4ade80" : "#fbbf24";
    ctx.fillText(armed ? "ARMED" : "DISARMED", cssW / 2, 140);
    ctx.textAlign = "right";
    ctx.fillStyle = baseState === "LIVE" ? "#4ade80" : baseState === "STALE" ? "#fbbf24" : "#94a3b8";
    ctx.fillText(`LINK: ${baseState}`, cssW - 28, 140);
  }, [telemetry]);

  return (
    <div className="w-full overflow-x-auto rounded-xl border border-slate-800/80 bg-[#060b16] p-2">
      <canvas
        ref={canvasRef}
        style={{ width: "840px", height: "156px" }}
        className="mx-auto block"
      />
    </div>
  );
};
