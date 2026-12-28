import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, ChevronDown, ChevronUp, Navigation, PlaneTakeoff, RefreshCw, ShieldAlert } from "lucide-react";
import { ActionConfirmationDialog } from "./ActionConfirmationDialog";
import { GcsMapCanvas } from "./GcsMapCanvas";
import { PrimaryFlightDisplay } from "./PrimaryFlightDisplay";
import type { GcsCommandKind, GcsStatePayload } from "../types/gcs";
import type { MAVEvent, TelemetrySnapshot } from "../types/soc";

interface Props {
  telemetry: TelemetrySnapshot | null;
  events: MAVEvent[];
  onRefreshIds?: () => void;
}

export const FlyWorkspaceView: React.FC<Props> = ({ telemetry, events, onRefreshIds }) => {
  const [gcs, setGcs] = useState<GcsStatePayload | null>(null);
  const [sourceSystem, setSourceSystem] = useState<number>(255);
  const [pfdOpen, setPfdOpen] = useState<boolean>(true);
  const [confirmKind, setConfirmKind] = useState<GcsCommandKind | null>(null);
  const [feedback, setFeedback] = useState<{ text: string; tone: "ok" | "warn" | "info" } | null>(null);
  const [busy, setBusy] = useState<boolean>(false);

  const loadGcs = useCallback(async () => {
    try {
      const res = await fetch("/api/gcs/state");
      if (res.ok) setGcs((await res.json()) as GcsStatePayload);
    } catch {
      // ignore transient errors
    }
  }, []);

  useEffect(() => {
    void loadGcs();
    const id = window.setInterval(() => void loadGcs(), 2500);
    return () => window.clearInterval(id);
  }, [loadGcs]);

  const executeCommand = async (kind: GcsCommandKind, opts: { altitude_m: number; force: boolean }) => {
    setConfirmKind(null);
    setBusy(true);
    setFeedback({ text: `Sending ${kind}...`, tone: "info" });
    try {
      const res = await fetch("/api/gcs/command", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          command: kind,
          altitude_m: opts.altitude_m,
          force: opts.force,
          source_system: sourceSystem,
          upload_if_needed: kind === "AUTOPILOT_FLY",
        }),
      });
      const data = await res.json();
      if (data.state) setGcs(data.state);
      setFeedback({
        text: data.message || (data.accepted ? `${kind} accepted` : `${kind} rejected`),
        tone: data.accepted ? "ok" : "warn",
      });
      onRefreshIds?.();
    } catch (e) {
      setFeedback({ text: `Command failed: ${String(e)}`, tone: "warn" });
    } finally {
      setBusy(false);
    }
  };

  const pullDvdMission = async () => {
    setBusy(true);
    setFeedback({ text: "Pulling saved mission from DVD FC...", tone: "info" });
    try {
      const res = await fetch("/api/gcs/mission/download", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source_system: sourceSystem }),
      });
      const data = await res.json();
      if (data.state) setGcs(data.state);
      const hasWps = Array.isArray(data.waypoints) && data.waypoints.length > 0;
      setFeedback({
        text: data.message || (hasWps ? "Loaded mission from DVD FC" : "No mission on DVD FC"),
        tone: !data.accepted ? "warn" : hasWps ? "ok" : "info",
      });
      onRefreshIds?.();
    } catch (e) {
      setFeedback({ text: `Pull failed: ${String(e)}`, tone: "warn" });
    } finally {
      setBusy(false);
    }
  };

  const armed = Boolean(telemetry?.armed);
  const connected = (telemetry?.last_event_time ?? 0) > 0;
  const breaches = gcs?.geofence_status.breaches || [];
  const warnings = gcs?.geofence_status.warnings || [];
  const gspeed = telemetry?.groundspeed != null ? `${telemetry.groundspeed.toFixed(1)} m/s` : "—";
  const airspeed = telemetry?.airspeed != null ? `${telemetry.airspeed.toFixed(1)} m/s` : "—";
  const climb = telemetry?.climb_rate != null ? `${telemetry.climb_rate >= 0 ? "+" : ""}${telemetry.climb_rate.toFixed(1)} m/s` : "—";
  const relAlt = telemetry?.relative_alt != null ? `${telemetry.relative_alt.toFixed(1)} m` : "—";
  const amslAlt = telemetry?.position?.alt != null ? `${telemetry.position.alt.toFixed(1)} m` : "—";
  const hdg = telemetry?.heading != null ? `${Math.round(telemetry.heading)}°` : "—";
  const gpsText = telemetry?.gps_quality
    ? `Fix ${telemetry.gps_quality.fix_type} · ${telemetry.gps_quality.satellites} sats`
    : "—";
  const batText = telemetry?.battery
    ? `${telemetry.battery.remaining}% · ${telemetry.battery.voltage.toFixed(2)}V`
    : "—";

  return (
    <div className="space-y-4">
      {/* Tactical Action Palette (Aswasth FlyPage Toolbar) */}
      <div className="soc-surface flex flex-wrap items-center justify-between gap-2 p-3">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#060b16] px-2.5 py-1.5 font-mono text-[11px] font-semibold text-white">
            <Navigation size={12} className="text-sky-400" /> UAV-01
          </span>
          <select
            value={sourceSystem}
            onChange={(e) => setSourceSystem(Number(e.target.value))}
            className="rounded-lg border border-slate-700 bg-[#060b16] px-2 py-1.5 font-mono text-[11px] text-slate-200"
            title="MAVLink GCS source_system"
          >
            <option value={255}>SysID 255 (GCS)</option>
            <option value={1}>SysID 1 (Auth)</option>
          </select>

          <button
            disabled={busy}
            onClick={() => setConfirmKind(armed ? "DISARM" : "ARM")}
            className={`rounded-lg px-3 py-1.5 text-xs font-bold transition disabled:opacity-40 ${
              armed
                ? "bg-rose-600 text-white hover:bg-rose-500"
                : "bg-sky-500 text-slate-950 hover:bg-sky-400"
            }`}
          >
            {armed ? "DISARM" : "ARM"}
          </button>
          <button
            disabled={busy}
            onClick={() => setConfirmKind("TAKEOFF")}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-semibold text-slate-100 hover:border-sky-400 disabled:opacity-40"
          >
            <PlaneTakeoff size={12} /> TAKEOFF
          </button>
          <button
            disabled={busy}
            onClick={() => setConfirmKind("HOLD")}
            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-semibold text-slate-200 hover:border-amber-400 disabled:opacity-40"
          >
            HOLD
          </button>
          <button
            disabled={busy}
            onClick={() => setConfirmKind("RETURN_TO_LAUNCH")}
            className="rounded-lg border border-amber-500/40 bg-amber-500/15 px-2.5 py-1.5 text-xs font-semibold text-amber-200 hover:bg-amber-500/25 disabled:opacity-40"
          >
            RTL
          </button>
          <button
            disabled={busy}
            onClick={() => setConfirmKind("LAND")}
            className="rounded-lg border border-rose-500/45 bg-rose-500/15 px-2.5 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/25 disabled:opacity-40"
          >
            LAND
          </button>
          <button
            disabled={busy}
            onClick={() => void pullDvdMission()}
            className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-40"
            title="Show mission currently saved in DVD ArduCopter FC"
          >
            <RefreshCw size={12} /> PULL DVD FC
          </button>
          <button
            disabled={busy || (gcs?.mission.waypoints.length ?? 0) === 0}
            onClick={() => setConfirmKind("AUTOPILOT_FLY")}
            className="inline-flex items-center gap-1 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-bold text-slate-950 hover:bg-emerald-400 disabled:opacity-40"
          >
            <PlaneTakeoff size={12} /> AUTOPILOT FLY
          </button>
          <button
            disabled={busy}
            onClick={() => setConfirmKind("START_MISSION")}
            className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-2.5 py-1.5 text-xs font-semibold text-sky-200 hover:bg-sky-500/25 disabled:opacity-40"
          >
            START MISSION
          </button>
        </div>

        <span
          className={`rounded-full border px-3 py-1 font-mono text-[11px] font-semibold ${
            feedback?.tone === "warn"
              ? "border-rose-500/45 bg-rose-500/15 text-rose-200"
              : feedback?.tone === "ok"
              ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
              : "border-slate-700 bg-slate-900 text-slate-300"
          }`}
        >
          {feedback?.text || "STANDBY"}
        </span>
      </div>

      {/* Live Geofence Breach / Approach Alert */}
      {(breaches.length > 0 || warnings.length > 0) && (
        <div
          className={`flex flex-wrap items-center gap-3 rounded-xl border px-4 py-2.5 text-xs ${
            breaches.length > 0
              ? "border-rose-500/50 bg-rose-950/35 text-rose-200"
              : "border-amber-500/45 bg-amber-950/30 text-amber-200"
          }`}
        >
          {breaches.length > 0 ? <ShieldAlert size={16} /> : <AlertTriangle size={16} />}
          <span className="font-semibold">
            {breaches.length > 0
              ? `GEOFENCE BREACH: ${breaches.map((b) => `${b.name} (${b.reason})`).join(" · ")}`
              : `GEOFENCE APPROACH: ${warnings.map((w) => `${w.name} (${w.distance_m}m)`).join(" · ")}`}
          </span>
        </div>
      )}

      {/* Map + Vehicle Status Card */}
      <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
        <div className="soc-surface p-3 xl:col-span-8">
          <GcsMapCanvas
            telemetry={telemetry}
            events={events}
            waypoints={gcs?.mission.waypoints || []}
            activeWpIndex={gcs?.mission_progress?.active_index ?? null}
            home={gcs?.home ?? null}
            distanceToWp1M={gcs?.mission.distance_to_wp1_m ?? null}
            dtoBounds={gcs?.dto.operational_area ?? null}
            geofences={gcs?.geofences || []}
            showGeofences
            heightClass="h-[300px]"
          />
        </div>

        <div className="space-y-4 xl:col-span-4">
          <div className="soc-surface space-y-3 p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">Vehicle Status</span>
              <span className="font-mono text-[11px] text-sky-300">{telemetry?.flight_mode || "—"}</span>
            </div>
            <div className="flex flex-wrap gap-1.5 text-[10px] font-semibold">
              <span className={`rounded-full px-2.5 py-0.5 ${connected ? "bg-emerald-500/15 text-emerald-300" : "bg-slate-800 text-slate-400"}`}>
                {connected ? "CONNECTED" : "DISCONNECTED"}
              </span>
              <span className={`rounded-full px-2.5 py-0.5 ${armed ? "bg-amber-500/20 text-amber-300" : "bg-slate-800 text-slate-300"}`}>
                {armed ? "ARMED" : "DISARMED"}
              </span>
              {gcs?.mission.uploaded && (
                <span className="rounded-full bg-sky-500/15 px-2.5 py-0.5 text-sky-300">
                  MISSION READY ({gcs.mission.waypoints.length})
                </span>
              )}
            </div>
            <div className="divide-y divide-slate-800/70 text-xs">
              {[
                ["Altitude (Rel)", relAlt],
                ["Altitude (AMSL)", amslAlt],
                ["Ground Speed", gspeed],
                ["Airspeed", airspeed],
                ["Climb Rate", climb],
                ["Heading", hdg],
                ["GPS Fix", gpsText],
                ["Battery", batText],
                ["Mission", gcs?.mission_progress?.phase || telemetry?.mission_state || "—"],
                ["Active Plan", gcs?.mission.name || "—"],
                ["GCS Link", gcs?.active_connection || "tcp:10.13.0.3:5760"],
              ].map(([k, v]) => (
                <div key={k} className="flex items-center justify-between py-1">
                  <span className="text-slate-400">{k}</span>
                  <span className="font-mono text-[11px] font-semibold text-white">{v}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="soc-surface p-3">
            <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Recent Command ACKs</div>
            <div className="max-h-20 space-y-1 overflow-y-auto font-mono text-[11px]">
              {(gcs?.commands || []).length === 0 ? (
                <div className="text-slate-500">No flight commands issued yet.</div>
              ) : (
                (gcs?.commands || []).slice(0, 4).map((c) => (
                  <div key={c.id} className="flex items-center justify-between gap-2 rounded bg-[#060b16] px-2 py-1">
                    <span className={c.accepted ? "text-emerald-300" : "text-rose-300"}>{c.command}</span>
                    <span className="truncate text-slate-400">{c.outcome}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Full-width Collapsible Six-Pack Primary Flight Display (Aswasth HUD) */}
      <div className="soc-surface p-3">
        <div className="mb-1.5 flex items-center justify-between px-1">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-300">
            Primary Flight Display (Aswasth Six-Pack)
          </span>
          <button
            onClick={() => setPfdOpen((v) => !v)}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-0.5 text-[11px] font-medium text-slate-300 hover:border-sky-400"
          >
            {pfdOpen ? <><ChevronDown size={12} /> Collapse</> : <><ChevronUp size={12} /> Expand</>}
          </button>
        </div>
        {pfdOpen && <PrimaryFlightDisplay telemetry={telemetry} />}
      </div>

      <ActionConfirmationDialog
        open={confirmKind !== null}
        kind={confirmKind}
        armed={armed}
        sourceSystem={sourceSystem}
        onCancel={() => setConfirmKind(null)}
        onConfirm={(k, opts) => void executeCommand(k, opts)}
      />
    </div>
  );
};
