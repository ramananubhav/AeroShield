import React, { useEffect, useState } from "react";
import { AlertTriangle, ShieldAlert, X } from "lucide-react";
import type { GcsCommandKind } from "../types/gcs";

interface Props {
  open: boolean;
  kind: GcsCommandKind | null;
  vehicleLabel?: string;
  armed?: boolean;
  sourceSystem?: number;
  onCancel: () => void;
  onConfirm: (kind: GcsCommandKind, opts: { altitude_m: number; force: boolean }) => void;
}

const META: Record<GcsCommandKind, { title: string; warning: string; confirmLabel: string; danger?: boolean }> = {
  ARM: {
    title: "CONFIRM ARM MOTORS",
    warning: "ARM: Motors will be energized and spin immediately. Verify all personnel and obstacles are clear of the propeller zone.",
    confirmLabel: "CONFIRM ARM",
  },
  DISARM: {
    title: "EMERGENCY DISARM",
    warning: "DISARM: Motors will cut out immediately. If the vehicle is airborne, it will drop from flight.",
    confirmLabel: "CONFIRM DISARM",
    danger: true,
  },
  TAKEOFF: {
    title: "CONFIRM TAKEOFF",
    warning: "TAKEOFF: Vehicle will switch to GUIDED, arm, climb autonomously to the target altitude AGL, and hold position.",
    confirmLabel: "CONFIRM TAKEOFF",
  },
  LAND: {
    title: "CONFIRM LANDING",
    warning: "LAND: Vehicle will descend immediately at its current position and disarm on touchdown.",
    confirmLabel: "CONFIRM LAND",
    danger: true,
  },
  RETURN_TO_LAUNCH: {
    title: "CONFIRM RETURN TO LAUNCH",
    warning: "RETURN TO LAUNCH (RTL): Vehicle will climb to return altitude, navigate home, and land autonomously.",
    confirmLabel: "CONFIRM RTL",
  },
  HOLD: {
    title: "CONFIRM HOLD / LOITER",
    warning: "HOLD / LOITER: Vehicle will halt active trajectory navigation and hold current GPS position and altitude.",
    confirmLabel: "CONFIRM HOLD",
  },
  START_MISSION: {
    title: "CONFIRM START MISSION",
    warning: "START MISSION: Vehicle will switch to AUTO and execute the uploaded waypoint mission plan.",
    confirmLabel: "CONFIRM START MISSION",
  },
  PAUSE_MISSION: {
    title: "CONFIRM PAUSE MISSION",
    warning: "PAUSE MISSION: Autonomous waypoint execution will pause immediately and hold position.",
    confirmLabel: "CONFIRM PAUSE",
  },
  AUTOPILOT_FLY: {
    title: "CONFIRM AUTOPILOT FLIGHT",
    warning: "AUTOPILOT FLY: Uploads the loaded mission to DVD's ArduCopter FC (if not uploaded), switches to GUIDED, arms, climbs to target altitude AGL, then engages AUTO to fly every waypoint autonomously.",
    confirmLabel: "ENGAGE AUTOPILOT",
  },
};

export const ActionConfirmationDialog: React.FC<Props> = ({
  open,
  kind,
  vehicleLabel = "UAV-01 (ArduCopter)",
  armed = false,
  sourceSystem = 255,
  onCancel,
  onConfirm,
}) => {
  const [altitude, setAltitude] = useState<string>("10");
  const [force, setForce] = useState<boolean>(false);

  useEffect(() => {
    if (open) {
      setAltitude("10");
      setForce(false);
    }
  }, [open, kind]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCancel();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onCancel]);

  if (!open || !kind) return null;
  const spec = META[kind];
  const parsedAlt = Number(altitude);
  const altInvalid = (kind === "TAKEOFF" || kind === "AUTOPILOT_FLY") && (!Number.isFinite(parsedAlt) || parsedAlt < 1 || parsedAlt > 500);

  return (
    <div
      className="fixed inset-0 z-[1100] flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label={spec.title}
    >
      <div className="soc-surface w-full max-w-md space-y-4 border-slate-700 p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            {spec.danger ? (
              <ShieldAlert size={20} className="shrink-0 text-rose-400" />
            ) : (
              <AlertTriangle size={20} className="shrink-0 text-amber-400" />
            )}
            <div>
              <h3 className="text-sm font-bold tracking-wide text-white">{spec.title}</h3>
              <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                TARGET: {vehicleLabel} · {armed ? "ARMED" : "DISARMED"} · GCS SYSID {sourceSystem}
              </p>
            </div>
          </div>
          <button
            onClick={onCancel}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
            aria-label="Close"
          >
            <X size={16} />
          </button>
        </div>

        <p className="rounded-xl border border-slate-800 bg-[#060b16] p-3.5 text-xs leading-relaxed text-slate-200">
          {spec.warning}
        </p>

        {(kind === "TAKEOFF" || kind === "AUTOPILOT_FLY") && (
          <div className="space-y-1.5">
            <label className="block text-[11px] font-semibold uppercase tracking-wide text-slate-400">
              {kind === "AUTOPILOT_FLY" ? "Initial Takeoff Altitude (m AGL)" : "Target Altitude (m AGL)"}
            </label>
            <input
              type="number"
              min={1}
              max={500}
              step={0.5}
              value={altitude}
              onChange={(e) => setAltitude(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#060b16] px-3 py-2 font-mono text-xs text-white focus:border-sky-400 focus:outline-none"
            />
            {altInvalid && (
              <p className="text-[11px] text-rose-400">Enter a value between 1 and 500 m AGL.</p>
            )}
          </div>
        )}

        {(kind === "ARM" || kind === "DISARM") && (
          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={force}
              onChange={(e) => setForce(e.target.checked)}
              className="rounded border-slate-600 bg-slate-900 accent-amber-500"
            />
            <span>Force {kind.toLowerCase()} (override SITL pre-arm / airborne safety interlock, magic 21196)</span>
          </label>
        )}

        <div className="flex items-center justify-end gap-2.5 pt-1">
          <button
            onClick={onCancel}
            className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-semibold text-slate-200 hover:border-slate-500"
          >
            CANCEL
          </button>
          <button
            disabled={altInvalid}
            onClick={() => onConfirm(kind, { altitude_m: kind === "TAKEOFF" || kind === "AUTOPILOT_FLY" ? parsedAlt : 10, force })}
            className={`rounded-lg px-4 py-2 text-xs font-bold text-white transition disabled:opacity-40 ${
              spec.danger ? "bg-rose-600 hover:bg-rose-500" : "bg-sky-500 text-slate-950 hover:bg-sky-400"
            }`}
          >
            {spec.confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
};
