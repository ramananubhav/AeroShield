import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  Compass,
  Download,
  Eye,
  EyeOff,
  FolderOpen,
  MapPin,
  PlaneTakeoff,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Shield,
  Trash2,
  Upload,
} from "lucide-react";
import { ActionConfirmationDialog } from "./ActionConfirmationDialog";
import { GcsMapCanvas, type GcsMapTool } from "./GcsMapCanvas";
import type {
  GcsCommandKind,
  GcsPayloadTask,
  GcsStatePayload,
  GcsWaypoint,
  GcsWaypointAction,
} from "../types/gcs";
import type { MAVEvent, TelemetrySnapshot } from "../types/soc";

interface Props {
  telemetry: TelemetrySnapshot | null;
  events: MAVEvent[];
  onRefreshIds?: () => void;
}

const DEFAULT_ALT = 30;
const DEFAULT_SPEED = 5;
const ACTIONS: GcsWaypointAction[] = ["WAYPOINT", "TAKEOFF", "LAND", "LOITER", "RETURN_TO_LAUNCH"];
const PAYLOADS: GcsPayloadTask[] = [
  "SURVEILLANCE",
  "MAPPING",
  "RECONNAISSANCE",
  "DELIVERY",
  "INSPECTION",
  "SEARCH_AND_RESCUE",
];

function fmtDuration(sec: number): string {
  if (!sec || sec <= 0) return "—";
  const m = Math.floor(sec / 60);
  const s = Math.round(sec % 60);
  return m > 0 ? `${m}m ${s}s` : `${s}s`;
}

function dtoStatusTone(status: string): string {
  switch (status) {
    case "APPROVED":
    case "ACTIVE":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
    case "ASSIGNED":
    case "COMPLETED":
      return "border-sky-500/40 bg-sky-500/15 text-sky-300";
    case "SUBMITTED":
      return "border-amber-500/40 bg-amber-500/15 text-amber-200";
    case "ABORTED":
      return "border-rose-500/40 bg-rose-500/15 text-rose-300";
    default:
      return "border-slate-700 bg-slate-900 text-slate-300";
  }
}

export const PlanWorkspaceView: React.FC<Props> = ({ telemetry, events, onRefreshIds }) => {
  const [gcs, setGcs] = useState<GcsStatePayload | null>(null);
  const [missionName, setMissionName] = useState<string>("New Mission");
  const [waypoints, setWaypoints] = useState<GcsWaypoint[]>([]);
  const [rtlAfter, setRtlAfter] = useState<boolean>(true);
  const [sourceSystem, setSourceSystem] = useState<number>(255);
  const [selectedWpSeq, setSelectedWpSeq] = useState<number | null>(null);
  const [pane, setPane] = useState<"waypoints" | "dto" | "geofences" | "saved">("waypoints");
  const [mapTool, setMapTool] = useState<GcsMapTool>("none");
  const [showGeofences, setShowGeofences] = useState<boolean>(true);
  const [fitNonce, setFitNonce] = useState<number>(0);
  const [feedback, setFeedback] = useState<{ text: string; tone: "ok" | "warn" | "info" } | null>(null);
  const [busy, setBusy] = useState<boolean>(false);
  const [confirmKind, setConfirmKind] = useState<GcsCommandKind | null>(null);

  // Fence builder state
  const [pendingVertices, setPendingVertices] = useState<[number, number][]>([]);
  const [fenceCenter, setFenceCenter] = useState<[number, number] | null>(null);
  const [fenceName, setFenceName] = useState<string>("Zone-1");
  const [fencePurpose, setFencePurpose] = useState<"KEEP_OUT" | "KEEP_IN">("KEEP_OUT");
  const [fenceFloor, setFenceFloor] = useState<string>("0");
  const [fenceCeiling, setFenceCeiling] = useState<string>("120");
  const [fenceMargin, setFenceMargin] = useState<string>("15");
  const [fenceRadius, setFenceRadius] = useState<string>("60");
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // DTO form state
  const [dtoId, setDtoId] = useState("DTO-2026-001");
  const [taskName, setTaskName] = useState("Tactical Flight Task");
  const [callsign, setCallsign] = useState("HAWK-1");
  const [payloadTask, setPayloadTask] = useState<GcsPayloadTask>("SURVEILLANCE");
  const [southDeg, setSouthDeg] = useState("-90");
  const [northDeg, setNorthDeg] = useState("90");
  const [westDeg, setWestDeg] = useState("-180");
  const [eastDeg, setEastDeg] = useState("180");

  const applyServerState = useCallback((st: GcsStatePayload, syncDraft = false) => {
    setGcs(st);
    setDtoId(st.dto.dto_id);
    setTaskName(st.dto.task_name);
    setCallsign(st.dto.operator_callsign);
    setPayloadTask(st.dto.payload_task);
    setSouthDeg(String(st.dto.operational_area.south_deg));
    setNorthDeg(String(st.dto.operational_area.north_deg));
    setWestDeg(String(st.dto.operational_area.west_deg));
    setEastDeg(String(st.dto.operational_area.east_deg));
    if (syncDraft) {
      setMissionName(st.mission.name);
      setWaypoints(st.mission.waypoints);
      setRtlAfter(st.mission.rtl_after);
    }
  }, []);

  const loadState = useCallback(async (syncDraft = false) => {
    try {
      const res = await fetch("/api/gcs/state");
      if (!res.ok) return;
      const body = (await res.json()) as GcsStatePayload;
      applyServerState(body, syncDraft);
    } catch {
      // ignore transient poll error
    }
  }, [applyServerState]);

  useEffect(() => {
    void loadState(true);
    const id = window.setInterval(() => void loadState(false), 3000);
    return () => window.clearInterval(id);
  }, [loadState]);

  // Persist draft edits smoothly (debounced)
  const syncDraftToServer = useCallback(async (name: string, wps: GcsWaypoint[], rtl: boolean) => {
    try {
      const res = await fetch("/api/gcs/mission/draft", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, waypoints: wps, rtl_after: rtl }),
      });
      if (res.ok) {
        const body = (await res.json()) as GcsStatePayload;
        setGcs(body);
      }
    } catch {
      // keep local edits
    }
  }, []);

  const handleMapClick = (lat: number, lon: number) => {
    if (mapTool === "add_waypoint") {
      const next: GcsWaypoint = {
        seq: waypoints.length + 1,
        lat: Number(lat.toFixed(7)),
        lon: Number(lon.toFixed(7)),
        alt_agl_m: waypoints.length > 0 ? waypoints[waypoints.length - 1].alt_agl_m : DEFAULT_ALT,
        speed_mps: waypoints.length > 0 ? waypoints[waypoints.length - 1].speed_mps : DEFAULT_SPEED,
        action: waypoints.length === 0 ? "TAKEOFF" : "WAYPOINT",
      };
      const updated = [...waypoints, next];
      setWaypoints(updated);
      setSelectedWpSeq(next.seq);
      void syncDraftToServer(missionName, updated, rtlAfter);
    } else if (mapTool === "draw_fence_poly") {
      setPendingVertices((prev) => [...prev, [Number(lat.toFixed(7)), Number(lon.toFixed(7))]]);
    } else if (mapTool === "draw_fence_circle") {
      setFenceCenter([Number(lat.toFixed(7)), Number(lon.toFixed(7))]);
      setPendingVertices([[Number(lat.toFixed(7)), Number(lon.toFixed(7))]]);
    }
  };

  const renumber = (wps: GcsWaypoint[]) => wps.map((w, i) => ({ ...w, seq: i + 1 }));

  const updateWp = (seq: number, patch: Partial<GcsWaypoint>) => {
    const updated = renumber(waypoints.map((w) => (w.seq === seq ? { ...w, ...patch } : w)));
    setWaypoints(updated);
    void syncDraftToServer(missionName, updated, rtlAfter);
  };

  const moveWp = (idx: number, dir: -1 | 1) => {
    const j = idx + dir;
    if (j < 0 || j >= waypoints.length) return;
    const copy = [...waypoints];
    [copy[idx], copy[j]] = [copy[j], copy[idx]];
    const updated = renumber(copy);
    setWaypoints(updated);
    setSelectedWpSeq(j + 1);
    void syncDraftToServer(missionName, updated, rtlAfter);
  };

  const deleteWp = (seq: number) => {
    const updated = renumber(waypoints.filter((w) => w.seq !== seq));
    setWaypoints(updated);
    setSelectedWpSeq(null);
    void syncDraftToServer(missionName, updated, rtlAfter);
  };

  const handleBoxSurveyPreset = async () => {
    setBusy(true);
    try {
      const res = await fetch("/api/gcs/mission/preset/box-survey", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ leg_m: 35, alt_agl_m: 20, speed_mps: 5 }),
      });
      const body = (await res.json()) as GcsStatePayload;
      applyServerState(body, true);
      setFitNonce((n) => n + 1);
      setFeedback({ text: "Loaded Aswasth Box Survey Pattern (5 waypoints)", tone: "ok" });
    } catch (e) {
      setFeedback({ text: `Preset failed: ${String(e)}`, tone: "warn" });
    } finally {
      setBusy(false);
    }
  };

  const handleSaveMission = async () => {
    setBusy(true);
    try {
      const res = await fetch("/api/gcs/mission/save", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: missionName, waypoints, rtl_after: rtlAfter }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Save failed");
      applyServerState(data.state, false);
      setFeedback({ text: `Saved mission "${missionName}"`, tone: "ok" });
    } catch (e) {
      setFeedback({ text: String(e), tone: "warn" });
    } finally {
      setBusy(false);
    }
  };

  const handleLoadMission = async (id: string) => {
    const res = await fetch(`/api/gcs/mission/load/${id}`, { method: "POST" });
    if (res.ok) {
      const st = (await res.json()) as GcsStatePayload;
      applyServerState(st, true);
      setFitNonce((n) => n + 1);
      setFeedback({ text: `Loaded "${st.mission.name}"`, tone: "ok" });
    }
  };

  const handleDeleteSaved = async (id: string) => {
    const res = await fetch(`/api/gcs/mission/${id}`, { method: "DELETE" });
    if (res.ok) applyServerState((await res.json()) as GcsStatePayload, false);
  };

  const handleUploadMission = async () => {
    setBusy(true);
    setFeedback({ text: `Uploading ${waypoints.length} waypoints to FC (sysid=${sourceSystem})...`, tone: "info" });
    try {
      const res = await fetch("/api/gcs/mission/upload", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: missionName,
          waypoints,
          rtl_after: rtlAfter,
          source_system: sourceSystem,
          vehicle_id: "UAV-01",
        }),
      });
      const data = await res.json();
      if (data.state) applyServerState(data.state, false);
      setFeedback({
        text: data.message || (data.accepted ? "Mission uploaded" : "Upload failed"),
        tone: data.accepted ? "ok" : "warn",
      });
      onRefreshIds?.();
    } catch (e) {
      setFeedback({ text: `Upload error: ${String(e)}`, tone: "warn" });
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadFromFc = async () => {
    setBusy(true);
    setFeedback({ text: `Reading saved mission from DVD FC (sysid=${sourceSystem})...`, tone: "info" });
    try {
      const res = await fetch("/api/gcs/mission/download", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source_system: sourceSystem }),
      });
      const data = await res.json();
      const hasWps = Array.isArray(data.waypoints) && data.waypoints.length > 0;
      if (data.state) applyServerState(data.state, hasWps);
      if (hasWps) setFitNonce((n) => n + 1);
      setFeedback({
        text: data.message || (data.accepted ? "Pulled mission from DVD FC" : "Download failed"),
        tone: !data.accepted ? "warn" : hasWps ? "ok" : "info",
      });
      onRefreshIds?.();
    } catch (e) {
      setFeedback({ text: `FC download error: ${String(e)}`, tone: "warn" });
    } finally {
      setBusy(false);
    }
  };

  const handleLoadDvdMission = async (id: string, recenterToDrone = false) => {
    setBusy(true);
    try {
      const res = await fetch(`/api/gcs/dvd-missions/load/${id}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ recenter_to_drone: recenterToDrone }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to load DVD mission");
      if (data.state) applyServerState(data.state, true);
      setFitNonce((n) => n + 1);
      setFeedback({
        text: `Loaded "${data.loaded?.name || id}" (${data.waypoints?.length || 0} WPs${recenterToDrone ? ", recentered on drone" : ", exact DVD coordinates"})`,
        tone: "ok",
      });
    } catch (e) {
      setFeedback({ text: String(e), tone: "warn" });
    } finally {
      setBusy(false);
    }
  };

  const handleRecenterOnDrone = async () => {
    if (waypoints.length === 0 || telemetry?.position?.lat == null || telemetry?.position?.lon == null) return;
    const dLat = telemetry.position.lat - waypoints[0].lat;
    const dLon = telemetry.position.lon - waypoints[0].lon;
    const shifted = waypoints.map((wp) => ({
      ...wp,
      lat: Number((wp.lat + dLat).toFixed(7)),
      lon: Number((wp.lon + dLon).toFixed(7)),
    }));
    setWaypoints(shifted);
    await syncDraftToServer(missionName, shifted, rtlAfter);
    setFitNonce((n) => n + 1);
    setFeedback({ text: "Recentered route WP1 onto current live drone position", tone: "ok" });
  };

  const handleCommandConfirm = async (kind: GcsCommandKind, opts: { altitude_m: number; force: boolean }) => {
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
      if (data.state) applyServerState(data.state, false);
      setFeedback({
        text: data.message || (data.accepted ? `${kind} accepted` : `${kind} rejected`),
        tone: data.accepted ? "ok" : "warn",
      });
      onRefreshIds?.();
    } catch (e) {
      setFeedback({ text: `Command error: ${String(e)}`, tone: "warn" });
    } finally {
      setBusy(false);
    }
  };

  const handleApplyDto = async () => {
    try {
      const res = await fetch("/api/gcs/dto", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          dto_id: dtoId,
          task_name: taskName,
          operator_callsign: callsign,
          payload_task: payloadTask,
          operational_area: {
            south_deg: Number(southDeg),
            north_deg: Number(northDeg),
            west_deg: Number(westDeg),
            east_deg: Number(eastDeg),
          },
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Invalid DTO");
      applyServerState(data, false);
      setFeedback({ text: "DTO updated", tone: "ok" });
    } catch (e) {
      setFeedback({ text: String(e), tone: "warn" });
    }
  };

  const handleDtoTransition = async (status: string) => {
    try {
      const res = await fetch("/api/gcs/dto/transition", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Transition rejected");
      applyServerState(data, false);
      setFeedback({ text: `DTO transitioned to ${status}`, tone: "ok" });
    } catch (e) {
      setFeedback({ text: String(e), tone: "warn" });
    }
  };

  const fitDtoToWaypoints = () => {
    if (waypoints.length === 0) return;
    const pad = 0.0012;
    const lats = waypoints.map((w) => w.lat);
    const lons = waypoints.map((w) => w.lon);
    setSouthDeg((Math.min(...lats) - pad).toFixed(5));
    setNorthDeg((Math.max(...lats) + pad).toFixed(5));
    setWestDeg((Math.min(...lons) - pad).toFixed(5));
    setEastDeg((Math.max(...lons) + pad).toFixed(5));
  };

  const handleSaveFence = async () => {
    const isCircle = mapTool === "draw_fence_circle" || (fenceCenter !== null && pendingVertices.length <= 1);
    const body = isCircle
      ? {
          name: fenceName,
          shape: "CIRCLE",
          purpose: fencePurpose,
          center: fenceCenter || [telemetry?.position?.lat ?? 37.241861, telemetry?.position?.lon ?? -115.796917],
          radius_m: Number(fenceRadius) || 60,
          floor_m: Number(fenceFloor) || 0,
          ceiling_m: Number(fenceCeiling) || 120,
          margin_m: Number(fenceMargin) || 15,
        }
      : {
          name: fenceName,
          shape: "POLYGON",
          purpose: fencePurpose,
          vertices: pendingVertices,
          floor_m: Number(fenceFloor) || 0,
          ceiling_m: Number(fenceCeiling) || 120,
          margin_m: Number(fenceMargin) || 15,
        };
    try {
      const res = await fetch("/api/gcs/geofences", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Could not create geofence");
      applyServerState(data.state, false);
      setPendingVertices([]);
      setFenceCenter(null);
      setMapTool("none");
      setFeedback({ text: `Geofence "${fenceName}" saved`, tone: "ok" });
    } catch (e) {
      setFeedback({ text: String(e), tone: "warn" });
    }
  };

  const handleDeleteFence = async (id: string) => {
    const res = await fetch(`/api/gcs/geofences/${id}`, { method: "DELETE" });
    if (res.ok) applyServerState((await res.json()) as GcsStatePayload, false);
  };

  const handleImportGeoJson = async (file: File) => {
    try {
      const txt = await file.text();
      const json = JSON.parse(txt);
      const res = await fetch("/api/gcs/geofences/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(json),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Import failed");
      applyServerState(data.state, false);
      setFeedback({ text: `Imported ${data.imported_count} geofence(s)`, tone: "ok" });
    } catch (e) {
      setFeedback({ text: `GeoJSON import error: ${String(e)}`, tone: "warn" });
    }
  };

  const metrics = gcs?.mission.metrics;
  const conflicts = gcs?.geofence_status.route_conflicts || [];
  const allProblems = [...(gcs?.mission.problems || []), ...(gcs?.dto.problems || [])];
  const progress = gcs?.mission_progress;
  const distToWp1 = gcs?.mission.distance_to_wp1_m ?? null;
  const dvdMissions = gcs?.dvd_missions || [];

  return (
    <div className="space-y-4">
      {/* Top Toolbar */}
      <div className="soc-surface space-y-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <Compass size={17} className="text-sky-400" />
            <input
              value={missionName}
              onChange={(e) => setMissionName(e.target.value)}
              className="w-48 rounded-lg border border-slate-700 bg-[#060b16] px-3 py-1.5 text-xs font-semibold text-white focus:border-sky-400 focus:outline-none"
            />
            <span className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold ${dtoStatusTone(gcs?.dto.status || "DRAFT")}`}>
              DTO: {gcs?.dto.status || "DRAFT"}
            </span>
            {gcs?.mission.uploaded && (
              <span className="rounded-full border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                UPLOADED
              </span>
            )}
            {progress && (
              <span className="rounded-full border border-sky-500/35 bg-sky-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-sky-200">
                {progress.phase}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <button
              onClick={() => setMapTool((t) => (t === "add_waypoint" ? "none" : "add_waypoint"))}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-semibold transition ${
                mapTool === "add_waypoint"
                  ? "border-cyan-400 bg-cyan-500/20 text-cyan-200"
                  : "border-slate-700 bg-slate-900 text-slate-200 hover:border-sky-400"
              }`}
            >
              <MapPin size={13} /> {mapTool === "add_waypoint" ? "Placing Waypoints…" : "Add Waypoint"}
            </button>
            <button
              disabled={busy}
              onClick={() => void handleDownloadFromFc()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 font-semibold text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-50"
              title="Download the mission currently saved on the live DVD ArduCopter flight controller"
            >
              <RefreshCw size={13} /> Pull DVD FC
            </button>
            {dvdMissions.length > 0 && (
              <button
                disabled={busy}
                onClick={() => void handleLoadDvdMission(dvdMissions[0].id, false)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 font-semibold text-amber-200 hover:bg-amber-500/20 disabled:opacity-50"
                title={`Load ${dvdMissions[0].filename} (${dvdMissions[0].waypoint_count} WPs) from DVD`}
              >
                <FolderOpen size={13} /> DVD Circle
              </button>
            )}
            <button
              disabled={busy}
              onClick={() => void handleBoxSurveyPreset()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-medium text-slate-200 hover:border-sky-400 disabled:opacity-50"
            >
              Box Survey
            </button>
            <button
              disabled={busy}
              onClick={() => void handleSaveMission()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-medium text-slate-200 hover:border-sky-400 disabled:opacity-50"
            >
              <Save size={13} /> Save
            </button>
            <button
              onClick={() => {
                setWaypoints([]);
                setMissionName("New Mission");
                setSelectedWpSeq(null);
                void syncDraftToServer("New Mission", [], rtlAfter);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-medium text-slate-300 hover:border-rose-400 hover:text-rose-200"
            >
              <RotateCcw size={13} /> Clear
            </button>
            <button
              onClick={() => setShowGeofences((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-300 hover:border-sky-400"
            >
              {showGeofences ? <Eye size={13} /> : <EyeOff size={13} />} Fences
            </button>
          </div>
        </div>

        {/* Upload & Execution Controls */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/80 pt-3 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <label className="flex cursor-pointer items-center gap-1.5 text-slate-300">
              <input
                type="checkbox"
                checked={rtlAfter}
                onChange={(e) => {
                  setRtlAfter(e.target.checked);
                  void syncDraftToServer(missionName, waypoints, e.target.checked);
                }}
                className="accent-sky-500"
              />
              <span>RTL when done</span>
            </label>
            <label className="flex items-center gap-1.5 text-slate-400">
              <span>SysID</span>
              <select
                value={sourceSystem}
                onChange={(e) => setSourceSystem(Number(e.target.value))}
                className="rounded-md border border-slate-700 bg-[#060b16] px-2 py-1 font-mono text-[11px] text-slate-200"
              >
                <option value={255}>255 (GCS)</option>
                <option value={1}>1 (Authorized)</option>
              </select>
            </label>
            <button
              disabled={busy || waypoints.length === 0}
              onClick={() => void handleUploadMission()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-1.5 font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-40"
            >
              <Upload size={13} /> Upload Mission
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              disabled={busy}
              onClick={() => setConfirmKind(telemetry?.armed ? "DISARM" : "ARM")}
              className={`rounded-lg border px-3 py-1.5 font-semibold ${
                telemetry?.armed
                  ? "border-rose-500/45 bg-rose-500/15 text-rose-200"
                  : "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
              }`}
            >
              {telemetry?.armed ? "Disarm" : "Arm"}
            </button>
            <button
              disabled={busy || waypoints.length === 0}
              onClick={() => setConfirmKind("AUTOPILOT_FLY")}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-1.5 font-bold text-slate-950 hover:bg-emerald-400 disabled:opacity-40"
            >
              <PlaneTakeoff size={13} /> Autopilot Fly
            </button>
            <button
              disabled={busy}
              onClick={() => setConfirmKind("START_MISSION")}
              className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 font-semibold text-sky-200 hover:bg-sky-500/25"
            >
              Start Mission
            </button>
            <button
              disabled={busy}
              onClick={() => setConfirmKind("HOLD")}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-medium text-slate-200 hover:border-amber-400"
            >
              Hold
            </button>
            <button
              disabled={busy}
              onClick={() => setConfirmKind("RETURN_TO_LAUNCH")}
              className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 font-semibold text-amber-200 hover:bg-amber-500/20"
            >
              RTL
            </button>
          </div>
        </div>

        {feedback && (
          <div
            className={`rounded-lg border px-3 py-1.5 font-mono text-[11px] ${
              feedback.tone === "ok"
                ? "border-emerald-500/35 bg-emerald-950/30 text-emerald-200"
                : feedback.tone === "warn"
                ? "border-rose-500/40 bg-rose-950/30 text-rose-200"
                : "border-sky-500/35 bg-sky-950/30 text-sky-200"
            }`}
          >
            {feedback.text}
          </div>
        )}
        {distToWp1 != null && distToWp1 > 150 && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-950/25 px-3 py-2 text-xs text-amber-200">
            <span className="font-mono text-[11px]">
              WP1 is {distToWp1.toFixed(0)} m from the live drone position. Keep exact DVD coordinates to inspect, or recenter onto the drone before flying.
            </span>
            <button
              disabled={busy}
              onClick={() => void handleRecenterOnDrone()}
              className="rounded-lg border border-amber-400/60 bg-amber-500/20 px-2.5 py-1 text-[11px] font-semibold text-amber-100 hover:bg-amber-500/30"
            >
              Recenter on Drone
            </button>
          </div>
        )}
      </div>

      {/* Interactive Map + Mission Metrics */}
      <div className="soc-surface space-y-3 p-4">
        <GcsMapCanvas
          telemetry={telemetry}
          events={events}
          waypoints={waypoints}
          selectedWpSeq={selectedWpSeq}
          activeWpIndex={progress?.active_index ?? null}
          home={gcs?.home ?? null}
          distanceToWp1M={distToWp1}
          dtoBounds={gcs?.dto.operational_area ?? null}
          geofences={gcs?.geofences || []}
          showGeofences={showGeofences}
          mapTool={mapTool}
          pendingFenceVertices={pendingVertices}
          heightClass="h-[340px]"
          fitNonce={fitNonce}
          onMapClick={handleMapClick}
          onSelectWaypoint={(seq) => {
            setSelectedWpSeq(seq);
            setPane("waypoints");
          }}
        />
        <div className="grid grid-cols-2 gap-2.5 text-xs sm:grid-cols-3 lg:grid-cols-6">
          <div className="soc-surface-muted p-2.5">
            <div className="text-[11px] text-slate-400">Ground Dist</div>
            <div className="mt-0.5 font-mono font-semibold text-white">{metrics ? `${metrics.ground_distance_m.toFixed(1)} m` : "—"}</div>
          </div>
          <div className="soc-surface-muted p-2.5">
            <div className="text-[11px] text-slate-400">3D Distance</div>
            <div className="mt-0.5 font-mono font-semibold text-white">{metrics ? `${metrics.distance_3d_m.toFixed(1)} m` : "—"}</div>
          </div>
          <div className="soc-surface-muted p-2.5">
            <div className="text-[11px] text-slate-400">Est. Time</div>
            <div className="mt-0.5 font-mono font-semibold text-sky-300">{fmtDuration(metrics?.flight_time_s || 0)}</div>
          </div>
          <div className="soc-surface-muted p-2.5">
            <div className="text-[11px] text-slate-400">Ascent</div>
            <div className="mt-0.5 font-mono font-semibold text-emerald-300">{metrics ? `${metrics.cumulative_ascent_m.toFixed(1)} m` : "—"}</div>
          </div>
          <div className="soc-surface-muted p-2.5">
            <div className="text-[11px] text-slate-400">Descent</div>
            <div className="mt-0.5 font-mono font-semibold text-amber-300">{metrics ? `${metrics.cumulative_descent_m.toFixed(1)} m` : "—"}</div>
          </div>
          <div className="soc-surface-muted p-2.5">
            <div className="text-[11px] text-slate-400">Max Alt AGL</div>
            <div className="mt-0.5 font-mono font-semibold text-white">{metrics ? `${metrics.max_altitude_agl_m.toFixed(1)} m` : "—"}</div>
          </div>
        </div>
      </div>

      {/* Bottom Tabbed Planning Workspace */}
      <div className="soc-surface space-y-4 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="soc-pill-tabs">
            <button
              onClick={() => setPane("waypoints")}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold ${
                pane === "waypoints" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Waypoints ({waypoints.length})
            </button>
            <button
              onClick={() => setPane("dto")}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold ${
                pane === "dto" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Tasking Order (DTO)
            </button>
            <button
              onClick={() => setPane("geofences")}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold ${
                pane === "geofences" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Geofences ({gcs?.geofences.length || 0})
            </button>
            <button
              onClick={() => setPane("saved")}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold ${
                pane === "saved" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              DVD &amp; Saved ({dvdMissions.length + (gcs?.saved_missions.length || 0)})
            </button>
          </div>

          <div className="flex items-center gap-2 text-xs">
            {allProblems.length === 0 && conflicts.length === 0 ? (
              <span className="inline-flex items-center gap-1 text-emerald-300">
                <CheckCircle2 size={13} /> Envelope &amp; Route Valid
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 text-amber-300">
                <AlertTriangle size={13} /> {allProblems.length + conflicts.length} advisory item(s)
              </span>
            )}
          </div>
        </div>

        {/* Pane 1: Waypoints Table */}
        {pane === "waypoints" && (
          <div className="overflow-x-auto rounded-xl border border-slate-800/80">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#080f1e] text-[11px] font-semibold text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">WP</th>
                  <th className="px-3 py-2.5">Latitude</th>
                  <th className="px-3 py-2.5">Longitude</th>
                  <th className="px-3 py-2.5">Alt AGL (m)</th>
                  <th className="px-3 py-2.5">Speed (m/s)</th>
                  <th className="px-3 py-2.5">Action</th>
                  <th className="px-3 py-2.5 text-right">Order</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {waypoints.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-4 py-8 text-center text-slate-400">
                      No waypoints yet — click <strong>Add Waypoint</strong> then click the map, or load <strong>Box Survey Preset</strong>.
                    </td>
                  </tr>
                ) : (
                  waypoints.map((wp, idx) => (
                    <tr
                      key={wp.seq}
                      onClick={() => setSelectedWpSeq(wp.seq)}
                      className={selectedWpSeq === wp.seq ? "bg-sky-500/10" : "hover:bg-slate-800/40"}
                    >
                      <td className="px-3 py-2 font-mono font-bold text-cyan-300">WP{wp.seq}</td>
                      <td className="px-3 py-2">
                        <input
                          type="number"
                          step="0.00001"
                          value={wp.lat}
                          onChange={(e) => updateWp(wp.seq, { lat: Number(e.target.value) })}
                          className="w-28 rounded border border-slate-700 bg-[#060b16] px-2 py-1 font-mono text-[11px] text-white"
                        />
                      </td>
                      <td className="px-3 py-2">
                        <input
                          type="number"
                          step="0.00001"
                          value={wp.lon}
                          onChange={(e) => updateWp(wp.seq, { lon: Number(e.target.value) })}
                          className="w-28 rounded border border-slate-700 bg-[#060b16] px-2 py-1 font-mono text-[11px] text-white"
                        />
                      </td>
                      <td className="px-3 py-2">
                        <input
                          type="number"
                          step="1"
                          value={wp.alt_agl_m}
                          onChange={(e) => updateWp(wp.seq, { alt_agl_m: Number(e.target.value) })}
                          className="w-20 rounded border border-slate-700 bg-[#060b16] px-2 py-1 font-mono text-[11px] text-white"
                        />
                      </td>
                      <td className="px-3 py-2">
                        <input
                          type="number"
                          step="0.5"
                          value={wp.speed_mps}
                          onChange={(e) => updateWp(wp.seq, { speed_mps: Number(e.target.value) })}
                          className="w-20 rounded border border-slate-700 bg-[#060b16] px-2 py-1 font-mono text-[11px] text-white"
                        />
                      </td>
                      <td className="px-3 py-2">
                        <select
                          value={wp.action}
                          onChange={(e) => updateWp(wp.seq, { action: e.target.value as GcsWaypointAction })}
                          className="rounded border border-slate-700 bg-[#060b16] px-2 py-1 font-mono text-[11px] text-slate-200"
                        >
                          {ACTIONS.map((a) => (
                            <option key={a} value={a}>{a}</option>
                          ))}
                        </select>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 text-right">
                        <button onClick={() => moveWp(idx, -1)} className="p-1 text-slate-400 hover:text-white"><ArrowUp size={13} /></button>
                        <button onClick={() => moveWp(idx, 1)} className="p-1 text-slate-400 hover:text-white"><ArrowDown size={13} /></button>
                        <button onClick={() => deleteWp(wp.seq)} className="p-1 text-rose-400 hover:text-rose-200"><Trash2 size={13} /></button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}

        {/* Pane 2: Drone Tasking Order (DTO) */}
        {pane === "dto" && (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <label className="space-y-1">
                <span className="text-slate-400">DTO ID</span>
                <input value={dtoId} onChange={(e) => setDtoId(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-[#060b16] px-3 py-1.5 font-mono text-white" />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Task Name</span>
                <input value={taskName} onChange={(e) => setTaskName(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-[#060b16] px-3 py-1.5 text-white" />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Callsign</span>
                <input value={callsign} onChange={(e) => setCallsign(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-[#060b16] px-3 py-1.5 font-mono text-white" />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Payload Task</span>
                <select value={payloadTask} onChange={(e) => setPayloadTask(e.target.value as GcsPayloadTask)} className="w-full rounded-lg border border-slate-700 bg-[#060b16] px-3 py-1.5 font-mono text-white">
                  {PAYLOADS.map((p) => <option key={p} value={p}>{p}</option>)}
                </select>
              </label>
            </div>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <label className="space-y-1">
                <span className="text-slate-400">South Lat</span>
                <input value={southDeg} onChange={(e) => setSouthDeg(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-[#060b16] px-3 py-1.5 font-mono text-white" />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">North Lat</span>
                <input value={northDeg} onChange={(e) => setNorthDeg(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-[#060b16] px-3 py-1.5 font-mono text-white" />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">West Lon</span>
                <input value={westDeg} onChange={(e) => setWestDeg(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-[#060b16] px-3 py-1.5 font-mono text-white" />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">East Lon</span>
                <input value={eastDeg} onChange={(e) => setEastDeg(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-[#060b16] px-3 py-1.5 font-mono text-white" />
              </label>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button onClick={fitDtoToWaypoints} className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-200 hover:border-sky-400">Fit Bounds to Waypoints</button>
              <button onClick={() => void handleApplyDto()} className="rounded-lg bg-sky-500 px-3.5 py-1.5 font-semibold text-slate-950 hover:bg-sky-400">Apply DTO</button>
              <button disabled={gcs?.dto.status !== "DRAFT"} onClick={() => void handleDtoTransition("SUBMITTED")} className="rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 font-semibold text-amber-200 disabled:opacity-40">Submit</button>
              <button disabled={gcs?.dto.status !== "SUBMITTED"} onClick={() => void handleDtoTransition("APPROVED")} className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 font-semibold text-emerald-200 disabled:opacity-40">Approve</button>
              {(gcs?.dto.status === "SUBMITTED" || gcs?.dto.status === "APPROVED") && (
                <button onClick={() => void handleDtoTransition("DRAFT")} className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-300">Return to Draft</button>
              )}
              {gcs?.dto.status && !["COMPLETED", "ABORTED"].includes(gcs.dto.status) && (
                <button onClick={() => void handleDtoTransition("ABORTED")} className="rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-rose-200">Abort</button>
              )}
            </div>
            {gcs?.dto.problems && gcs.dto.problems.length > 0 && (
              <div className="space-y-1 rounded-lg border border-amber-500/35 bg-amber-950/25 p-3 font-mono text-[11px] text-amber-200">
                {gcs.dto.problems.map((p, i) => <div key={i}>• {p}</div>)}
              </div>
            )}
          </div>
        )}

        {/* Pane 3: Geofences (Polygon / Circle + GeoJSON RFC 7946) */}
        {pane === "geofences" && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  onClick={() => {
                    setFenceCenter(null);
                    setPendingVertices([]);
                    setMapTool((t) => (t === "draw_fence_poly" ? "none" : "draw_fence_poly"));
                  }}
                  className={`inline-flex items-center gap-1 rounded-lg border px-3 py-1.5 font-semibold ${
                    mapTool === "draw_fence_poly" ? "border-amber-400 bg-amber-500/20 text-amber-200" : "border-slate-700 bg-slate-900 text-slate-200"
                  }`}
                >
                  <Plus size={13} /> Draw Polygon
                </button>
                <button
                  onClick={() => {
                    setPendingVertices([]);
                    setMapTool((t) => (t === "draw_fence_circle" ? "none" : "draw_fence_circle"));
                  }}
                  className={`inline-flex items-center gap-1 rounded-lg border px-3 py-1.5 font-semibold ${
                    mapTool === "draw_fence_circle" ? "border-amber-400 bg-amber-500/20 text-amber-200" : "border-slate-700 bg-slate-900 text-slate-200"
                  }`}
                >
                  <Shield size={13} /> Place Circle
                </button>
              </div>
              <div className="flex items-center gap-2">
                <a href="/api/gcs/geofences/export" className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-[11px] text-slate-200 hover:border-sky-400">
                  <Download size={12} /> Export GeoJSON
                </a>
                <button onClick={() => fileInputRef.current?.click()} className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-[11px] text-slate-200 hover:border-sky-400">
                  <Upload size={12} /> Import GeoJSON
                </button>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".json,.geojson"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) void handleImportGeoJson(f);
                    e.target.value = "";
                  }}
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-6">
              <input value={fenceName} onChange={(e) => setFenceName(e.target.value)} placeholder="Name" className="rounded-lg border border-slate-700 bg-[#060b16] px-2.5 py-1.5 text-white" />
              <select value={fencePurpose} onChange={(e) => setFencePurpose(e.target.value as "KEEP_OUT" | "KEEP_IN")} className="rounded-lg border border-slate-700 bg-[#060b16] px-2 py-1.5 font-mono text-white">
                <option value="KEEP_OUT">KEEP_OUT</option>
                <option value="KEEP_IN">KEEP_IN</option>
              </select>
              <input value={fenceFloor} onChange={(e) => setFenceFloor(e.target.value)} placeholder="Floor m" className="rounded-lg border border-slate-700 bg-[#060b16] px-2.5 py-1.5 font-mono text-white" />
              <input value={fenceCeiling} onChange={(e) => setFenceCeiling(e.target.value)} placeholder="Ceiling m" className="rounded-lg border border-slate-700 bg-[#060b16] px-2.5 py-1.5 font-mono text-white" />
              <input value={fenceMargin} onChange={(e) => setFenceMargin(e.target.value)} placeholder="Margin m" className="rounded-lg border border-slate-700 bg-[#060b16] px-2.5 py-1.5 font-mono text-white" />
              <input value={fenceRadius} onChange={(e) => setFenceRadius(e.target.value)} placeholder="Radius m" className="rounded-lg border border-slate-700 bg-[#060b16] px-2.5 py-1.5 font-mono text-white" />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => void handleSaveFence()}
                className="rounded-lg bg-amber-500 px-3.5 py-1.5 font-semibold text-slate-950 hover:bg-amber-400"
              >
                Save Geofence
              </button>
              <button
                onClick={() => {
                  setPendingVertices([]);
                  setFenceCenter(null);
                  setMapTool("none");
                }}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-300"
              >
                Cancel Draw
              </button>
            </div>

            <div className="space-y-2">
              {(gcs?.geofences || []).length === 0 ? (
                <div className="soc-surface-muted p-6 text-center text-slate-400">No geofences configured yet.</div>
              ) : (
                (gcs?.geofences || []).map((f) => (
                  <div key={f.id} className="soc-surface-muted flex flex-wrap items-center justify-between gap-2 px-4 py-2.5">
                    <div>
                      <span className={`mr-2 rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${f.purpose === "KEEP_IN" ? "bg-emerald-500/20 text-emerald-300" : "bg-rose-500/20 text-rose-300"}`}>
                        {f.purpose}
                      </span>
                      <span className="font-semibold text-white">{f.name}</span>
                      <span className="ml-2 font-mono text-[11px] text-slate-400">
                        {f.shape} · {f.floor_m}–{f.ceiling_m}m AGL {f.shape === "CIRCLE" ? `· r=${f.radius_m}m` : `· ${f.vertices.length} pts`}
                      </span>
                    </div>
                    <button onClick={() => void handleDeleteFence(f.id)} className="text-rose-400 hover:text-rose-200"><Trash2 size={14} /></button>
                  </div>
                ))
              )}
            </div>
            {conflicts.length > 0 && (
              <div className="space-y-1 rounded-lg border border-rose-500/40 bg-rose-950/25 p-3 font-mono text-[11px] text-rose-200">
                {conflicts.map((c, i) => <div key={i}>⚠ {c.reason}</div>)}
              </div>
            )}
          </div>
        )}

        {/* Pane 4: Saved Missions & DVD Application Missions */}
        {pane === "saved" && (
          <div className="space-y-4 text-xs">
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-amber-300">
                  Damn Vulnerable Drone Missions
                </span>
                <button
                  disabled={busy}
                  onClick={() => void handleDownloadFromFc()}
                  className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-200 hover:bg-emerald-500/20"
                >
                  <RefreshCw size={11} /> Pull Current Mission from DVD FC
                </button>
              </div>
              {dvdMissions.length === 0 ? (
                <div className="soc-surface-muted p-4 text-center text-slate-400">No DVD mission files found on disk.</div>
              ) : (
                dvdMissions.map((m) => (
                  <div key={m.id} className="soc-surface-muted flex flex-wrap items-center justify-between gap-3 border-amber-500/25 px-4 py-3">
                    <div>
                      <div className="font-semibold text-amber-200">{m.name}</div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                        {m.filename} · {m.waypoint_count} WPs · {m.metrics.ground_distance_m.toFixed(1)}m · {m.default_alt_m}m AGL
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        disabled={busy}
                        onClick={() => void handleLoadDvdMission(m.id, false)}
                        className="inline-flex items-center gap-1 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1 font-semibold text-amber-200"
                      >
                        <FolderOpen size={12} /> Show Exact DVD
                      </button>
                      <button
                        disabled={busy}
                        onClick={() => void handleLoadDvdMission(m.id, true)}
                        className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1 font-semibold text-sky-200"
                      >
                        <MapPin size={12} /> Load at Drone
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>

            <div className="space-y-2">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Saved AeroShield Missions
              </div>
              {(gcs?.saved_missions || []).length === 0 ? (
                <div className="soc-surface-muted p-6 text-center text-slate-400">No saved missions yet.</div>
              ) : (
                (gcs?.saved_missions || []).map((m) => (
                  <div key={m.id} className="soc-surface-muted flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                    <div>
                      <div className="font-semibold text-white">{m.name}</div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                        {m.waypoints.length} WPs · {m.metrics.ground_distance_m.toFixed(1)}m · {fmtDuration(m.metrics.flight_time_s)}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <button onClick={() => void handleLoadMission(m.id)} className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1 font-semibold text-sky-200">
                        <FolderOpen size={12} /> Load
                      </button>
                      <button onClick={() => void handleDeleteSaved(m.id)} className="p-1 text-rose-400 hover:text-rose-200"><Trash2 size={14} /></button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </div>

      <ActionConfirmationDialog
        open={confirmKind !== null}
        kind={confirmKind}
        armed={Boolean(telemetry?.armed)}
        sourceSystem={sourceSystem}
        onCancel={() => setConfirmKind(null)}
        onConfirm={(k, opts) => void handleCommandConfirm(k, opts)}
      />
    </div>
  );
};
