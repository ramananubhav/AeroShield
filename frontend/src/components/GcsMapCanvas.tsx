import React, { useEffect, useMemo, useRef, useState } from "react";
import L from "leaflet";
import "leaflet/dist/leaflet.css";
import { Crosshair, Map as MapIcon, Maximize2, Satellite } from "lucide-react";
import type { MAVEvent, TelemetrySnapshot } from "../types/soc";
import type { GcsGeoBounds, GcsGeofence, GcsHomePosition, GcsWaypoint } from "../types/gcs";

export type GcsMapTool = "none" | "add_waypoint" | "draw_fence_poly" | "draw_fence_circle";

interface Props {
  telemetry: TelemetrySnapshot | null;
  events: MAVEvent[];
  waypoints: GcsWaypoint[];
  selectedWpSeq?: number | null;
  activeWpIndex?: number | null;
  home?: GcsHomePosition | null;
  distanceToWp1M?: number | null;
  dtoBounds?: GcsGeoBounds | null;
  geofences?: GcsGeofence[];
  showGeofences?: boolean;
  mapTool?: GcsMapTool;
  pendingFenceVertices?: [number, number][];
  heightClass?: string;
  fitNonce?: number;
  onMapClick?: (lat: number, lon: number) => void;
  onSelectWaypoint?: (seq: number) => void;
}

const DEFAULT_CENTER: [number, number] = [37.241861, -115.796917];

export const GcsMapCanvas: React.FC<Props> = ({
  telemetry,
  events,
  waypoints,
  selectedWpSeq = null,
  activeWpIndex = null,
  home = null,
  distanceToWp1M = null,
  dtoBounds = null,
  geofences = [],
  showGeofences = true,
  mapTool = "none",
  pendingFenceVertices = [],
  heightClass = "h-[380px]",
  fitNonce = 0,
  onMapClick,
  onSelectWaypoint,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<L.Map | null>(null);
  const tileRef = useRef<L.TileLayer | null>(null);
  const overlayRef = useRef<L.LayerGroup | null>(null);
  const droneMarkerRef = useRef<L.Marker | null>(null);

  const [basemap, setBasemap] = useState<"satellite" | "dark">("satellite");
  const [followDrone, setFollowDrone] = useState<boolean>(true);
  const followRef = useRef(followDrone);
  followRef.current = followDrone;
  const clickCbRef = useRef(onMapClick);
  clickCbRef.current = onMapClick;
  const selCbRef = useRef(onSelectWaypoint);
  selCbRef.current = onSelectWaypoint;

  const trackCoords = useMemo(() => {
    const pts: [number, number][] = [];
    for (let i = events.length - 1; i >= 0; i--) {
      const p = events[i].position;
      if (p && p.lat != null && p.lon != null) pts.push([p.lat, p.lon]);
    }
    if (telemetry?.position?.lat != null && telemetry?.position?.lon != null) {
      pts.push([telemetry.position.lat, telemetry.position.lon]);
    }
    return pts;
  }, [events, telemetry]);

  const currentPos: [number, number] = useMemo(() => {
    if (telemetry?.position?.lat != null && telemetry?.position?.lon != null) {
      return [telemetry.position.lat, telemetry.position.lon];
    }
    return trackCoords[trackCoords.length - 1] || DEFAULT_CENTER;
  }, [telemetry, trackCoords]);

  useEffect(() => {
    if (!containerRef.current || mapRef.current) return;
    const map = L.map(containerRef.current, {
      center: currentPos,
      zoom: 17,
      zoomControl: true,
      attributionControl: false,
    });
    const overlay = L.layerGroup().addTo(map);
    const marker = L.marker(currentPos, {
      icon: L.divIcon({
        className: "",
        iconSize: [28, 28],
        iconAnchor: [14, 14],
        html: `<div style="width:28px;height:28px;border-radius:9999px;background:rgba(14,165,233,0.22);border:2px solid #38bdf8;display:flex;align-items:center;justify-content:center;box-shadow:0 0 12px rgba(56,189,248,0.85);"><div style="width:0;height:0;border-left:5px solid transparent;border-right:5px solid transparent;border-bottom:10px solid #22c55e;"></div></div>`,
      }),
      zIndexOffset: 900,
    }).addTo(map);

    map.on("dragstart", () => setFollowDrone(false));
    map.on("click", (evt: L.LeafletMouseEvent) => {
      clickCbRef.current?.(evt.latlng.lat, evt.latlng.lng);
    });

    mapRef.current = map;
    overlayRef.current = overlay;
    droneMarkerRef.current = marker;

    const el = containerRef.current;
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(() => map.invalidateSize({ animate: false })) : null;
    ro?.observe(el);
    const raf = requestAnimationFrame(() => map.invalidateSize({ animate: false }));

    return () => {
      cancelAnimationFrame(raf);
      ro?.disconnect();
      map.remove();
      mapRef.current = null;
      overlayRef.current = null;
      droneMarkerRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    if (tileRef.current) map.removeLayer(tileRef.current);
    const url =
      basemap === "satellite"
        ? "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}"
        : "https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png";
    tileRef.current = L.tileLayer(url, { maxZoom: 20 }).addTo(map);
  }, [basemap]);

  // Update cursor when armed for placement
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    el.style.cursor = mapTool !== "none" ? "crosshair" : "";
  }, [mapTool]);

  // Update drone marker position & heading arrow
  useEffect(() => {
    const marker = droneMarkerRef.current;
    const map = mapRef.current;
    if (!marker || !map) return;
    marker.setLatLng(currentPos);
    const hdg = telemetry?.heading ?? 0;
    const armedColor = telemetry?.armed ? "#f59e0b" : "#22c55e";
    marker.setIcon(
      L.divIcon({
        className: "",
        iconSize: [28, 28],
        iconAnchor: [14, 14],
        html: `<div style="width:28px;height:28px;border-radius:9999px;background:rgba(14,165,233,0.22);border:2px solid #38bdf8;display:flex;align-items:center;justify-content:center;box-shadow:0 0 12px rgba(56,189,248,0.85);transform:rotate(${hdg}deg);"><div style="width:0;height:0;border-left:5px solid transparent;border-right:5px solid transparent;border-bottom:10px solid ${armedColor};"></div></div>`,
      })
    );
    if (followRef.current && mapTool === "none") {
      map.panTo(currentPos, { animate: true, duration: 0.35 });
    }
  }, [currentPos, telemetry?.heading, telemetry?.armed, mapTool]);

  // Redraw route, waypoints, track, DTO box, geofences
  useEffect(() => {
    const lg = overlayRef.current;
    if (!lg) return;
    lg.clearLayers();

    // Live flight track
    if (trackCoords.length > 1) {
      L.polyline(trackCoords, { color: "#38bdf8", weight: 2.2, opacity: 0.7 }).addTo(lg);
    }

    // DTO operational area rectangle (dashed amber, matches Aswasth AREA_BOUNDARY_STYLE)
    if (
      dtoBounds &&
      (dtoBounds.south_deg > -90 || dtoBounds.north_deg < 90 || dtoBounds.west_deg > -180 || dtoBounds.east_deg < 180)
    ) {
      L.rectangle(
        [
          [dtoBounds.south_deg, dtoBounds.west_deg],
          [dtoBounds.north_deg, dtoBounds.east_deg],
        ],
        {
          color: "#ff9800",
          weight: 2,
          dashArray: "6 5",
          fillOpacity: 0.05,
        }
      ).addTo(lg);
    }

    // Geofences
    if (showGeofences) {
      for (const f of geofences) {
        if (!f.enabled) continue;
        const color = f.purpose === "KEEP_IN" ? "#10b981" : "#f43f5e";
        if (f.shape === "CIRCLE" && f.center) {
          L.circle(f.center, {
            radius: f.radius_m,
            color,
            weight: 2,
            fillColor: color,
            fillOpacity: 0.14,
          })
            .bindTooltip(`${f.name} (${f.purpose})`)
            .addTo(lg);
        } else if (f.shape === "POLYGON" && f.vertices.length >= 3) {
          L.polygon(f.vertices, {
            color,
            weight: 2,
            fillColor: color,
            fillOpacity: 0.14,
          })
            .bindTooltip(`${f.name} (${f.purpose})`)
            .addTo(lg);
        }
      }
    }

    // Pending fence preview vertices
    if (pendingFenceVertices.length > 0) {
      L.polyline(pendingFenceVertices, {
        color: "#ffa000",
        weight: 2.5,
        dashArray: "5 5",
      }).addTo(lg);
      for (const v of pendingFenceVertices) {
        L.circleMarker(v, { radius: 4, color: "#ffa000", fillColor: "#ffa000", fillOpacity: 0.9 }).addTo(lg);
      }
    }

    // Transit connector when drone is far (> 150 m) from WP1
    if (waypoints.length > 0 && distanceToWp1M != null && distanceToWp1M > 150) {
      L.polyline([currentPos, [waypoints[0].lat, waypoints[0].lon]], {
        color: "#f59e0b",
        weight: 1.8,
        dashArray: "4 6",
        opacity: 0.72,
      })
        .bindTooltip(`Transit to WP1: ${distanceToWp1M.toFixed(0)} m`)
        .addTo(lg);
    }

    // Home marker
    if (home && Number.isFinite(home.lat) && Number.isFinite(home.lon)) {
      L.marker([home.lat, home.lon], {
        icon: L.divIcon({
          className: "",
          iconSize: [22, 22],
          iconAnchor: [11, 11],
          html: `<div style="width:22px;height:22px;border-radius:6px;background:#10b981;color:#020617;border:2px solid #020617;display:flex;align-items:center;justify-content:center;font-family:monospace;font-size:11px;font-weight:800;box-shadow:0 2px 8px rgba(0,0,0,0.6);">H</div>`,
        }),
      })
        .bindTooltip(`HOME (${home.lat.toFixed(6)}, ${home.lon.toFixed(6)})`)
        .addTo(lg);
    }

    // Planned mission route using Aswasth MissionProgressOverlay colour semantics:
    // completed behind = solid #66bb6a, upcoming ahead = dashed #00e5ff.
    if (waypoints.length > 1) {
      if (activeWpIndex != null && activeWpIndex >= 0) {
        const clamped = Math.min(activeWpIndex, waypoints.length - 1);
        if (clamped > 0) {
          L.polyline(
            waypoints.slice(0, clamped + 1).map((w) => [w.lat, w.lon] as [number, number]),
            { color: "#66bb6a", weight: 3.0, opacity: 0.9 }
          ).addTo(lg);
        }
        if (clamped < waypoints.length - 1) {
          L.polyline(
            waypoints.slice(clamped).map((w) => [w.lat, w.lon] as [number, number]),
            { color: "#00e5ff", weight: 3.2, dashArray: "7 6", opacity: 0.92 }
          ).addTo(lg);
        }
      } else {
        L.polyline(
          waypoints.map((w) => [w.lat, w.lon] as [number, number]),
          { color: "#00e5ff", weight: 3.2, dashArray: "7 6", opacity: 0.92 }
        ).addTo(lg);
      }
    }

    // Waypoint numbered markers (downsample visual dots cleanly on dense 60+ pt DVD loops)
    const dense = waypoints.length > 20;
    for (let i = 0; i < waypoints.length; i++) {
      const wp = waypoints[i];
      const isSelected = selectedWpSeq === wp.seq;
      const isCompleted = activeWpIndex != null && i < activeWpIndex;
      const isActive = activeWpIndex != null && i === activeWpIndex;
      const showLabel = !dense || i === 0 || i === waypoints.length - 1 || i % 5 === 0 || isSelected || isActive;

      let bg = "#0ea5e9";
      let fg = "#ffffff";
      if (isActive) {
        bg = "#ffca28";
        fg = "#020617";
      } else if (isCompleted) {
        bg = "#66bb6a";
        fg = "#020617";
      } else if (isSelected) {
        bg = "#7be8f2";
        fg = "#020617";
      } else if (wp.action === "RETURN_TO_LAUNCH") {
        bg = "#f59e0b";
      } else if (wp.action === "LAND") {
        bg = "#f43f5e";
      }

      if (!showLabel) {
        L.circleMarker([wp.lat, wp.lon], {
          radius: 3.5,
          color: "#020617",
          weight: 1,
          fillColor: bg,
          fillOpacity: 0.85,
        })
          .bindTooltip(`WP${wp.seq} · ${wp.action} · ${wp.alt_agl_m}m`)
          .on("click", (evt) => {
            L.DomEvent.stopPropagation(evt);
            selCbRef.current?.(wp.seq);
          })
          .addTo(lg);
        continue;
      }

      const sz = isActive ? 28 : 24;
      const ring = isActive ? "0 0 12px rgba(255,202,40,0.9)" : "0 2px 8px rgba(0,0,0,0.6)";
      const m = L.marker([wp.lat, wp.lon], {
        icon: L.divIcon({
          className: "",
          iconSize: [sz, sz],
          iconAnchor: [sz / 2, sz / 2],
          html: `<div style="width:${sz}px;height:${sz}px;border-radius:9999px;background:${bg};color:${fg};border:2px solid #020617;display:flex;align-items:center;justify-content:center;font-family:monospace;font-size:${isActive ? 11 : 10}px;font-weight:700;box-shadow:${ring};">${wp.seq}</div>`,
        }),
        zIndexOffset: isActive ? 600 : 0,
      })
        .bindTooltip(`WP${wp.seq}${isActive ? " (ACTIVE)" : isCompleted ? " (DONE)" : ""} · ${wp.action} · ${wp.alt_agl_m}m @ ${wp.speed_mps}m/s`)
        .addTo(lg);
      m.on("click", (evt) => {
        L.DomEvent.stopPropagation(evt);
        selCbRef.current?.(wp.seq);
      });
    }
  }, [trackCoords, currentPos, distanceToWp1M, home, dtoBounds, geofences, showGeofences, pendingFenceVertices, waypoints, selectedWpSeq, activeWpIndex]);

  // Fit bounds when explicitly requested via fitNonce
  useEffect(() => {
    const map = mapRef.current;
    if (!map || fitNonce <= 0) return;
    const pts: [number, number][] = waypoints.map((w) => [w.lat, w.lon]);
    if (pts.length === 0) {
      map.setView(currentPos, 17);
      return;
    }
    setFollowDrone(false);
    map.fitBounds(L.latLngBounds(pts), { padding: [40, 40], maxZoom: 18 });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fitNonce]);

  const handleCenter = () => {
    const map = mapRef.current;
    if (!map) return;
    map.setView(currentPos, Math.max(map.getZoom(), 17), { animate: true });
  };

  const handleFitRoute = () => {
    const map = mapRef.current;
    if (!map) return;
    const pts: [number, number][] = [...waypoints.map((w) => [w.lat, w.lon] as [number, number]), ...trackCoords];
    if (pts.length === 0) {
      map.setView(currentPos, 17);
      return;
    }
    setFollowDrone(false);
    map.fitBounds(L.latLngBounds(pts), { padding: [40, 40], maxZoom: 18 });
  };

  return (
    <div className="relative isolate z-0 overflow-hidden rounded-xl border border-slate-800/80 bg-[#060b16]">
      <div ref={containerRef} className={`w-full ${heightClass}`} />
      <div className="pointer-events-none absolute top-3 right-3 z-[400] flex flex-wrap items-center justify-end gap-1.5">
        <button
          type="button"
          onClick={() => setBasemap((b) => (b === "satellite" ? "dark" : "satellite"))}
          className="pointer-events-auto inline-flex items-center gap-1 rounded-lg border border-slate-700/90 bg-slate-950/85 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-sky-400"
        >
          {basemap === "satellite" ? <MapIcon size={12} /> : <Satellite size={12} />}
          {basemap === "satellite" ? "Dark" : "Satellite"}
        </button>
        <button
          type="button"
          onClick={handleFitRoute}
          className="pointer-events-auto inline-flex items-center gap-1 rounded-lg border border-slate-700/90 bg-slate-950/85 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-sky-400"
        >
          <Maximize2 size={12} /> Fit
        </button>
        <button
          type="button"
          onClick={() => {
            setFollowDrone((prev) => {
              const next = !prev;
              if (next) handleCenter();
              return next;
            });
          }}
          className={`pointer-events-auto inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-semibold shadow-sm ${
            followDrone
              ? "border-sky-400 bg-slate-950/90 text-sky-200"
              : "border-slate-700/90 bg-slate-950/85 text-slate-300 hover:border-sky-400"
          }`}
        >
          <Crosshair size={12} /> {followDrone ? "Following" : "Center"}
        </button>
      </div>
      {mapTool !== "none" && (
        <div className="pointer-events-none absolute bottom-3 left-3 z-[400] rounded-lg border border-sky-500/50 bg-slate-950/90 px-3 py-1.5 font-mono text-[11px] text-sky-200">
          {mapTool === "add_waypoint"
            ? "Click map to append waypoint"
            : mapTool === "draw_fence_poly"
            ? `Click map to add polygon vertex (${pendingFenceVertices.length} placed)`
            : "Click map to set circle fence center"}
        </div>
      )}
    </div>
  );
};
