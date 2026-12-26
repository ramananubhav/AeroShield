import React, { useEffect, useMemo, useRef, useState } from "react";
import L from "leaflet";
import "leaflet/dist/leaflet.css";
import { Crosshair, Map as MapIcon, Maximize2, Satellite } from "lucide-react";
import type { MAVEvent, MissionWaypoint, TelemetrySnapshot } from "../types/soc";

interface Props {
  events: MAVEvent[];
  telemetry: TelemetrySnapshot | null;
  attackerIps: Set<string>;
  waypoints?: MissionWaypoint[];
}

const DEFAULT_CENTER: [number, number] = [37.241861, -115.796917];

export const LiveGpsMap: React.FC<Props> = ({ events, telemetry, attackerIps, waypoints = [] }) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<L.Map | null>(null);
  const tileRef = useRef<L.TileLayer | null>(null);
  const trackLayerRef = useRef<L.LayerGroup | null>(null);
  const droneMarkerRef = useRef<L.Marker | null>(null);

  const [basemap, setBasemap] = useState<"satellite" | "dark">("satellite");
  const [followDrone, setFollowDrone] = useState<boolean>(true);
  const followRef = useRef(followDrone);
  followRef.current = followDrone;

  const coords = useMemo(() => {
    const pts: { lat: number; lon: number; alt: number; ip: string }[] = [];
    // events arrive newest-first; reverse to build chronological track
    for (let i = events.length - 1; i >= 0; i--) {
      const ev = events[i];
      if (ev.position && ev.position.lat != null && ev.position.lon != null) {
        pts.push({
          lat: ev.position.lat,
          lon: ev.position.lon,
          alt: ev.position.alt ?? 0,
          ip: ev.source_ip || "127.0.0.1",
        });
      }
    }
    if (telemetry?.position?.lat != null && telemetry?.position?.lon != null) {
      pts.push({
        lat: telemetry.position.lat,
        lon: telemetry.position.lon,
        alt: telemetry.position.alt ?? 0,
        ip: telemetry.last_source_ip || "10.13.0.3",
      });
    }
    return pts;
  }, [events, telemetry]);

  const currentPos: [number, number] = useMemo(() => {
    if (telemetry?.position?.lat != null && telemetry?.position?.lon != null) {
      return [telemetry.position.lat, telemetry.position.lon];
    }
    const last = coords[coords.length - 1];
    return last ? [last.lat, last.lon] : DEFAULT_CENTER;
  }, [telemetry, coords]);

  // Initialize Leaflet map once
  useEffect(() => {
    if (!containerRef.current || mapRef.current) return;

    const map = L.map(containerRef.current, {
      center: currentPos,
      zoom: 16,
      zoomControl: true,
      attributionControl: false,
    });

    const layerGroup = L.layerGroup().addTo(map);
    const droneIcon = L.divIcon({
      className: "",
      iconSize: [24, 24],
      iconAnchor: [12, 12],
      html: `<div style="width:24px;height:24px;border-radius:9999px;background:rgba(14,165,233,0.28);border:2px solid #38bdf8;display:flex;align-items:center;justify-content:center;box-shadow:0 0 12px rgba(56,189,248,0.8);"><div style="width:8px;height:8px;border-radius:9999px;background:#22c55e;"></div></div>`,
    });
    const marker = L.marker(currentPos, { icon: droneIcon }).addTo(map);

    map.on("dragstart", () => {
      setFollowDrone(false);
    });

    mapRef.current = map;
    trackLayerRef.current = layerGroup;
    droneMarkerRef.current = marker;

    const el = containerRef.current;
    const ro =
      typeof ResizeObserver !== "undefined"
        ? new ResizeObserver(() => {
            map.invalidateSize({ animate: false });
          })
        : null;
    ro?.observe(el);
    const raf = requestAnimationFrame(() => map.invalidateSize({ animate: false }));

    return () => {
      cancelAnimationFrame(raf);
      ro?.disconnect();
      map.remove();
      mapRef.current = null;
      tileRef.current = null;
      trackLayerRef.current = null;
      droneMarkerRef.current = null;
    };
  }, []);

  // Swap tile provider cleanly
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    if (tileRef.current) {
      map.removeLayer(tileRef.current);
    }
    const url =
      basemap === "satellite"
        ? "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}"
        : "https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png";
    tileRef.current = L.tileLayer(url, { maxZoom: 19 }).addTo(map);
  }, [basemap]);

  // Update drone position, track polyline, and flagged GPS jump pins
  useEffect(() => {
    const map = mapRef.current;
    const layer = trackLayerRef.current;
    const marker = droneMarkerRef.current;
    if (!map || !layer || !marker) return;

    marker.setLatLng(currentPos);
    marker.bindTooltip(
      `Drone (${telemetry?.flight_mode || "ACTIVE"})<br/>${currentPos[0].toFixed(5)}, ${currentPos[1].toFixed(5)}`,
      { direction: "top", offset: [0, -10] }
    );

    layer.clearLayers();
    if (waypoints.length >= 2) {
      L.polyline(
        waypoints.map((w) => [w.lat, w.lon] as [number, number]),
        { color: "#22c55e", weight: 2, dashArray: "6 4", opacity: 0.9 }
      ).addTo(layer);
      waypoints.forEach((w, idx) => {
        L.circleMarker([w.lat, w.lon], {
          radius: 4,
          color: "#22c55e",
          fillColor: "#22c55e",
          fillOpacity: 0.85,
        })
          .bindTooltip(`Planned WP${idx}: ${w.lat.toFixed(5)}, ${w.lon.toFixed(5)}`)
          .addTo(layer);
      });
    }
    if (coords.length > 1) {
      const normalPts = coords
        .filter((p) => !(attackerIps.has(p.ip) && p.ip !== "10.13.0.3"))
        .map((p) => [p.lat, p.lon] as [number, number]);
      if (normalPts.length > 1) {
        L.polyline(normalPts, { color: "#38bdf8", weight: 2.5, opacity: 0.85 }).addTo(layer);
      }
      for (const p of coords) {
        if (attackerIps.has(p.ip) && p.ip !== "10.13.0.3") {
          L.circleMarker([p.lat, p.lon], {
            radius: 6,
            color: "#f43f5e",
            fillColor: "#ef4444",
            fillOpacity: 0.85,
            weight: 2,
          })
            .bindPopup(`Flagged GPS point from <b>${p.ip}</b><br/>${p.lat.toFixed(5)}, ${p.lon.toFixed(5)}`)
            .addTo(layer);
        }
      }
    }

    if (followRef.current) {
      map.panTo(currentPos, { animate: true, duration: 0.35 });
    }
  }, [coords, currentPos, attackerIps, waypoints, telemetry?.flight_mode]);

  const handleRecenter = () => {
    setFollowDrone(true);
    mapRef.current?.setView(currentPos, Math.max(mapRef.current.getZoom(), 16), { animate: true });
  };

  const handleFitTrack = () => {
    const map = mapRef.current;
    if (!map) return;
    const allPts: [number, number][] = [
      ...coords.map((p) => [p.lat, p.lon] as [number, number]),
      ...waypoints.map((w) => [w.lat, w.lon] as [number, number]),
      currentPos,
    ];
    if (allPts.length <= 1) {
      handleRecenter();
      return;
    }
    setFollowDrone(false);
    const bounds = L.latLngBounds(allPts);
    map.fitBounds(bounds.pad(0.18), { maxZoom: 18, animate: true });
  };

  return (
    <div className="flex min-h-[300px] flex-1 flex-col gap-2.5 rounded-xl border border-slate-800/80 bg-[#080f1e] p-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="font-mono text-[11px] text-slate-300">
          Lat: <span className="text-sky-300">{currentPos[0].toFixed(6)}</span> · Lon:{" "}
          <span className="text-sky-300">{currentPos[1].toFixed(6)}</span> · Alt:{" "}
          <span className="text-emerald-300">
            {telemetry?.position?.alt != null ? `${telemetry.position.alt.toFixed(1)} m` : "—"}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={() => setBasemap((b) => (b === "satellite" ? "dark" : "satellite"))}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-medium text-slate-200 hover:border-sky-400"
          >
            {basemap === "satellite" ? <MapIcon size={12} /> : <Satellite size={12} />}
            {basemap === "satellite" ? "Dark Map" : "Satellite"}
          </button>
          <button
            onClick={handleFitTrack}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-medium text-slate-200 hover:border-sky-400"
            title="Zoom out cleanly to fit the entire flight path and planned waypoints"
          >
            <Maximize2 size={12} /> Fit Track
          </button>
          <button
            onClick={handleRecenter}
            className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium ${
              followDrone
                ? "border-sky-500/50 bg-sky-500/15 text-sky-200"
                : "border-slate-700 bg-slate-900 text-slate-300 hover:border-sky-400"
            }`}
          >
            <Crosshair size={12} /> {followDrone ? "Following Drone" : "Center on Drone"}
          </button>
        </div>
      </div>

      <div ref={containerRef} className="z-0 min-h-[260px] w-full flex-1 overflow-hidden rounded-xl border border-slate-800" />
    </div>
  );
};
