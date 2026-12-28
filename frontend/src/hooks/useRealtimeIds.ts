import { useCallback, useEffect, useRef, useState } from "react";
import type { MetricSample, RealtimePayload } from "../types/soc";

export type StreamMode = "WS_LIVE" | "POLLING" | "PAUSED";

export function useRealtimeIds() {
  const [data, setData] = useState<RealtimePayload | null>(null);
  const [mode, setMode] = useState<StreamMode>("WS_LIVE");
  const [paused, setPaused] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<MetricSample[]>([]);
  const [lastFrameAt, setLastFrameAt] = useState<number>(0);

  const pausedRef = useRef(paused);
  pausedRef.current = paused;
  const lastHistoryAtRef = useRef<number>(0);

  const pushSample = useCallback((payload: RealtimePayload) => {
    setData((prev) => (prev ? { ...prev, ...payload } : payload));
    setError(null);
    const now = Date.now();
    setLastFrameAt(now);
    if (now - lastHistoryAtRef.current >= 1000 || lastHistoryAtRef.current === 0) {
      lastHistoryAtRef.current = now;
      setHistory((prev) => {
        const next: MetricSample[] = [
          ...prev,
          {
            t: now,
            eps: payload.summary?.event_rate_eps ?? 0,
            risk: payload.summary?.risk_score ?? 0,
            alerts: payload.summary?.total_alerts ?? 0,
          },
        ];
        return next.slice(-60);
      });
    }
  }, []);

  const fetchHttpSnapshot = useCallback(async () => {
    try {
      const [sumR, statR, telR, evtR, altR, incR, srcR, atkR, rulR, misR, dvdR, mpR, logR, fltR] = await Promise.all([
        fetch("/api/ids/soc/summary").then((r) => r.json()),
        fetch("/api/ids/status").then((r) => r.json()),
        fetch("/api/ids/telemetry").then((r) => r.json()),
        fetch("/api/ids/events?limit=45").then((r) => r.json()),
        fetch("/api/ids/alerts?limit=120").then((r) => r.json()),
        fetch("/api/ids/soc/incidents").then((r) => r.json()),
        fetch("/api/ids/soc/sources").then((r) => r.json()),
        fetch("/api/ids/dvd/attacks").then((r) => r.json()),
        fetch("/api/ids/rules").then((r) => r.json()),
        fetch("/api/ids/mission").then((r) => r.json()),
        fetch("/api/ids/dvd/ports").then((r) => r.json()),
        fetch("/api/ids/mavproxy/telemetry?limit=240").then((r) => r.json()),
        fetch("/api/ids/telemetry/logs?limit=150").then((r) => r.json()),
        fetch("/api/flight/state").then((r) => (r.ok ? r.json() : undefined)).catch(() => undefined),
      ]);
      pushSample({
        summary: sumR,
        status: statR,
        capture: statR?.capture,
        telemetry: telR,
        flight: fltR,
        events: evtR.events || [],
        alerts: altR.alerts || [],
        incidents: incR.incidents || [],
        sources: srcR.sources || [],
        attacks: atkR.attacks || [],
        rules: rulR.rules || [],
        mission: misR,
        dvd_ports: dvdR,
        mavproxy: mpR,
        telemetry_logs: logR.logs || [],
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reach IDS API");
    }
  }, [pushSample]);

  useEffect(() => {
    if (paused) {
      setMode("PAUSED");
      return;
    }

    let ws: WebSocket | null = null;
    let fallbackTimer: number | null = null;
    let reconnectTimer: number | null = null;
    let initialWaitTimer: number | null = null;
    let unmounted = false;

    const clearInitialWait = () => {
      if (initialWaitTimer !== null) {
        window.clearTimeout(initialWaitTimer);
        initialWaitTimer = null;
      }
    };

    const startPollingFallback = () => {
      if (fallbackTimer !== null) return;
      setMode("POLLING");
      void fetchHttpSnapshot();
      fallbackTimer = window.setInterval(() => {
        if (!pausedRef.current) void fetchHttpSnapshot();
      }, 1500);
    };

    const stopPollingFallback = () => {
      if (fallbackTimer !== null) {
        window.clearInterval(fallbackTimer);
        fallbackTimer = null;
      }
    };

    const connectWs = () => {
      if (unmounted || pausedRef.current) return;
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${proto}//${window.location.host}/api/ids/ws`;
      try {
        ws = new WebSocket(wsUrl);
        ws.onopen = () => {
          if (unmounted) return;
          stopPollingFallback();
          setMode("WS_LIVE");
          setError(null);
        };
        ws.onmessage = (evt) => {
          if (unmounted || pausedRef.current) return;
          clearInitialWait();
          try {
            const parsed = JSON.parse(evt.data) as RealtimePayload;
            pushSample(parsed);
          } catch {
            // ignore malformed frame
          }
        };
        ws.onerror = () => {
          if (!unmounted) startPollingFallback();
        };
        ws.onclose = () => {
          if (unmounted || pausedRef.current) return;
          startPollingFallback();
          reconnectTimer = window.setTimeout(connectWs, 3000);
        };
      } catch {
        startPollingFallback();
      }
    };

    // Prefer immediate WS frame; fall back to HTTP snapshot only if WS takes >900ms
    initialWaitTimer = window.setTimeout(() => {
      if (!unmounted && !pausedRef.current) void fetchHttpSnapshot();
    }, 900);
    connectWs();

    return () => {
      unmounted = true;
      clearInitialWait();
      stopPollingFallback();
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      if (ws) ws.close();
    };
  }, [paused, fetchHttpSnapshot, pushSample]);

  return {
    data,
    mode,
    paused,
    setPaused,
    error,
    history,
    lastFrameAt,
    refreshNow: fetchHttpSnapshot,
  };
}
