import React, { useEffect, useRef } from "react";

interface Props {
  active?: boolean;
  syncNonce?: number;
}

export const LiveDvdSitesView: React.FC<Props> = ({ active = false, syncNonce = 0 }) => {
  const iframeRef = useRef<HTMLIFrameElement | null>(null);

  useEffect(() => {
    if (!active && syncNonce === 0) return;
    try {
      iframeRef.current?.contentWindow?.postMessage("aeroshield-sync-dvd-stages", "*");
    } catch {
      /* ignore cross-origin or unmounted iframe */
    }
  }, [active, syncNonce]);

  return (
    <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden rounded-lg border border-slate-800 bg-[#0b1222] shadow-lg">
      <iframe
        ref={iframeRef}
        src="/dvd-proxy/simulator/"
        title="Drone Simulator Console (Port 8000)"
        className="h-full min-h-0 w-full flex-1 border-0 bg-white"
      />
    </div>
  );
};
