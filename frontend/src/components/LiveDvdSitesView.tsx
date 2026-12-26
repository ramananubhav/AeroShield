import React from "react";

export const LiveDvdSitesView: React.FC = () => (
  <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden rounded-lg border border-slate-800 bg-[#0b1222] shadow-lg">
    <iframe
      src="/dvd-proxy/simulator/"
      title="Drone Simulator Console (Port 8000)"
      className="h-full min-h-0 w-full flex-1 border-0 bg-white"
    />
  </div>
);
