import React, { useCallback, useEffect, useState } from "react";
import { Download, RefreshCw, Shield, Wifi } from "lucide-react";
import { apiFetch } from "../utils/api";

interface PosturePillar {
  name: string;
  score: number;
  max: number;
  detail: string;
}

interface PostureData {
  posture: {
    score: number;
    grade: string;
    max_score: number;
    methodology: string;
    pillars: PosturePillar[];
  };
  topology: {
    network?: {
      bridge_interface?: string;
      subnet?: string;
      containers?: { id: string; name: string; ip: string; role: string; status?: string }[];
    };
    ports: { id: string; service: string; proto: string; port: number; reachable: boolean; target: string }[];
    capture: { running: boolean; mode: string; bridge?: string; pps: number };
  };
}

export const AttackSurfacePanel: React.FC = () => {
  const [data, setData] = useState<PostureData | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch("/api/posture");
      if (res.ok) setData((await res.json()) as PostureData);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const downloadPdf = async () => {
    const res = await apiFetch("/api/reports/security-assessment.pdf");
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "aeroshield-security-assessment.pdf";
    a.click();
    URL.revokeObjectURL(url);
  };

  const containers = data?.topology.network?.containers || [];
  const ports = data?.topology.ports || [];
  const portOnline = (num: number) => ports.some((p) => p.port === num && p.reachable);
  const findIp = (match: string, fallback: string) =>
    containers.find((c) => c.name.toLowerCase().includes(match))?.ip || fallback;

  const posture = data?.posture;
  const gradeTone =
    !posture ? "text-slate-300" : posture.score >= 80 ? "text-emerald-300" : posture.score >= 60 ? "text-amber-300" : "text-rose-300";

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
      {/* Left: UAV Attack Surface Topology SVG */}
      <div className="soc-surface space-y-3 p-5 xl:col-span-7">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white">UAV Attack Surface Topology (DVD)</h3>
            <p className="text-[11px] text-slate-400">
              Live Docker bridge{" "}
              <span className="font-mono text-sky-300">{data?.topology.network?.bridge_interface || "br-simulator"}</span>{" "}
              ({data?.topology.network?.subnet || "10.13.0.0/24"}) · Passive mirror{" "}
              <span className="font-mono text-emerald-300">
                {data?.topology.capture.running ? `${data.topology.capture.pps} pps` : "stopped"}
              </span>
            </p>
          </div>
          <button
            onClick={() => void load()}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:border-sky-400"
          >
            <RefreshCw size={12} className={loading ? "animate-spin" : ""} /> Refresh
          </button>
        </div>

        <div className="overflow-x-auto rounded-xl border border-slate-800/80 bg-[#060b16] p-2">
          <svg viewBox="0 0 680 250" className="w-full min-w-[520px] select-none" role="img" aria-label="DVD Attack Surface Topology">
            {/* Link paths */}
            <line x1="150" y1="75" x2="265" y2="75" stroke="#38bdf8" strokeWidth="2" strokeDasharray="5 4" />
            <text x="207" y="65" textAnchor="middle" fill="#7dd3fc" fontSize="9" fontFamily="monospace">JSON/FDM 9002</text>

            <line x1="395" y1="75" x2="505" y2="75" stroke="#f59e0b" strokeWidth="2.2" />
            <text x="450" y="65" textAnchor="middle" fill="#fcd34d" fontSize="9" fontFamily="monospace">UART / 5760</text>

            <line x1="570" y1="112" x2="570" y2="162" stroke="#f43f5e" strokeWidth="2" />
            <text x="580" y="141" fill="#fda4af" fontSize="9" fontFamily="monospace">UDP 14550/55</text>

            {/* Shared Docker bridge bus tapped passively by AeroShield */}
            <line x1="85" y1="138" x2="582" y2="138" stroke="#10b981" strokeWidth="1.6" strokeDasharray="6 4" opacity="0.7" />
            <line x1="85" y1="112" x2="85" y2="138" stroke="#10b981" strokeWidth="1.2" strokeDasharray="3 3" opacity="0.55" />
            <line x1="330" y1="112" x2="330" y2="138" stroke="#10b981" strokeWidth="1.2" strokeDasharray="3 3" opacity="0.55" />
            <line x1="528" y1="112" x2="528" y2="138" stroke="#10b981" strokeWidth="1.2" strokeDasharray="3 3" opacity="0.55" />
            <line x1="325" y1="138" x2="325" y2="162" stroke="#10b981" strokeWidth="2.2" strokeDasharray="4 3" />
            <text x="195" y="132" textAnchor="middle" fill="#6ee7b7" fontSize="8.5" fontFamily="monospace">
              {data?.topology.network?.bridge_interface || "br-simulator"} (shared bridge)
            </text>
            <text x="412" y="153" textAnchor="middle" fill="#6ee7b7" fontSize="8.5" fontFamily="monospace">AF_PACKET passive tap</text>

            {/* Node: Simulator */}
            <rect x="20" y="38" width="130" height="74" rx="10" fill="#0d1526" stroke={portOnline(8000) ? "#38bdf8" : "#475569"} strokeWidth="1.8" />
            <text x="85" y="60" textAnchor="middle" fill="#ffffff" fontSize="11" fontWeight="700">Simulator</text>
            <text x="85" y="75" textAnchor="middle" fill="#38bdf8" fontSize="9.5" fontFamily="monospace">{findIp("sim", "10.13.0.5")}</text>
            <text x="85" y="92" textAnchor="middle" fill="#94a3b8" fontSize="8.5" fontFamily="monospace">HTTP :8000 · :8080</text>

            {/* Node: Flight Controller */}
            <rect x="265" y="38" width="130" height="74" rx="10" fill="#0d1526" stroke={portOnline(5762) ? "#f59e0b" : "#475569"} strokeWidth="1.8" />
            <text x="330" y="60" textAnchor="middle" fill="#ffffff" fontSize="11" fontWeight="700">Flight Controller</text>
            <text x="330" y="75" textAnchor="middle" fill="#fcd34d" fontSize="9.5" fontFamily="monospace">{findIp("flight", "10.13.0.2")}</text>
            <text x="330" y="92" textAnchor="middle" fill="#94a3b8" fontSize="8.5" fontFamily="monospace">ArduCopter :5762</text>

            {/* Node: Companion Computer */}
            <rect x="505" y="38" width="155" height="74" rx="10" fill="#0d1526" stroke={portOnline(5760) ? "#f43f5e" : "#475569"} strokeWidth="1.8" />
            <text x="582" y="59" textAnchor="middle" fill="#ffffff" fontSize="11" fontWeight="700">Companion Computer</text>
            <text x="582" y="74" textAnchor="middle" fill="#fda4af" fontSize="9.5" fontFamily="monospace">{findIp("companion", "10.13.0.3")}</text>
            <text x="582" y="90" textAnchor="middle" fill="#94a3b8" fontSize="8.5" fontFamily="monospace">:5760 :3000 :2223 :554</text>

            {/* Node: Ground Control Station */}
            <rect x="505" y="162" width="155" height="68" rx="10" fill="#0d1526" stroke={portOnline(14551) ? "#fb923c" : "#475569"} strokeWidth="1.8" />
            <text x="582" y="183" textAnchor="middle" fill="#ffffff" fontSize="11" fontWeight="700">GCS (MAVProxy/QGC)</text>
            <text x="582" y="198" textAnchor="middle" fill="#fdba74" fontSize="9.5" fontFamily="monospace">{findIp("ground", "10.13.0.4")}</text>
            <text x="582" y="213" textAnchor="middle" fill="#94a3b8" fontSize="8.5" fontFamily="monospace">UDP :14551 · :14555</text>

            {/* Node: AeroShield Passive IDS */}
            <rect x="245" y="162" width="160" height="68" rx="10" fill="#052e23" stroke="#10b981" strokeWidth="2" />
            <text x="325" y="184" textAnchor="middle" fill="#ecfdf5" fontSize="11" fontWeight="700">AeroShield IDS</text>
            <text x="325" y="199" textAnchor="middle" fill="#6ee7b7" fontSize="9" fontFamily="monospace">tshark + L0–L3 + Vault</text>
            <text x="325" y="214" textAnchor="middle" fill="#a7f3d0" fontSize="8.5" fontFamily="monospace">Read-only · Port :5001</text>

            {/* Legend */}
            <circle cx="30" cy="196" r="4" fill="#f43f5e" />
            <text x="40" y="199" fill="#cbd5e1" fontSize="9">Unsigned / Exposed</text>
            <circle cx="30" cy="214" r="4" fill="#10b981" />
            <text x="40" y="217" fill="#cbd5e1" fontSize="9">Passive Monitoring</text>
          </svg>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
          <Wifi size={12} className="text-sky-400" />
          <span>{ports.filter((p) => p.reachable).length}/{ports.length} DVD endpoints reachable on host/bridge</span>
        </div>
      </div>

      {/* Right: Security Posture Score Card */}
      <div className="soc-surface flex flex-col justify-between space-y-4 p-5 xl:col-span-5">
        <div className="space-y-3">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h3 className="flex items-center gap-1.5 text-sm font-semibold text-white">
                <Shield size={15} className="text-sky-400" /> Security Posture Score
              </h3>
              <p className="mt-0.5 text-[11px] text-slate-400">{posture?.methodology || "Computing posture from live DVD telemetry and findings..."}</p>
            </div>
            <div className="text-right">
              <div className={`font-mono text-3xl font-extrabold leading-none ${gradeTone}`}>
                {posture ? posture.score.toFixed(0) : "—"}
              </div>
              <div className="mt-1 font-mono text-[11px] text-slate-400">Grade {posture?.grade || "—"}</div>
            </div>
          </div>

          <div className="space-y-2.5 pt-1">
            {(posture?.pillars || []).map((p) => {
              const pct = Math.max(0, Math.min(100, (p.score / Math.max(p.max, 1)) * 100));
              const barColor = pct >= 70 ? "bg-emerald-500" : pct >= 40 ? "bg-amber-400" : "bg-rose-500";
              return (
                <div key={p.name} className="space-y-1 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-slate-200">{p.name}</span>
                    <span className="font-mono text-[11px] text-slate-300">
                      {p.score.toFixed(1)} / {p.max.toFixed(0)}
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-slate-900">
                    <div className={`h-full ${barColor}`} style={{ width: `${pct}%` }} />
                  </div>
                  <div className="text-[10px] text-slate-400">{p.detail}</div>
                </div>
              );
            })}
          </div>
        </div>

        <button
          onClick={() => void downloadPdf()}
          className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-sky-500 px-4 py-2 text-xs font-bold text-slate-950 hover:bg-sky-400"
        >
          <Download size={14} /> Download Security Assessment PDF
        </button>
      </div>
    </div>
  );
};
