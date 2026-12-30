import { formatIstIsoDateTime, formatIstIsoTime, formatIstTimeFromMs } from "../utils/time";
import React, { useCallback, useEffect, useState } from "react";
import {
  Camera,
  CheckCircle2,
  Download,
  FileText,
  Lock,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { apiFetch } from "../utils/api";
import type { InvestigationPivot } from "../types/soc";

interface EvidenceItem {
  evidence_id: string;
  seq: number;
  artifact_type: string;
  source: string;
  summary: string;
  provenance: Record<string, unknown>;
  payload_sha256: string;
  file_path: string | null;
  file_sha256: string | null;
  prev_hash: string;
  entry_hash: string;
  manifest_hmac: string;
  finding_ids: string[];
  incident_ids: string[];
  timestamp_iso: string;
  payload: unknown;
}

interface CustodyRow {
  id: number;
  evidence_id: string | null;
  action: string;
  actor: string;
  actor_role: string;
  detail: string;
  timestamp_iso: string;
}

interface VerifyResult {
  verified: boolean;
  checked_count: number;
  chain_head: string;
  issues: { evidence_id: string; reason: string }[];
  checked_at: string;
  hmac_key_source: string;
  integrity_notice: string;
}

export const DigitalForensicsView: React.FC<{ onOpenInvestigation?: (pivot: InvestigationPivot) => void }> = ({
  onOpenInvestigation,
}) => {
  const [items, setItems] = useState<EvidenceItem[]>([]);
  const [custody, setCustody] = useState<CustodyRow[]>([]);
  const [selected, setSelected] = useState<EvidenceItem | null>(null);
  const [typeFilter, setTypeFilter] = useState("ALL");
  const [q, setQ] = useState("");
  const [verifyRes, setVerifyRes] = useState<VerifyResult | null>(null);
  const [pane, setPane] = useState<"evidence" | "custody">("evidence");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const qs = new URLSearchParams({ artifact_type: typeFilter, q, limit: "200" });
      const res = await apiFetch(`/api/forensics/evidence?${qs.toString()}`);
      if (!res.ok) return;
      const data = await res.json();
      setItems(data.evidence || []);
      setCustody(data.custody_recent || []);
      if (!selected && data.evidence?.length) setSelected(data.evidence[0]);
    } catch {
      // ignore transient error
    }
  }, [typeFilter, q, selected]);

  useEffect(() => {
    void load();
  }, [typeFilter, q]); // eslint-disable-line react-hooks/exhaustive-deps

  const captureSnapshot = async () => {
    setBusy(true);
    try {
      const res = await apiFetch("/api/forensics/snapshot", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          summary: `Live forensic snapshot (${formatIstTimeFromMs(Date.now())})`,
          artifact_type: "SNAPSHOT",
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      setSelected(data.evidence);
      setMsg(`Captured immutable snapshot ${data.evidence.evidence_id} (SHA-256 ${data.evidence.payload_sha256.slice(0, 16)}…)`);
      await load();
    } catch (e) {
      setMsg(`Snapshot failed: ${String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const verifyAll = async () => {
    setBusy(true);
    try {
      const res = await apiFetch("/api/forensics/verify", { method: "POST" });
      const data = (await res.json()) as VerifyResult;
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setVerifyRes(data);
      setMsg(data.verified ? `Integrity verified across ${data.checked_count} record(s).` : `Integrity check detected ${data.issues.length} issue(s)!`);
      await load();
    } catch (e) {
      setMsg(`Verification failed: ${String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const exportBundle = async (fmt: "json" | "jsonl") => {
    try {
      const res = await apiFetch(`/api/forensics/export?format=${fmt}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `aeroshield-forensics-bundle.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
      await load();
    } catch (e) {
      setMsg(`Export failed: ${String(e)}`);
    }
  };

  return (
    <div className="space-y-4">
      <div className="soc-surface space-y-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-white">Digital Forensics &amp; Chain of Custody</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Append-only SHA-256 hash-chained evidence vault with HMAC-SHA256 manifest signing and read-only artifact snapshots (<code className="font-mono">0444</code>).
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button disabled={busy} onClick={() => void captureSnapshot()} className="inline-flex items-center gap-1.5 rounded-xl bg-sky-500 px-3.5 py-2 text-xs font-bold text-slate-950 hover:bg-sky-400 disabled:opacity-50">
              <Camera size={13} /> Capture Snapshot
            </button>
            <button disabled={busy} onClick={() => void verifyAll()} className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-50">
              <ShieldCheck size={13} /> Verify Integrity
            </button>
            <button onClick={() => void exportBundle("json")} className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-sky-400">
              <Download size={13} /> JSON
            </button>
            <button onClick={() => void exportBundle("jsonl")} className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-sky-400">
              <Download size={13} /> JSONL
            </button>
          </div>
        </div>

        <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-950/20 px-3 py-2 text-[11px] text-amber-200">
          <Lock size={14} className="mt-0.5 shrink-0" />
          <span>
            Hashes alone are not tamper-proof if an attacker controls both the database and signing key. For legal non-repudiation, store{" "}
            <code className="font-mono">AEROSHIELD_FORENSICS_HMAC_KEY</code> in an external KMS/HSM and replicate manifests to WORM storage.
          </span>
        </div>

        {verifyRes && (
          <div className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 font-mono text-[11px] ${verifyRes.verified ? "border-emerald-500/40 bg-emerald-950/25 text-emerald-200" : "border-rose-500/45 bg-rose-950/30 text-rose-200"}`}>
            <span className="inline-flex items-center gap-1.5 font-semibold">
              {verifyRes.verified ? <CheckCircle2 size={14} /> : <ShieldAlert size={14} />}
              {verifyRes.verified ? `CHAIN INTACT · ${verifyRes.checked_count} records` : `TAMPER DETECTED · ${verifyRes.issues.length} issue(s)`}
            </span>
            <span>Head: {verifyRes.chain_head.slice(0, 16)}… · Key: {verifyRes.hmac_key_source}</span>
          </div>
        )}

        {msg && <div className="rounded-lg border border-sky-500/30 bg-sky-950/25 px-3 py-1.5 font-mono text-[11px] text-sky-200">{msg}</div>}
      </div>

      {/* Tabs: Evidence Browser vs Chain of Custody */}
      <div className="soc-surface space-y-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="soc-pill-tabs">
            <button onClick={() => setPane("evidence")} className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold ${pane === "evidence" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"}`}>
              Evidence Browser ({items.length})
            </button>
            <button onClick={() => setPane("custody")} className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold ${pane === "custody" ? "bg-sky-500 text-slate-950" : "text-slate-400 hover:text-slate-200"}`}>
              Chain of Custody ({custody.length})
            </button>
          </div>
          {pane === "evidence" && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <div className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#060b16] px-2.5 py-1">
                <Search size={12} className="text-slate-400" />
                <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search evidence..." className="w-36 bg-transparent text-xs text-white focus:outline-none" />
              </div>
              <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="rounded-lg border border-slate-700 bg-[#060b16] px-2 py-1 font-mono text-[11px] text-slate-200">
                <option value="ALL">All Types</option>
                {["ALERT", "SNAPSHOT", "VULN_SCAN", "PCAP", "TLOG", "TELEMETRY_LOG", "EVENT"].map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
          )}
        </div>

        {pane === "evidence" ? (
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            <div className="max-h-[420px] space-y-2 overflow-y-auto xl:col-span-6">
              {items.length === 0 ? (
                <div className="soc-surface-muted p-6 text-center text-xs text-slate-400">
                  No evidence records yet. Trigger a scan, capture a snapshot, or wait for a live IDS alert.
                </div>
              ) : (
                items.map((ev) => (
                  <button
                    key={ev.evidence_id}
                    onClick={() => setSelected(ev)}
                    className={`w-full rounded-xl border p-3 text-left text-xs transition ${
                      selected?.evidence_id === ev.evidence_id
                        ? "border-sky-400 bg-sky-500/10"
                        : "border-slate-800 bg-[#080f1e] hover:border-slate-600"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-bold text-sky-300">{ev.evidence_id}</span>
                      <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-200">{ev.artifact_type}</span>
                    </div>
                    <div className="mt-1 font-medium text-white">{ev.summary}</div>
                    <div className="mt-1 flex items-center justify-between font-mono text-[10px] text-slate-400">
                      <span>SHA-256: {ev.payload_sha256.slice(0, 14)}…</span>
                      <span>{formatIstIsoTime(ev.timestamp_iso)}</span>
                    </div>
                  </button>
                ))
              )}
            </div>

            <div className="soc-surface-muted space-y-3 p-4 text-xs xl:col-span-6">
              {!selected ? (
                <div className="flex h-48 items-center justify-center text-slate-500">Select an evidence item to inspect hashes and payload.</div>
              ) : (
                <>
                  <div className="flex items-center gap-2 font-semibold text-white">
                    <FileText size={14} className="text-sky-400" /> {selected.evidence_id} · {selected.artifact_type}
                  </div>
                  <div className="space-y-1 font-mono text-[10px]">
                    <div className="truncate text-slate-300">Payload SHA-256: <span className="text-emerald-300">{selected.payload_sha256}</span></div>
                    <div className="truncate text-slate-300">Prev Hash: <span className="text-slate-400">{selected.prev_hash}</span></div>
                    <div className="truncate text-slate-300">Entry Hash: <span className="text-sky-300">{selected.entry_hash}</span></div>
                    <div className="truncate text-slate-300">HMAC Signature: <span className="text-amber-300">{selected.manifest_hmac}</span></div>
                    {selected.file_path && <div className="truncate text-slate-300">Vault File (0444): <span className="text-slate-200">{selected.file_path}</span></div>}
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#060b16] p-3">
                    <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      <span>Provenance &amp; Links</span>
                      {onOpenInvestigation && (selected.incident_ids.length > 0 || selected.source?.startsWith("ids:")) && (
                        <div className="flex flex-wrap gap-1.5 normal-case">
                          {selected.incident_ids.map((iid) => (
                            <button
                              key={iid}
                              type="button"
                              onClick={() =>
                                onOpenInvestigation({
                                  incidentId: iid,
                                  tab: "evidence",
                                  originLabel: "Forensics Vault",
                                })
                              }
                              className="rounded border border-sky-500/40 bg-sky-500/10 px-2 py-0.5 font-mono text-[10px] text-sky-300 hover:bg-sky-500/20"
                            >
                              {iid} →
                            </button>
                          ))}
                          {selected.incident_ids.length === 0 && selected.source?.startsWith("ids:") && (
                            <button
                              type="button"
                              onClick={() =>
                                onOpenInvestigation({
                                  ruleId: selected.source.slice(4),
                                  tab: "evidence",
                                  originLabel: "Forensics Vault",
                                })
                              }
                              className="rounded border border-sky-500/40 bg-sky-500/10 px-2 py-0.5 font-mono text-[10px] text-sky-300 hover:bg-sky-500/20"
                            >
                              Rule {selected.source.slice(4)} →
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                    <pre className="max-h-24 overflow-auto font-mono text-[10px] text-slate-300">
                      {JSON.stringify({ provenance: selected.provenance, findings: selected.finding_ids, incidents: selected.incident_ids }, null, 2)}
                    </pre>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#060b16] p-3">
                    <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">Captured Payload</div>
                    <pre className="max-h-40 overflow-auto font-mono text-[10px] text-slate-300">
                      {JSON.stringify(selected.payload, null, 2)}
                    </pre>
                  </div>
                </>
              )}
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-slate-800/80">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#080f1e] text-[11px] font-semibold text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">Timestamp (IST)</th>
                  <th className="px-3 py-2.5">Action</th>
                  <th className="px-3 py-2.5">Evidence</th>
                  <th className="px-3 py-2.5">Actor / Role</th>
                  <th className="px-3 py-2.5">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono text-[11px]">
                {custody.map((c) => (
                  <tr key={c.id} className="hover:bg-slate-800/40">
                    <td className="whitespace-nowrap px-3 py-2 text-slate-400">{formatIstIsoDateTime(c.timestamp_iso)}</td>
                    <td className={`px-3 py-2 font-semibold ${c.action === "TAMPER_DETECTED" ? "text-rose-300" : c.action === "VERIFIED" ? "text-emerald-300" : "text-sky-300"}`}>
                      {c.action}
                    </td>
                    <td className="px-3 py-2 text-slate-200">{c.evidence_id || "MANIFEST"}</td>
                    <td className="px-3 py-2 text-slate-300">{c.actor} ({c.actor_role})</td>
                    <td className="px-3 py-2 font-sans text-slate-300">{c.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
