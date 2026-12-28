"""Pure-Python PDF 1.4 generator for AeroShield security assessment & incident reports.

Uses standard PDF Type1 fonts (Helvetica / Courier) with automatic word wrap
and multi-page pagination — zero external PDF dependencies required.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.security.mitre_ics import get_mitre_for_finding, get_mitre_for_rule

PAGE_W = 612  # US Letter pt
PAGE_H = 792
MARGIN_X = 48
TOP_Y = 744
BOTTOM_Y = 54


def _pdf_escape(text: str) -> str:
    safe = (text or "").replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    # Strip non-Latin1 characters cleanly for Type1 Helvetica/Courier
    return "".join(ch if 32 <= ord(ch) <= 126 else ("-" if ch in "—–→↔" else " ") for ch in safe)


def _wrap(text: str, max_chars: int) -> List[str]:
    words = (text or "").split()
    if not words:
        return [""]
    lines: List[str] = []
    cur = words[0]
    for w in words[1:]:
        if len(cur) + 1 + len(w) <= max_chars:
            cur += " " + w
        else:
            lines.append(cur)
            cur = w
    lines.append(cur)
    return lines


class _PDFWriter:
    def __init__(self, title: str):
        self.title = title
        self.pages: List[List[str]] = []
        self.cur: List[str] = []
        self.y = TOP_Y
        self._new_page(first=True)

    def _new_page(self, first: bool = False) -> None:
        if self.cur:
            self.pages.append(self.cur)
        self.cur = []
        self.y = TOP_Y
        if first:
            # Dark navy header banner
            self.cur.append(f"0.04 0.08 0.16 rg 0 {PAGE_H - 68} {PAGE_W} 68 re f")
            self.cur.append(f"0.06 0.65 0.91 rg 0 {PAGE_H - 72} {PAGE_W} 4 re f")
            self.cur.append(f"1 1 1 rg BT /F2 17 Tf {MARGIN_X} {PAGE_H - 36} Td ({_pdf_escape(self.title)}) Tj ET")
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            self.cur.append(f"0.75 0.85 0.96 rg BT /F1 9 Tf {MARGIN_X} {PAGE_H - 54} Td (Generated {ts} | Isolated Damn Vulnerable Drone Lab) Tj ET")
            self.y = PAGE_H - 94
        else:
            self.cur.append(f"0.45 0.50 0.58 rg BT /F1 8 Tf {MARGIN_X} {PAGE_H - 30} Td ({_pdf_escape(self.title)}) Tj ET")
            self.y = PAGE_H - 52

    def ensure(self, need: float) -> None:
        if self.y - need < BOTTOM_Y:
            self._new_page(first=False)

    def heading(self, text: str) -> None:
        self.ensure(28)
        self.y -= 8
        self.cur.append(f"0.06 0.35 0.58 rg BT /F2 12 Tf {MARGIN_X} {self.y} Td ({_pdf_escape(text)}) Tj ET")
        self.y -= 6
        self.cur.append(f"0.75 0.82 0.90 RG 0.8 w {MARGIN_X} {self.y} m {PAGE_W - MARGIN_X} {self.y} l S")
        self.y -= 13

    def text(self, text: str, size: float = 9.5, font: str = "F1", color: str = "0.14 0.17 0.22", indent: float = 0.0, max_chars: int = 92) -> None:
        for ln in _wrap(text, max_chars):
            self.ensure(size + 4)
            self.cur.append(f"{color} rg BT /{font} {size} Tf {MARGIN_X + indent} {self.y} Td ({_pdf_escape(ln)}) Tj ET")
            self.y -= size + 3.5

    def kv(self, key: str, value: str) -> None:
        self.ensure(14)
        self.cur.append(f"0.25 0.30 0.38 rg BT /F2 9 Tf {MARGIN_X} {self.y} Td ({_pdf_escape(key)}:) Tj ET")
        self.cur.append(f"0.12 0.15 0.20 rg BT /F1 9 Tf {MARGIN_X + 150} {self.y} Td ({_pdf_escape(value[:95])}) Tj ET")
        self.y -= 13

    def bar(self, label: str, value: float, max_val: float, rgb: str = "0.06 0.58 0.84") -> None:
        self.ensure(16)
        self.cur.append(f"0.18 0.22 0.28 rg BT /F1 9 Tf {MARGIN_X} {self.y} Td ({_pdf_escape(label[:34])}) Tj ET")
        bx = MARGIN_X + 185
        bw = 250.0
        fill = bw * max(0.0, min(1.0, value / max_val if max_val > 0 else 0.0))
        self.cur.append(f"0.90 0.92 0.95 rg {bx} {self.y - 1} {bw} 9 re f")
        self.cur.append(f"{rgb} rg {bx} {self.y - 1} {fill:.1f} 9 re f")
        self.cur.append(f"0.15 0.18 0.22 rg BT /F2 8.5 Tf {bx + bw + 8} {self.y} Td ({value:.1f} / {max_val:.0f}) Tj ET")
        self.y -= 15

    def spacer(self, pts: float = 6) -> None:
        self.y -= pts

    def render(self) -> bytes:
        if self.cur:
            self.pages.append(self.cur)
            self.cur = []

        # Footer page numbers
        total = len(self.pages)
        for idx, ops in enumerate(self.pages, start=1):
            ops.append(f"0.45 0.50 0.58 rg BT /F1 8 Tf {MARGIN_X} 26 Td (AeroShield Research-Grade UAV Security Report  |  Page {idx} of {total}) Tj ET")

        objects: List[bytes] = []

        def add_obj(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        f1 = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        f2 = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
        f3 = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
        pages_id = add_obj(b"")  # placeholder

        page_ids: List[int] = []
        for ops in self.pages:
            stream_data = "\n".join(ops).encode("latin-1", errors="ignore")
            content_id = add_obj(
                f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii") + stream_data + b"\nendstream"
            )
            pid = add_obj(
                f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                f"/Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R /F3 {f3} 0 R >> >> "
                f"/Contents {content_id} 0 R >>".encode("ascii")
            )
            page_ids.append(pid)

        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
        catalog_id = add_obj(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii"))

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0]
        for idx, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(obj)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)


def build_security_assessment_pdf(
    posture: Dict[str, Any],
    findings: List[dict],
    incidents: List[dict],
    risk_explanation: Dict[str, Any],
    forensics_verify: Dict[str, Any],
    evaluation: Optional[Dict[str, Any]] = None,
) -> bytes:
    pdf = _PDFWriter("AeroShield UAV Security Assessment Report")

    pdf.heading("1. Executive Summary & Security Posture")
    pdf.kv("Overall Posture Score", f"{posture.get('score', 0)} / 100 (Grade {posture.get('grade', 'F')})")
    pdf.kv("Current Risk Score", f"{risk_explanation.get('score', 0)} / 100 ({risk_explanation.get('level', 'LOW')}, Engine v{risk_explanation.get('formula_version', '2.0')})")
    pdf.kv("Findings Recorded", f"{len(findings)} total ({sum(1 for f in findings if f.get('classification')=='CONFIRMED')} confirmed)")
    pdf.kv("Persistent Incidents", f"{len(incidents)}")
    pdf.kv("Forensics Chain Status", f"{'VERIFIED INTACT' if forensics_verify.get('verified') else 'ISSUE DETECTED'} ({forensics_verify.get('checked_count', 0)} records)")
    pdf.spacer(4)
    for pillar in posture.get("pillars") or []:
        rgb = "0.10 0.65 0.42" if pillar["score"] / max(pillar["max"], 1) >= 0.7 else ("0.88 0.56 0.12" if pillar["score"] / max(pillar["max"], 1) >= 0.4 else "0.84 0.24 0.28")
        pdf.bar(pillar["name"], float(pillar["score"]), float(pillar["max"]), rgb=rgb)
        pdf.text(pillar["detail"], size=7.8, color="0.38 0.42 0.48", indent=12, max_chars=96)

    pdf.spacer(4)
    pdf.text(
        "Scope Note: All live observations in this report originate from the isolated Damn Vulnerable Drone (DVD) Docker simulation lab (10.13.0.0/24). Synthetic corpus evaluation metrics are reported separately and must not be interpreted as physical UAV field performance.",
        size=8.5, color="0.36 0.40 0.46",
    )

    if evaluation:
        pdf.heading("2. Detection Accuracy Evaluation")
        cs = evaluation.get("controlled_synthetic") or {}
        pdf.text(
            f"Dataset A (Controlled Synthetic Multi-Variant, {cs.get('attack_cases_total', 0)} attack variants + {cs.get('benign_events_total', 0)} benign events): "
            f"TP={cs.get('tp', 0)}, FP={cs.get('fp', 0)}, FN={cs.get('fn', 0)}, TN={cs.get('tn', 0)} | "
            f"Precision={cs.get('precision', 0):.4f}, Recall={cs.get('recall', 0):.4f}, F1={cs.get('f1_score', 0):.4f}, FPR={cs.get('fpr', 0):.4f}",
            size=9.0,
        )
        live = evaluation.get("live_dvd_benign_baseline") or {}
        if live.get("measured"):
            pdf.text(
                f"Dataset B (Live DVD Benign Wire Baseline, {live.get('duration_s')}s, {live.get('events_observed')} events): "
                f"total_alerts={live.get('total_alerts')}, FP/min={live.get('fp_per_min')}, FP/1000={live.get('fp_per_1000_events')}, by_rule={live.get('alerts_by_rule')}",
                size=9.0,
            )

    pdf.heading("3. Vulnerability Assessment Findings")
    if not findings:
        pdf.text("No findings recorded yet. Run POST /api/assessment/scan against DVD.")
    for f in findings:
        mi = get_mitre_for_finding(f.get("finding_id", ""))
        cvss = f"{f['cvss_score']:.1f}" if f.get("cvss_score") is not None else "N/A"
        mt = f"MITRE ICS: {mi['technique_id']} ({mi['technique_name']})" if mi.get("mapped") else "MITRE ICS: Unmapped"
        pdf.ensure(46)
        pdf.text(
            f"{f['finding_id']} | {f['title']}  [{f['classification']} | {f['severity']} | CVSS {cvss} | {f.get('verification_status', 'OPEN')}]",
            size=9.3, font="F2", color="0.08 0.16 0.28",
        )
        pdf.text(f"Component: {f.get('affected_component')} | {mt}", size=8.0, color="0.32 0.36 0.44", indent=10)
        pdf.text(f"Impact: {f.get('potential_impact')}", size=8.3, indent=10, max_chars=96)
        pdf.text(f"Mitigation: {f.get('recommended_mitigation')}", size=8.3, color="0.08 0.38 0.22", indent=10, max_chars=96)
        pdf.spacer(3)

    pdf.heading("4. Persistent Incidents & Risk Explanation")
    pdf.text(f"Risk formula: {risk_explanation.get('formula', '')}", size=8.0, font="F3", max_chars=92)
    pdf.spacer(3)
    if not incidents:
        pdf.text("No persisted incidents recorded yet.")
    for inc in incidents[:15]:
        mi = get_mitre_for_rule(inc.get("primary_rule_id", ""))
        mt = f"{mi['technique_id']} ({mi['technique_name']})" if mi.get("mapped") else "Unmapped"
        pdf.text(
            f"{inc['incident_id']} [{inc['status']} | {inc['highest_severity']} | Risk {inc.get('risk_score', 0):.1f}] — {inc.get('title')} ({inc.get('alert_count', 0)} hits) | Sources: {', '.join(inc.get('source_ips') or []) or 'none'} | MITRE ICS: {mt}",
            size=8.6,
        )
        if inc.get("finding_ids") or inc.get("evidence_ids"):
            pdf.text(
                f"Linked findings: {', '.join(inc.get('finding_ids') or []) or '-'} | Evidence: {', '.join(inc.get('evidence_ids') or []) or '-'}",
                size=7.9, color="0.35 0.40 0.48", indent=10,
            )

    pdf.heading("5. Digital Forensics Integrity Manifest")
    pdf.kv("Records Verified", str(forensics_verify.get("checked_count", 0)))
    pdf.kv("Chain Head SHA-256", str(forensics_verify.get("chain_head", ""))[:64])
    pdf.kv("HMAC Key Source", str(forensics_verify.get("hmac_key_source", "")))
    pdf.kv("Integrity Issues", str(len(forensics_verify.get("issues") or [])))
    pdf.text(str(forensics_verify.get("integrity_notice", "")), size=8.2, color="0.48 0.30 0.08")

    return pdf.render()


def build_incident_pdf(
    incident: dict,
    linked_findings: List[dict],
    linked_evidence: List[dict],
    forensics_verify: Dict[str, Any],
) -> bytes:
    pdf = _PDFWriter(f"AeroShield Incident Report - {incident.get('incident_id', '')}")
    mi = get_mitre_for_rule(incident.get("primary_rule_id", ""))
    pdf.heading("Incident Summary")
    pdf.kv("Incident ID", str(incident.get("incident_id", "")))
    pdf.kv("Title / Rule", f"{incident.get('title', '')} ({incident.get('primary_rule_id', '')})")
    pdf.kv("Status / Severity", f"{incident.get('status', '')} / {incident.get('highest_severity', '')}")
    pdf.kv("Source IPs", ", ".join(incident.get("source_ips") or []) or "none")
    pdf.kv("Risk Score", f"{incident.get('risk_score', 0):.1f} / 100")
    pdf.kv("MITRE ATT&CK (ICS)", f"{mi['technique_id']} - {mi['technique_name']}" if mi.get("mapped") else "Unmapped")
    pdf.text(f"Justification: {mi.get('justification', '')}", size=8.5, color="0.30 0.34 0.42")
    if incident.get("resolution_summary"):
        pdf.text(f"Resolution Summary: {incident['resolution_summary']}", size=9.0, color="0.08 0.38 0.22")

    pdf.heading("Investigation Timeline")
    for item in (incident.get("timeline") or [])[-30:]:
        pdf.text(f"[{item.get('ts_iso', '')[:19]}] {item.get('event')} by {item.get('actor')}: {item.get('detail')}", size=8.3)

    pdf.heading("Correlated Vulnerability Findings")
    if not linked_findings:
        pdf.text("No vulnerability findings linked yet.")
    for f in linked_findings:
        pdf.text(f"{f['finding_id']} [{f['classification']} | {f['severity']} | CVSS {f.get('cvss_score')}] {f['title']}", size=8.5)

    pdf.heading("Linked Forensic Evidence")
    if not linked_evidence:
        pdf.text("No forensic evidence records linked yet.")
    for ev in linked_evidence:
        pdf.text(f"{ev['evidence_id']} ({ev['artifact_type']}) SHA-256={ev['payload_sha256']}", size=8.0, font="F3")
        pdf.text(f"  Summary: {ev.get('summary')} | Prev: {ev.get('prev_hash', '')[:16]}...", size=8.0, color="0.32 0.36 0.44")

    pdf.heading("Integrity Verification Note")
    pdf.text(
        f"Chain Verified: {forensics_verify.get('verified')} ({forensics_verify.get('checked_count')} records, head={str(forensics_verify.get('chain_head', ''))[:24]}...). "
        + str(forensics_verify.get("integrity_notice", "")),
        size=8.2, color="0.48 0.30 0.08",
    )
    return pdf.render()
