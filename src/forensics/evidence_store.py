"""Hash-chained Digital Forensics Evidence Store with HMAC manifest signing.

Security model (honest limitation documented explicitly):
  - Every evidence payload is hashed with SHA-256 and chained to the prior
    entry (``entry_hash = sha256(prev_hash | evidence_id | payload_sha256 | iso)``).
  - Each manifest link is signed with HMAC-SHA256 using ``AEROSHIELD_FORENSICS_HMAC_KEY``
    (or an auto-generated CSPRNG key saved to ``runs/.forensics_key`` with mode 0600).
  - Finalized raw artifact files written under ``runs/forensics_vault/`` are
    chmod'd read-only (``0444``) to prevent accidental edits.
  - SHA-256 hashes alone are **not** tamper-proof if an attacker controls both
    the database and the local HMAC key. Production deployments must store the
    signing key externally (HSM/KMS) and replicate manifests to WORM storage.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.core.db import PlatformDB

GENESIS_HASH = "0" * 64
ARTIFACT_TYPES = ("ALERT", "EVENT", "PCAP", "TLOG", "TELEMETRY_LOG", "VULN_SCAN", "SNAPSHOT")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _load_or_create_hmac_key(key_path: Path) -> bytes:
    env_key = (os.environ.get("AEROSHIELD_FORENSICS_HMAC_KEY") or "").strip()
    if env_key:
        return env_key.encode("utf-8")
    if key_path.exists():
        raw = key_path.read_text(encoding="utf-8").strip()
        if raw:
            return raw.encode("utf-8")
    key_path.parent.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_hex(32)
    key_path.write_text(generated, encoding="utf-8")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return generated.encode("utf-8")


class ForensicEvidenceStore:
    """SQLite-backed forensic evidence vault with SHA-256 chaining and custody log."""

    def __init__(
        self,
        db: PlatformDB,
        vault_dir: Path | str | None = None,
        key_path: Path | str | None = None,
    ):
        self.db = db
        base_dir = db.db_path.parent
        self.vault_dir = Path(vault_dir) if vault_dir else base_dir / "forensics_vault"
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self._key_path = Path(key_path) if key_path else base_dir / ".forensics_key"
        self._hmac_key = _load_or_create_hmac_key(self._key_path)

    def _compute_entry_hash(self, prev_hash: str, evidence_id: str, payload_sha256: str, timestamp_iso: str) -> str:
        material = f"{prev_hash}|{evidence_id}|{payload_sha256}|{timestamp_iso}".encode("utf-8")
        return _sha256_bytes(material)

    def _compute_hmac(self, entry_hash: str, file_sha256: Optional[str]) -> str:
        msg = f"{entry_hash}|{file_sha256 or ''}".encode("utf-8")
        return hmac.new(self._hmac_key, msg, hashlib.sha256).hexdigest()

    def _append_custody(
        self,
        conn,
        evidence_id: Optional[str],
        action: str,
        actor: str,
        actor_role: str,
        detail: str,
        ts: Optional[float] = None,
    ) -> None:
        now = float(ts if ts is not None else time.time())
        conn.execute(
            """
            INSERT INTO custody_log (evidence_id, action, actor, actor_role, detail, timestamp, timestamp_iso)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (evidence_id, action, actor, actor_role, detail, now, _iso_utc(now)),
        )

    def record_evidence(
        self,
        artifact_type: str,
        source: str,
        summary: str,
        payload: Any,
        provenance: Optional[Dict[str, Any]] = None,
        finding_ids: Optional[List[str]] = None,
        incident_ids: Optional[List[str]] = None,
        raw_bytes: Optional[bytes] = None,
        raw_ext: str = ".json",
        actor: str = "system",
        actor_role: str = "system",
        write_vault_file: bool = True,
        flight_session_id: Optional[str] = None,
    ) -> dict:
        atype = str(artifact_type or "SNAPSHOT").upper()
        if atype not in ARTIFACT_TYPES:
            atype = "SNAPSHOT"

        ts = time.time()
        ts_iso = _iso_utc(ts)
        payload_json = _canonical_json(payload)
        payload_sha = _sha256_bytes(payload_json.encode("utf-8"))
        prov_json = _canonical_json(provenance or {})
        fids = sorted({str(x) for x in (finding_ids or []) if x})
        iids = sorted({str(x) for x in (incident_ids or []) if x})

        with self.db.connect() as conn:
            last = conn.execute(
                "SELECT seq, entry_hash FROM evidence_records ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq = int(last["seq"]) + 1 if last else 1
            prev_hash = str(last["entry_hash"]) if last else GENESIS_HASH
            evidence_id = f"EVD-{seq:05d}"

            file_path_str: Optional[str] = None
            file_sha: Optional[str] = None
            if write_vault_file:
                ext = raw_ext if raw_ext.startswith(".") else f".{raw_ext}"
                target = self.vault_dir / f"{evidence_id}{ext}"
                blob = raw_bytes if raw_bytes is not None else payload_json.encode("utf-8")
                target.write_bytes(blob)
                file_sha = _sha256_bytes(blob)
                try:
                    os.chmod(target, 0o444)
                except OSError:
                    pass
                file_path_str = str(target)

            entry_hash = self._compute_entry_hash(prev_hash, evidence_id, payload_sha, ts_iso)
            manifest_hmac = self._compute_hmac(entry_hash, file_sha)

            conn.execute(
                """
                INSERT INTO evidence_records (
                    evidence_id, seq, artifact_type, source, summary, provenance_json,
                    payload_json, payload_sha256, file_path, file_sha256,
                    prev_hash, entry_hash, manifest_hmac,
                    finding_ids_json, incident_ids_json, flight_session_id, timestamp, timestamp_iso
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id, seq, atype, source, summary, prov_json,
                    payload_json, payload_sha, file_path_str, file_sha,
                    prev_hash, entry_hash, manifest_hmac,
                    json.dumps(fids), json.dumps(iids), flight_session_id, ts, ts_iso,
                ),
            )
            self._append_custody(
                conn,
                evidence_id,
                "COLLECTED",
                actor,
                actor_role,
                f"Collected {atype} from {source} (sha256={payload_sha[:12]}…)",
                ts=ts,
            )

        return self.get_evidence(evidence_id) or {}

    @staticmethod
    def _row_to_dict(row, include_payload: bool = True) -> dict:
        item = {
            "evidence_id": row["evidence_id"],
            "seq": row["seq"],
            "artifact_type": row["artifact_type"],
            "source": row["source"],
            "summary": row["summary"],
            "provenance": json.loads(row["provenance_json"] or "{}"),
            "payload_sha256": row["payload_sha256"],
            "file_path": row["file_path"],
            "file_sha256": row["file_sha256"],
            "prev_hash": row["prev_hash"],
            "entry_hash": row["entry_hash"],
            "manifest_hmac": row["manifest_hmac"],
            "finding_ids": json.loads(row["finding_ids_json"] or "[]"),
            "incident_ids": json.loads(row["incident_ids_json"] or "[]"),
            "flight_session_id": row["flight_session_id"] if "flight_session_id" in row.keys() else None,
            "timestamp": row["timestamp"],
            "timestamp_iso": row["timestamp_iso"],
        }
        if include_payload:
            try:
                item["payload"] = json.loads(row["payload_json"] or "{}")
            except json.JSONDecodeError:
                item["payload"] = row["payload_json"]
        return item

    def get_evidence(self, evidence_id: str) -> Optional[dict]:
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM evidence_records WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            return self._row_to_dict(row, include_payload=True) if row else None

    def list_evidence(
        self,
        artifact_type: Optional[str] = None,
        incident_id: Optional[str] = None,
        finding_id: Optional[str] = None,
        q: str = "",
        limit: int = 200,
    ) -> List[dict]:
        clauses: List[str] = []
        params: List[Any] = []
        if artifact_type and artifact_type.upper() != "ALL":
            clauses.append("artifact_type = ?")
            params.append(artifact_type.upper())
        if incident_id:
            clauses.append("incident_ids_json LIKE ?")
            params.append(f'%"{incident_id}"%')
        if finding_id:
            clauses.append("finding_ids_json LIKE ?")
            params.append(f'%"{finding_id}"%')
        if q.strip():
            like = f"%{q.strip()}%"
            clauses.append("(evidence_id LIKE ? OR summary LIKE ? OR source LIKE ? OR provenance_json LIKE ?)")
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM evidence_records {where} ORDER BY seq DESC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        with self.db.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_dict(r, include_payload=True) for r in rows]

    def link_reference(
        self,
        evidence_id: str,
        incident_id: Optional[str] = None,
        finding_id: Optional[str] = None,
        actor: str = "soc-analyst",
        actor_role: str = "analyst",
    ) -> Optional[dict]:
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT finding_ids_json, incident_ids_json FROM evidence_records WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            if not row:
                return None
            fids = json.loads(row["finding_ids_json"] or "[]")
            iids = json.loads(row["incident_ids_json"] or "[]")
            if finding_id and finding_id not in fids:
                fids.append(finding_id)
                conn.execute(
                    "UPDATE evidence_records SET finding_ids_json = ? WHERE evidence_id = ?",
                    (json.dumps(sorted(fids)), evidence_id),
                )
                self._append_custody(
                    conn, evidence_id, "LINKED_FINDING", actor, actor_role,
                    f"Linked evidence {evidence_id} to finding {finding_id}",
                )
            if incident_id and incident_id not in iids:
                iids.append(incident_id)
                conn.execute(
                    "UPDATE evidence_records SET incident_ids_json = ? WHERE evidence_id = ?",
                    (json.dumps(sorted(iids)), evidence_id),
                )
                self._append_custody(
                    conn, evidence_id, "LINKED_INCIDENT", actor, actor_role,
                    f"Linked evidence {evidence_id} to incident {incident_id}",
                )
        return self.get_evidence(evidence_id)

    def verify_integrity(self, actor: str = "system", actor_role: str = "viewer") -> dict:
        """Verify every payload SHA-256, vault file SHA-256, hash chain link, and HMAC signature."""
        ts = time.time()
        issues: List[dict] = []
        with self.db.connect() as conn:
            rows = conn.execute("SELECT * FROM evidence_records ORDER BY seq ASC").fetchall()
            expected_prev = GENESIS_HASH
            for row in rows:
                eid = row["evidence_id"]
                re_payload_sha = _sha256_bytes(row["payload_json"].encode("utf-8"))
                if re_payload_sha != row["payload_sha256"]:
                    issues.append({"evidence_id": eid, "reason": "payload_sha256_mismatch"})
                if row["prev_hash"] != expected_prev:
                    issues.append({"evidence_id": eid, "reason": "chain_prev_hash_broken"})
                re_entry_hash = self._compute_entry_hash(
                    row["prev_hash"], eid, row["payload_sha256"], row["timestamp_iso"]
                )
                if re_entry_hash != row["entry_hash"]:
                    issues.append({"evidence_id": eid, "reason": "entry_hash_mismatch"})
                re_hmac = self._compute_hmac(row["entry_hash"], row["file_sha256"])
                if not hmac.compare_digest(re_hmac, row["manifest_hmac"]):
                    issues.append({"evidence_id": eid, "reason": "manifest_hmac_mismatch"})
                fpath = row["file_path"]
                if fpath:
                    p = Path(fpath)
                    if not p.exists():
                        issues.append({"evidence_id": eid, "reason": "vault_file_missing"})
                    else:
                        disk_sha = _sha256_bytes(p.read_bytes())
                        if disk_sha != row["file_sha256"]:
                            issues.append({"evidence_id": eid, "reason": "vault_file_sha256_mismatch"})
                expected_prev = row["entry_hash"]

            ok = len(issues) == 0
            detail = (
                f"Verified {len(rows)} evidence record(s); chain head={expected_prev[:12]}…"
                if ok
                else f"INTEGRITY FAILURE: {len(issues)} issue(s) across {len(rows)} record(s)"
            )
            self._append_custody(
                conn, None, "VERIFIED" if ok else "TAMPER_DETECTED",
                actor, actor_role, detail, ts=ts,
            )

        return {
            "verified": ok,
            "checked_count": len(rows),
            "chain_head": expected_prev,
            "issues": issues,
            "checked_at": _iso_utc(ts),
            "hmac_key_source": "env" if os.environ.get("AEROSHIELD_FORENSICS_HMAC_KEY") else "local_0600_keyfile",
            "integrity_notice": (
                "SHA-256 + local HMAC detects accidental edits and out-of-band tampering. "
                "For legal non-repudiation, store the HMAC key in an external KMS/HSM and replicate manifests to WORM storage."
            ),
        }

    def get_last_verification(self) -> Optional[dict]:
        """Return the most recent VERIFIED / TAMPER_DETECTED custody row regardless of alert volume."""
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM custody_log WHERE action IN ('VERIFIED', 'TAMPER_DETECTED') "
                "ORDER BY id DESC LIMIT 1"
            ).fetchone()
            return dict(row) if row else None

    def list_custody(self, evidence_id: Optional[str] = None, limit: int = 200) -> List[dict]:
        sql = "SELECT * FROM custody_log"
        params: List[Any] = []
        if evidence_id:
            sql += " WHERE evidence_id = ?"
            params.append(evidence_id)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        with self.db.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def export_bundle(
        self,
        fmt: str = "json",
        actor: str = "soc-analyst",
        actor_role: str = "analyst",
    ) -> tuple[str, str]:
        records = list(reversed(self.list_evidence(limit=1000)))
        custody = self.list_custody(limit=1000)
        ts = time.time()
        head = records[-1]["entry_hash"] if records else GENESIS_HASH
        with self.db.connect() as conn:
            self._append_custody(
                conn, None, "EXPORTED", actor, actor_role,
                f"Exported {len(records)} evidence record(s) as {fmt.lower()}",
                ts=ts,
            )

        if fmt.lower() == "jsonl":
            body = "\n".join(_canonical_json(r) for r in records) + ("\n" if records else "")
            return body, "application/x-ndjson"

        bundle = {
            "manifest": {
                "generator": "AeroShield-ForensicsVault",
                "exported_at": _iso_utc(ts),
                "record_count": len(records),
                "chain_head": head,
                "hmac_key_source": "env" if os.environ.get("AEROSHIELD_FORENSICS_HMAC_KEY") else "local_0600_keyfile",
                "integrity_notice": (
                    "Verify individual payload_sha256, prev_hash -> entry_hash links, and manifest_hmac "
                    "using the protected signing key."
                ),
            },
            "evidence": records,
            "chain_of_custody": custody,
        }
        return json.dumps(bundle, indent=2), "application/json"
