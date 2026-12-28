"""API-key authentication and role-based access control (RBAC) for AeroShield.

Zero hardcoded credentials are stored in source code. Operators supply keys
via environment variables documented in ``.env.example``:
  - ``AEROSHIELD_AUTH_MODE``: ``optional`` (default local lab) or ``enforced``.
    If any key variable is set and mode is unset, auth automatically enforces.
  - ``AEROSHIELD_VIEWER_KEY``: read-only access to monitoring & verification.
  - ``AEROSHIELD_ANALYST_KEY``: triage, vulnerability scans, exports, GCS plan.
  - ``AEROSHIELD_ADMIN_KEY``: runtime threshold tuning, destructive attacks.
  - ``AEROSHIELD_CORS_ORIGINS``: comma-separated explicit allowed origins.
"""

from __future__ import annotations

import hmac
import os
from dataclasses import dataclass
from typing import Callable, List, Optional

from fastapi import HTTPException, Request

ROLE_RANK = {
    "viewer": 1,
    "analyst": 2,
    "admin": 3,
}

DEFAULT_CORS_ORIGINS = [
    "http://localhost:5001",
    "http://127.0.0.1:5001",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]


@dataclass(frozen=True)
class Principal:
    actor: str
    role: str
    authenticated: bool
    mode: str


def _configured_keys() -> dict[str, str]:
    keys: dict[str, str] = {}
    for role, env_name in (
        ("viewer", "AEROSHIELD_VIEWER_KEY"),
        ("analyst", "AEROSHIELD_ANALYST_KEY"),
        ("admin", "AEROSHIELD_ADMIN_KEY"),
    ):
        val = (os.environ.get(env_name) or "").strip()
        if val:
            keys[role] = val
    return keys


def get_auth_mode() -> str:
    raw = (os.environ.get("AEROSHIELD_AUTH_MODE") or "").strip().lower()
    if raw in ("enforced", "required", "strict"):
        return "enforced"
    if raw in ("optional", "lab", "local", "off"):
        return "optional"
    # Auto-enforce whenever any API key is configured.
    return "enforced" if _configured_keys() else "optional"


def get_cors_origins() -> List[str]:
    raw = (os.environ.get("AEROSHIELD_CORS_ORIGINS") or "").strip()
    if not raw:
        return list(DEFAULT_CORS_ORIGINS)
    origins = [o.strip() for o in raw.split(",") if o.strip() and o.strip() != "*"]
    return origins or list(DEFAULT_CORS_ORIGINS)


def _extract_token(request: Request) -> str:
    hdr_key = (request.headers.get("X-API-Key") or "").strip()
    if hdr_key:
        return hdr_key
    auth = (request.headers.get("Authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def resolve_principal(request: Request) -> Principal:
    mode = get_auth_mode()
    keys = _configured_keys()
    token = _extract_token(request)

    if token:
        for role in ("admin", "analyst", "viewer"):
            expected = keys.get(role)
            if expected and hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8")):
                actor = (request.headers.get("X-Analyst") or f"{role}-key").strip()[:64]
                return Principal(actor=actor or f"{role}-key", role=role, authenticated=True, mode=mode)
        if mode == "enforced" or keys:
            raise HTTPException(status_code=401, detail="Invalid API key")

    if mode == "enforced":
        if not keys:
            raise HTTPException(
                status_code=503,
                detail="Authentication is enforced but no AEROSHIELD_*_KEY environment variable is configured.",
            )
        raise HTTPException(status_code=401, detail="API key required (X-API-Key or Authorization: Bearer)")

    actor = (request.headers.get("X-Analyst") or "local-operator").strip()[:64]
    return Principal(actor=actor or "local-operator", role="admin", authenticated=False, mode=mode)


def require_role(minimum_role: str = "viewer") -> Callable[[Request], Principal]:
    min_rank = ROLE_RANK.get(minimum_role, 1)

    def _dep(request: Request) -> Principal:
        principal = resolve_principal(request)
        if ROLE_RANK.get(principal.role, 0) < min_rank:
            raise HTTPException(
                status_code=403,
                detail=f"Insufficient role '{principal.role}'; requires '{minimum_role}' or higher.",
            )
        return principal

    return _dep


def optional_principal(request: Optional[Request]) -> Principal:
    if request is None:
        return Principal(actor="system", role="admin", authenticated=False, mode=get_auth_mode())
    return resolve_principal(request)


def get_auth_status() -> dict:
    keys = _configured_keys()
    return {
        "mode": get_auth_mode(),
        "roles_configured": sorted(keys.keys()),
        "key_count": len(keys),
        "cors_origins": get_cors_origins(),
        "tls_note": "Terminate TLS via reverse proxy (nginx/Caddy) outside loopback.",
    }
