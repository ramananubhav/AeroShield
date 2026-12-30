"""Reverse HTTP + WebSocket proxy for Damn Vulnerable Drone hosted web consoles."""

import asyncio
import html
import re
import subprocess
from typing import Dict
from urllib.parse import urlsplit

import httpx
import websockets
from fastapi import APIRouter, HTTPException, Request, Response, WebSocket, WebSocketDisconnect

proxy_router = APIRouter()

DVD_WEB_TARGETS: Dict[str, str] = {
    "simulator": "http://127.0.0.1:8000",
    "gazebo": "http://127.0.0.1:8080",
    "companion": "http://127.0.0.1:3000",
}

_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "content-encoding",
}


_SIMULATOR_UI_FIX = r"""
<style id="aeroshield-dvd-ui-fix">
  #layoutDrawer #layoutDrawer_nav {
    width: 248px !important;
    min-width: 248px !important;
    max-width: 248px !important;
    flex: 0 0 248px !important;
    overflow-x: hidden !important;
  }
  body.dvd-sidebar-collapsed #layoutDrawer #layoutDrawer_nav {
    width: 56px !important;
    min-width: 56px !important;
    max-width: 56px !important;
    flex: 0 0 56px !important;
  }
  #layoutDrawer_nav .dvd-sidebar-header {
    display: flex !important;
    align-items: center !important;
    justify-content: space-between !important;
    gap: 8px !important;
    padding: 6px 12px 10px !important;
    overflow: hidden !important;
  }
  #layoutDrawer_nav .dvd-sidebar-brand {
    display: flex !important;
    align-items: center !important;
    gap: 8px !important;
    min-width: 0 !important;
    flex: 1 1 auto !important;
    overflow: hidden !important;
  }
  #layoutDrawer_nav .dvd-sidebar-title {
    font-size: 11px !important;
    line-height: 1.2 !important;
    font-weight: 700 !important;
    letter-spacing: 0.02em !important;
    white-space: normal !important;
    word-break: normal !important;
    overflow-wrap: normal !important;
  }
  #dvd-sidebar-toggle {
    width: 28px !important;
    height: 28px !important;
    min-width: 28px !important;
    flex: 0 0 28px !important;
    padding: 0 !important;
    overflow: hidden !important;
    display: inline-flex !important;
    align-items: center !important;
    justify-content: center !important;
    position: relative !important;
  }
  #dvd-sidebar-toggle > i.material-icons {
    display: none !important;
  }
  #dvd-sidebar-toggle .dvd-toggle-chevron {
    display: inline-flex !important;
    align-items: center !important;
    justify-content: center !important;
    width: 18px !important;
    height: 18px !important;
    transition: transform 0.2s ease !important;
  }
  body.dvd-sidebar-collapsed #dvd-sidebar-toggle .dvd-toggle-chevron {
    transform: rotate(180deg) !important;
  }
  #layoutDrawer_nav .nav-link {
    display: flex !important;
    align-items: center !important;
    gap: 10px !important;
    padding: 10px 12px !important;
    min-height: 40px !important;
    font-size: 13px !important;
    line-height: 1.25 !important;
    white-space: nowrap !important;
    overflow-wrap: normal !important;
    word-break: normal !important;
    overflow: hidden !important;
    text-overflow: ellipsis !important;
  }
  #layoutDrawer_nav .drawer-menu-nested .nav-link {
    padding: 8px 12px 8px 42px !important;
    font-size: 12.5px !important;
    white-space: normal !important;
    overflow-wrap: break-word !important;
  }
  #layoutDrawer_nav .nav-link .nav-link-icon {
    display: inline-flex !important;
    align-items: center !important;
    justify-content: center !important;
    width: 20px !important;
    height: 20px !important;
    flex: 0 0 20px !important;
    margin-right: 0 !important;
  }
  #layoutDrawer_nav .nav-link .drawer-collapse-arrow {
    display: inline-flex !important;
    align-items: center !important;
    justify-content: center !important;
    width: 18px !important;
    height: 18px !important;
    flex: 0 0 18px !important;
    margin-left: auto !important;
    line-height: 1 !important;
  }
  body.dvd-sidebar-collapsed #layoutDrawer_nav .dvd-sidebar-brand {
    display: none !important;
  }
  body.dvd-sidebar-collapsed #layoutDrawer_nav .dvd-sidebar-header {
    justify-content: center !important;
    padding: 6px 6px 10px !important;
  }
  body.dvd-sidebar-collapsed #layoutDrawer_nav .nav-link {
    justify-content: center !important;
    padding: 10px 0 !important;
    gap: 0 !important;
    font-size: 0 !important;
  }
  body.dvd-sidebar-collapsed #layoutDrawer_nav .nav-link .nav-link-icon {
    width: 20px !important;
    height: 20px !important;
    font-size: 0 !important;
  }
  #open_qgc {
    display: flex !important;
    align-items: center !important;
    justify-content: center !important;
    gap: 7px !important;
    width: calc(100% - 20px) !important;
    max-width: calc(100% - 20px) !important;
    margin: 8px 10px 12px !important;
    padding: 9px 10px !important;
    font-size: 10.5px !important;
    line-height: 1.2 !important;
    font-weight: 600 !important;
    letter-spacing: 0.015em !important;
    white-space: nowrap !important;
    overflow: hidden !important;
    box-sizing: border-box !important;
    flex-shrink: 0 !important;
  }
  #open_qgc .dvd-qgc-label {
    min-width: 0 !important;
    overflow: hidden !important;
    text-overflow: ellipsis !important;
  }
  body.dvd-sidebar-collapsed #open_qgc {
    width: 40px !important;
    height: 40px !important;
    padding: 0 !important;
    margin: 8px auto 12px !important;
    gap: 0 !important;
  }
  .dvd-mi {
    display: inline-flex !important;
    align-items: center !important;
    justify-content: center !important;
    line-height: 1 !important;
    vertical-align: middle !important;
    flex-shrink: 0 !important;
    font-style: normal !important;
    font-size: 0 !important;
  }
  .dvd-mi svg {
    display: block !important;
    flex-shrink: 0 !important;
  }
  /* Hide raw ligature text until JS swaps icons to inline SVG */
  i.material-icons:not(.dvd-mi-ready) {
    font-size: 0 !important;
    width: 18px !important;
    height: 18px !important;
    display: inline-block !important;
    overflow: hidden !important;
    vertical-align: middle !important;
  }
</style>
<script id="aeroshield-dvd-icon-shim">
(function () {
  var ICONS = {
    chevron_left: '<path d="M15 18l-6-6 6-6" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>',
    chevron_right: '<path d="M9 18l6-6-6-6" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>',
    expand_more: '<path d="M6 9l6 6 6-6" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>',
    play_arrow: '<path d="M8 5.5v13l10.5-6.5z" fill="currentColor"/>',
    flag: '<path d="M5 4h9l1 2h4v9h-7l-1-2H6v7H4V4h1z" fill="currentColor"/>',
    help_center: '<rect x="3" y="3" width="18" height="18" rx="3" fill="currentColor" opacity="0.2"/><rect x="3" y="3" width="18" height="18" rx="3" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M9.6 9.3a2.5 2.5 0 014.8.8c0 1.7-2.4 2.1-2.4 3.6" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"/><circle cx="12" cy="17.1" r="1.1" fill="currentColor"/>',
    warning: '<path d="M12 3.2L2.2 20h19.6L12 3.2z" fill="currentColor"/><path d="M12 9.5v4.6" stroke="#0f172a" stroke-width="2" stroke-linecap="round"/><circle cx="12" cy="17" r="1.15" fill="#0f172a"/>',
    support: '<circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="1.9"/><circle cx="12" cy="12" r="3.8" fill="none" stroke="currentColor" stroke-width="1.9"/><path d="M5.6 5.6l3.7 3.7M18.4 5.6l-3.7 3.7M18.4 18.4l-3.7-3.7M5.6 18.4l3.7-3.7" stroke="currentColor" stroke-width="1.9"/>',
    flight_takeoff: '<path d="M2.5 19h19v2h-19v-2zm19.57-9.36c-.21-.8-1.04-1.28-1.84-1.06L14.92 10 8.02 3.57l-1.93.51 4.14 7.17-4.97 1.33-1.97-1.54-1.45.39 2.59 4.49L21 11.49c.81-.23 1.28-1.05 1.07-1.85z" fill="currentColor"/>',
    link: '<path d="M10 13a5 5 0 007.54.54l2.1-2.1a5 5 0 00-7.07-7.07L11.4 5.5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><path d="M14 11a5 5 0 00-7.54-.54l-2.1 2.1a5 5 0 007.07 7.07l1.17-1.17" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>',
    arrow_upward: '<path d="M12 19V5M5 12l7-7 7 7" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>',
    arrow_back: '<path d="M19 12H5M12 19l-7-7 7-7" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>'
  };

  function makeSvg(name, size) {
    var path = ICONS[name];
    if (!path) return null;
    return '<svg width="' + size + '" height="' + size + '" viewBox="0 0 24 24" aria-hidden="true">' + path + '</svg>';
  }

  function patchIcons() {
    var toggle = document.getElementById("dvd-sidebar-toggle");
    if (toggle && !toggle.querySelector(".dvd-toggle-chevron")) {
      var chevron = document.createElement("span");
      chevron.className = "dvd-toggle-chevron dvd-mi";
      chevron.innerHTML = makeSvg("chevron_left", 18);
      toggle.appendChild(chevron);
    }

    var els = document.querySelectorAll("i.material-icons");
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      if (toggle && toggle.contains(el)) {
        el.classList.add("dvd-mi-ready");
        continue;
      }
      var name = (el.textContent || "").trim();
      var size = el.classList.contains("dvd-qgc-icon") ? 18 : 19;
      var svg = makeSvg(name, size);
      if (!svg) continue;
      var span = document.createElement("span");
      span.className = el.className.replace(/\bmaterial-icons\b/g, "").trim() + " dvd-mi dvd-mi-ready";
      span.setAttribute("aria-hidden", "true");
      span.setAttribute("data-icon", name);
      span.style.width = size + "px";
      span.style.height = size + "px";
      span.innerHTML = svg;
      if (el.parentNode) el.parentNode.replaceChild(span, el);
    }
  }

  function syncStagesFromServer() {
    if (typeof window.setStageStatus !== "function") return;
    fetch("/dvd-proxy/simulator/?_sync=" + Date.now(), { cache: "no-store" })
      .then(function (r) { return r.ok ? r.text() : ""; })
      .then(function (html) {
        var m = html.match(/window\.__STAGES__\s*=\s*(\[[\s\S]*?\]);/);
        if (!m) return;
        var list = JSON.parse(m[1]);
        for (var i = 0; i < list.length; i++) {
          var s = list[i];
          var n = Number(String(s.code || "").replace("stage", ""));
          if (!n || n < 1 || n > 5) continue;
          var btn = document.getElementById("stage" + n);
          if (!btn || btn.classList.contains("loading-stage-btn")) continue;
          var nextStatus = String(s.status || "disabled").toLowerCase();
          var curStatus = btn.classList.contains("active-stage-btn") ? "active" : (btn.disabled ? "disabled" : "enabled");
          if (curStatus === nextStatus) continue;
          window.setStageStatus(n, nextStatus);
        }
      })
      .catch(function () {});
  }

  window.addEventListener("message", function (ev) {
    if (ev && ev.data === "aeroshield-sync-dvd-stages") syncStagesFromServer();
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () {
      patchIcons();
      syncStagesFromServer();
    });
  } else {
    patchIcons();
    syncStagesFromServer();
  }
  setInterval(syncStagesFromServer, 4000);
})();
</script>
"""


def _rewrite_html(html: str, prefix: str) -> str:
    """Rewrite root-relative URLs and inject <base> + fetch shim so proxied DVD pages work in-app."""
    # Rewrite attributes href="/...", src="/...", action="/..." (skipping protocol-relative //)
    html = re.sub(r'(\b(?:href|src|action)=["\'])/(?!/)', rf'\1{prefix}/', html)
    # Rewrite root-relative fetch('/...'), callStage('/...'), and DVD.LOADER_SRC = "/..."
    html = re.sub(r'(fetch\(\s*["\'])/(?!/)', rf'\1{prefix}/', html)
    html = re.sub(r'(callStage\(\s*["\'])/(?!/)', rf'\1{prefix}/', html)
    html = re.sub(r'(LOADER_SRC\s*=\s*["\'])/(?!/)', rf'\1{prefix}/', html)
    # Disable non-localhost redirect modal ("Access Alert") when embedded/proxied on Codespaces or 127.0.0.1
    html = html.replace("window.location.hostname !== 'localhost' && window.Swal", "false && window.Swal")
    html = html.replace('window.location.hostname !== "localhost" && window.Swal', "false && window.Swal")
    # Point embedded Gazebo :8080 references inside Simulator :8000 to our Gazebo proxy
    html = html.replace('"http://localhost:8080"', '"/dvd-proxy/gazebo/"')
    html = html.replace("'http://localhost:8080'", "'/dvd-proxy/gazebo/'")
    if "postMessage(" in html:
        html = html.replace(', "/dvd-proxy/gazebo/")', ', "*")')
        html = html.replace(", '/dvd-proxy/gazebo/')", ', "*")')
    # Fix Angular template src="{{...}}" before Angular compiles in gzweb (stops 404 console errors)
    html = html.replace('src="{{model.thumbnail}}"', 'ng-src="{{model.thumbnail}}"')
    html = html.replace('src="{{light.thumbnail}}"', 'ng-src="{{light.thumbnail}}"')
    html = html.replace("src='/dvd-proxy/gazebo/{{model.thumbnail}}'", "ng-src='/dvd-proxy/gazebo/{{model.thumbnail}}'")
    html = html.replace('src="/dvd-proxy/gazebo/{{model.thumbnail}}"', 'ng-src="/dvd-proxy/gazebo/{{model.thumbnail}}"')
    html = html.replace('src="/dvd-proxy/gazebo/{{light.thumbnail}}"', 'ng-src="/dvd-proxy/gazebo/{{light.thumbnail}}"')
    fetch_shim = (
        "<script>"
        "(function(){var p=" + repr(prefix) + ";"
        "var f=window.fetch;if(f){window.fetch=function(u,o){"
        "if(typeof u==='string'&&u.startsWith('/')&&!u.startsWith('//')"
        "&&!u.startsWith('/dvd-proxy/')&&!u.startsWith('/api/')){u=p+u;}"
        "return f.call(this,u,o);};}})();"
        "</script>"
    )
    if "<head>" in html and f'<base href="{prefix}/"' not in html:
        html = html.replace("<head>", f'<head>\n<base href="{prefix}/">\n{fetch_shim}', 1)
    if prefix == "/dvd-proxy/simulator" and "</head>" in html and "aeroshield-dvd-ui-fix" not in html:
        html = html.replace("</head>", f"{_SIMULATOR_UI_FIX}\n</head>", 1)
    return html


def _rewrite_css(css: str, prefix: str) -> str:
    """Rewrite root-relative url(/...) inside proxied stylesheets (e.g. Material Icons fonts)."""
    return re.sub(r'url\(\s*(["\']?)/(?!/)', rf'url(\1{prefix}/', css)


def _rewrite_gazebo_js(js: str) -> str:
    """Patch gz3d.gui.js so Gazebo WebSocket, asset thumbnails, and postMessage work via /dvd-proxy/gazebo/."""
    js = js.replace(
        "url || (location.hostname + ':' + location.port)",
        "url || (location.host + '/dvd-proxy/gazebo/')",
    )
    js = js.replace(
        "'ws://' + this.url",
        "(location.protocol === 'https:' ? 'wss://' : 'ws://') + this.url",
    )
    js = js.replace("return '/assets/'", "return '/dvd-proxy/gazebo/assets/'")
    js = js.replace('"http://localhost:8000"', '"*"')
    return js


_HTTP_POOL: httpx.AsyncClient | None = None


def _get_http_pool() -> httpx.AsyncClient:
    global _HTTP_POOL
    if _HTTP_POOL is None or _HTTP_POOL.is_closed:
        _HTTP_POOL = httpx.AsyncClient(
            follow_redirects=False,
            timeout=60.0,
            limits=httpx.Limits(max_connections=50, max_keepalive_connections=20),
        )
    return _HTTP_POOL


async def _proxy_http(site: str, path: str, request: Request) -> Response:
    base_url = DVD_WEB_TARGETS.get(site)
    if not base_url:
        raise HTTPException(status_code=404, detail=f"Unknown DVD web target: {site}")

    prefix = f"/dvd-proxy/{site}"
    rel_path = path.lstrip("/")
    target_url = f"{base_url}/{rel_path}" if rel_path else f"{base_url}/"
    if request.url.query:
        target_url = f"{target_url}?{request.url.query}"

    req_headers = {
        k: v
        for k, v in request.headers.items()
        if k.lower() not in _HOP_HEADERS and k.lower() != "host"
    }
    req_headers["host"] = urlsplit(base_url).netloc
    body = await request.body()

    if site == "simulator" and request.method == "POST" and rel_path.strip("/").lower() == "stage1":
        # Clear prior boot clock/GPS lock before SITL spawns to prevent cross-boot R010/R011 races.
        _reset_vehicle_baselines()

    try:
        client = _get_http_pool()
        upstream = await client.request(
            request.method,
            target_url,
            headers=req_headers,
            content=body if body else None,
        )
    except Exception as exc:
        accept = request.headers.get("accept", "").lower()
        if "text/html" in accept:
            safe_site = html.escape(site)
            safe_target = html.escape(base_url)
            safe_err = html.escape(str(exc) or type(exc).__name__)
            offline_html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>DVD {safe_site} Offline</title>
<style>
  body {{ margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
    background:#0b1220; color:#e2e8f0; font-family:Inter,system-ui,sans-serif; padding:24px; }}
  .card {{ max-width:520px; width:100%; background:#111b2e; border:1px solid #24324a;
    border-radius:12px; padding:24px 28px; box-shadow:0 12px 32px rgba(0,0,0,.35); }}
  h1 {{ margin:0 0 8px; font-size:18px; color:#f8fafc; }}
  p {{ margin:0 0 12px; font-size:13px; line-height:1.5; color:#94a3b8; }}
  code {{ display:block; background:#09101c; border:1px solid #1e293b; border-radius:8px;
    padding:10px 12px; font-size:12px; color:#fda4af; overflow-wrap:anywhere; margin-bottom:16px; }}
  button {{ background:#2563eb; color:#fff; border:0; border-radius:8px; padding:9px 16px;
    font-size:13px; font-weight:600; cursor:pointer; }}
  button:hover {{ background:#1d4ed8; }}
  .muted {{ font-size:12px; color:#64748b; margin-left:12px; }}
</style>
</head>
<body>
  <div class="card">
    <h1>DVD {safe_site.title()} is unavailable</h1>
    <p>AeroShield could not reach <strong>{safe_target}</strong>. The Damn Vulnerable Drone container may still be starting up or stopped.</p>
    <code>{safe_err}</code>
    <button onclick="location.reload()">Retry Now</button>
    <span class="muted">Auto-retrying in <span id="cd">5</span>s…</span>
  </div>
  <script>
    let n = 5;
    setInterval(() => {{
      n -= 1;
      const el = document.getElementById('cd');
      if (el) el.textContent = String(Math.max(0, n));
      if (n <= 0) location.reload();
    }}, 1000);
  </script>
</body>
</html>"""
            return Response(
                content=offline_html.encode("utf-8"),
                status_code=502,
                media_type="text/html; charset=utf-8",
                headers={"Cache-Control": "no-store"},
            )
        raise HTTPException(status_code=502, detail=f"DVD upstream {site} unreachable: {exc}") from exc

    resp_headers = {}
    for k, v in upstream.headers.items():
        lk = k.lower()
        if lk in _HOP_HEADERS or lk in ("x-frame-options", "content-security-policy", "server", "date"):
            continue
        if lk == "location":
            if v.startswith("/") and not v.startswith(prefix):
                v = f"{prefix}{v}"
            elif v.startswith(base_url):
                v = f"{prefix}{v[len(base_url):]}"
        elif lk == "set-cookie":
            v = re.sub(r"Path=/([^;]*)", rf"Path={prefix}/\1", v, flags=re.IGNORECASE)
        resp_headers[k] = v

    content = upstream.content
    ctype = upstream.headers.get("content-type", "")
    lctype = ctype.lower()
    head_probe = content.lstrip()[:24].lower()
    is_html = ("text/html" in lctype) or (
        not lctype and (head_probe.startswith(b"<!doctype") or head_probe.startswith(b"<html"))
    )
    if is_html:
        content = _rewrite_html(upstream.text, prefix).encode("utf-8")
        if not lctype:
            ctype = "text/html; charset=utf-8"
        if site == "simulator":
            resp_headers["Cache-Control"] = "no-store"
    elif "text/css" in lctype:
        content = _rewrite_css(upstream.text, prefix).encode("utf-8")
    elif site == "gazebo" and rel_path.endswith("gz3d.gui.js"):
        content = _rewrite_gazebo_js(upstream.text).encode("utf-8")

    # Keep DVD simulator stage state honest and prevent poisoned eeprom.bin persisting across resets.
    if site == "simulator" and request.method == "POST" and upstream.status_code < 400:
        clean_path = rel_path.strip("/").lower()
        if clean_path == "reset":
            await asyncio.to_thread(_clear_fc_eeprom)
            _reset_vehicle_baselines()
            _reset_lifecycle_from_simulator()
            _invalidate_dvd_cache()
        elif clean_path == "stage1":
            await asyncio.to_thread(_reset_stale_stages_after_stage1)
            _invalidate_dvd_cache()
        elif clean_path == "stage2":
            armed_ok = await _wait_for_fc_armed(timeout_s=4.0)
            if not armed_ok:
                await asyncio.to_thread(_revert_dvd_stage2)
                _invalidate_dvd_cache()
                batt_v = _current_battery_v()
                hint = (
                    f" (FC battery is {batt_v:.2f} V < 10.0 V)"
                    if isinstance(batt_v, (int, float)) and 0 < batt_v < 10.0
                    else ""
                )
                return Response(
                    content=(
                        f"Stage 2 did not arm the drone{hint}. "
                        "Click Restore Drone State or Reset Simulator, then retry Stage 1 -> Stage 2."
                    ),
                    status_code=409,
                    media_type="text/plain",
                )
            _invalidate_dvd_cache()
        elif clean_path in ("stage3", "stage4", "stage5"):
            _invalidate_dvd_cache()

    return Response(
        content=content,
        status_code=upstream.status_code,
        headers=resp_headers,
        media_type=ctype.split(";")[0] if ctype else None,
    )


def _clear_fc_eeprom() -> None:
    """Delete persisted ArduCopter eeprom.bin on reset so poisoned attack params do not survive."""
    try:
        subprocess.run(
            ["docker", "exec", "flight-controller", "rm", "-f", "/ardupilot/eeprom.bin"],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except Exception:
        pass


def _reset_stale_stages_after_stage1() -> None:
    """Ensure Stage 1 always leaves Stage 3-6 Disabled so stale completion flags cannot linger."""
    try:
        subprocess.run(
            [
                "docker", "exec", "simulator", "python3", "-c",
                "import sqlite3; c=sqlite3.connect('/Simulator/mgmt/instance/stages.db'); "
                "c.execute(\"UPDATE stage SET status='Active' WHERE code='stage1'\"); "
                "c.execute(\"UPDATE stage SET status='Enabled' WHERE code='stage2'\"); "
                "c.execute(\"UPDATE stage SET status='Disabled' WHERE code IN ('stage3','stage4','stage5','stage6')\"); "
                "c.commit(); c.close()",
            ],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except Exception:
        pass


def _probe_fc_armed_tcp(target_tcp: str = "tcp:127.0.0.1:5760", timeout_s: float = 1.5) -> bool:
    """Direct read-only MAVLink heartbeat check on FC (sysid=1, compid=1), bypassing capture lag."""
    try:
        from pymavlink import mavutil
        master = mavutil.mavlink_connection(target_tcp, source_system=255)
        try:
            deadline = __import__("time").time() + timeout_s
            while __import__("time").time() < deadline:
                hb = master.recv_match(type="HEARTBEAT", blocking=True, timeout=0.35)
                if hb is not None and hb.get_srcSystem() == 1 and hb.get_srcComponent() == 1:
                    return bool(hb.base_mode & mavutil.mavlink.MAV_MODE_FLAG_SAFETY_ARMED)
        finally:
            master.close()
    except Exception:
        pass
    return False


def _revert_dvd_stage2() -> None:
    """Revert DVD's unconditional Stage 2 Active / Stage 3 Enabled DB write when arming failed."""
    try:
        subprocess.run(
            [
                "docker", "exec", "simulator", "python3", "-c",
                "import sqlite3; c=sqlite3.connect('/Simulator/mgmt/instance/stages.db'); "
                "c.execute(\"UPDATE stage SET status='Enabled' WHERE code='stage2'\"); "
                "c.execute(\"UPDATE stage SET status='Disabled' WHERE code='stage3'\"); "
                "c.commit(); c.close()",
            ],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except Exception:
        pass


def _reset_vehicle_baselines() -> None:
    try:
        from src.api import routes as api_routes
        svc = getattr(api_routes, "ids_service", None)
        if svc is not None and hasattr(svc, "reset_vehicle_baselines"):
            svc.reset_vehicle_baselines()
    except Exception:
        pass


def _reset_lifecycle_from_simulator() -> None:
    try:
        from src.api import routes as api_routes
        svc = getattr(api_routes, "ids_service", None)
        fl = getattr(svc, "flight_lifecycle", None) if svc is not None else None
        if fl is not None:
            fl.reset_from_simulator("DVD simulator reset by operator.")
    except Exception:
        pass


def _invalidate_dvd_cache() -> None:
    try:
        from src.api import routes as api_routes
        svc = getattr(api_routes, "ids_service", None)
        if svc is not None:
            svc._dvd_status_cache = None
    except Exception:
        pass


def _current_battery_v() -> float | None:
    try:
        from src.api import routes as api_routes
        svc = getattr(api_routes, "ids_service", None)
        if svc is None:
            return None
        v = ((svc.telemetry or {}).get("battery") or {}).get("voltage")
        return float(v) if v is not None else None
    except Exception:
        return None


async def _wait_for_fc_armed(timeout_s: float = 4.0) -> bool:
    try:
        from src.api import routes as api_routes
        svc = getattr(api_routes, "ids_service", None)
    except Exception:
        svc = None
    deadline = asyncio.get_running_loop().time() + timeout_s
    while True:
        if svc is not None:
            tel = svc.telemetry or {}
            fl = getattr(svc, "flight_lifecycle", None)
            if bool(tel.get("armed")) or (fl is not None and fl.is_session_active()):
                return True
        if asyncio.get_running_loop().time() >= deadline:
            break
        await asyncio.sleep(0.25)
    # Final direct FC check in case passive capture lagged during Gazebo load.
    return await asyncio.to_thread(_probe_fc_armed_tcp)


@proxy_router.api_route(
    "/dvd-proxy/{site}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
    include_in_schema=False,
)
async def dvd_proxy_root(site: str, request: Request):
    return await _proxy_http(site, "", request)


@proxy_router.api_route(
    "/dvd-proxy/{site}/{path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
    include_in_schema=False,
)
async def dvd_proxy_subpath(site: str, path: str, request: Request):
    return await _proxy_http(site, path, request)


async def _tunnel_gazebo_ws(ws: WebSocket, path: str = "") -> None:
    await ws.accept()
    rel = path.lstrip("/")
    upstream_url = f"ws://127.0.0.1:8080/{rel}" if rel else "ws://127.0.0.1:8080/"
    try:
        async with websockets.connect(upstream_url, max_size=None) as up:
            async def client_to_upstream():
                try:
                    while True:
                        msg = await ws.receive()
                        if msg["type"] == "websocket.disconnect":
                            break
                        if msg.get("text") is not None:
                            await up.send(msg["text"])
                        elif msg.get("bytes") is not None:
                            await up.send(msg["bytes"])
                except WebSocketDisconnect:
                    pass

            async def upstream_to_client():
                try:
                    async for data in up:
                        if isinstance(data, bytes):
                            await ws.send_bytes(data)
                        else:
                            await ws.send_text(data)
                except Exception:
                    pass

            await asyncio.gather(client_to_upstream(), upstream_to_client(), return_exceptions=True)
    except Exception:
        try:
            await ws.close()
        except Exception:
            pass


@proxy_router.websocket("/dvd-proxy/gazebo")
async def gazebo_ws_root(ws: WebSocket):
    await _tunnel_gazebo_ws(ws, "")


@proxy_router.websocket("/dvd-proxy/gazebo/{path:path}")
async def gazebo_ws_subpath(ws: WebSocket, path: str):
    await _tunnel_gazebo_ws(ws, path)
