"""Reverse HTTP + WebSocket proxy for Damn Vulnerable Drone hosted web consoles."""

import asyncio
import re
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

    try:
        client = _get_http_pool()
        upstream = await client.request(
            request.method,
            target_url,
            headers=req_headers,
            content=body if body else None,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"DVD upstream {site} unreachable: {exc}") from exc

    resp_headers = {}
    for k, v in upstream.headers.items():
        lk = k.lower()
        if lk in _HOP_HEADERS or lk in ("x-frame-options", "content-security-policy"):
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
    elif "text/css" in lctype:
        content = _rewrite_css(upstream.text, prefix).encode("utf-8")
    elif site == "gazebo" and rel_path.endswith("gz3d.gui.js"):
        content = _rewrite_gazebo_js(upstream.text).encode("utf-8")

    return Response(
        content=content,
        status_code=upstream.status_code,
        headers=resp_headers,
        media_type=ctype.split(";")[0] if ctype else None,
    )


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
