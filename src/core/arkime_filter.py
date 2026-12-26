"""Arkime Search Expression -> TShark Display Filter Compiler & SPI Aggregator.

Implements the core lexical and AST grammar of Arkime Viewer's query language
(``arkime/viewer/arkimeparser.jison``):
  - Boolean operators: ``&&`` / ``&`` / ``AND``, ``||`` / ``|`` / ``OR``, ``!`` / ``NOT``
  - Comparisons: ``==``, ``=``, ``!=``, ``<``, ``<=``, ``>``, ``>=``
  - Value literals: quoted strings ``"..."``, regex ``/.../``, OR-lists ``[a, b]``,
    AND-lists ``]a, b[``, ``EXISTS!``, IP:port sockets, CIDRs, wildcards ``*``/``?``
  - Grouping parentheses ``( ... )``

Supported Arkime fields mapped to Wireshark/TShark + ``mavlink_2_common.lua``:
  - ``ip.src``, ``ip.dst``, ``ip``, ``host``, ``node``
  - ``port.src``, ``port.dst``, ``port``
  - ``protocols``, ``protocol`` (``mavlink``, ``udp``, ``ip``, ``tcp``)
  - ``bytes``, ``payload.bytes``, ``frame.len``
  - ``mavlink.msgid``, ``mavlink.msg``, ``mavlink.type``, ``mavlink.sysid``,
    ``mavlink.compid``, ``mavlink.seq``, ``mavlink.version``, ``mavlink.magic``,
    ``mavlink.payload``
  - Direct Wireshark fields (``mavlink_proto.*``, ``ip.*``, ``udp.*``, ``frame.*``)
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pymavlink.dialects.v20 import ardupilotmega as _apm

_MAVLINK_NAME_TO_ID: Dict[str, int] = {
    cls.msgname.upper(): int(msgid)
    for msgid, cls in _apm.mavlink_map.items()
    if getattr(cls, "msgname", None)
}

_HOST_NAME_TO_IP: Dict[str, str] = {
    "dvd-bridge-gateway": "10.13.0.1",
    "bridge": "10.13.0.1",
    "dvd-flight-controller": "10.13.0.2",
    "flight-controller": "10.13.0.2",
    "fc": "10.13.0.2",
    "dvd-companion-computer": "10.13.0.3",
    "companion-computer": "10.13.0.3",
    "companion": "10.13.0.3",
    "dvd-ground-control-station": "10.13.0.4",
    "ground-control-station": "10.13.0.4",
    "gcs": "10.13.0.4",
    "dvd-simulator": "10.13.0.5",
    "simulator": "10.13.0.5",
    "docker-host-gateway": "172.17.0.1",
    "localhost-attacker": "127.0.0.1",
    "localhost": "127.0.0.1",
}

_TOKEN_SPEC = [
    ("WS", r"\s+"),
    ("EXISTS", r"EXISTS!"),
    ("QUOTED", r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''),
    ("REGEX", r"/(?:\\.|[^/\\])+/"),
    ("LIST_OR", r"\[(?:\\.|[^\]\\])*\]"),
    ("LIST_AND", r"\](?:\\.|[^\[\\])*\["),
    ("OP", r"<=|>=|==|!=|<|>|="),
    ("AND", r"&&|&"),
    ("OR", r"\|\||\|"),
    ("NOT", r"!"),
    ("LPAREN", r"\("),
    ("RPAREN", r"\)"),
    ("STR", r"[-+a-zA-Z0-9_.@:*?/$]+"),
]
_LEX_RE = re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in _TOKEN_SPEC))

_PASSTHROUGH_FIELD_RE = re.compile(r"^(?:mavlink_proto|ip|udp|tcp|frame|eth)\.[a-z0-9_.]+$", re.IGNORECASE)
_IP_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?):(\d{1,5})$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$")
_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?$|^0x[0-9a-fA-F]+$")


@dataclass(frozen=True)
class ArkimeCompileResult:
    """Result of compiling an Arkime search expression into a TShark filter."""

    arkime_query: str
    tshark_filter: str
    error: Optional[str] = None


def _tokenize(expr: str) -> List[Tuple[str, str]]:
    tokens: List[Tuple[str, str]] = []
    pos = 0
    n = len(expr)
    while pos < n:
        m = _LEX_RE.match(expr, pos)
        if not m:
            raise ValueError(f"Unexpected character {expr[pos]!r} at position {pos}")
        kind = m.lastgroup or "STR"
        val = m.group(0)
        pos = m.end()
        if kind == "WS":
            continue
        if kind == "STR":
            upper = val.upper()
            if upper == "AND":
                tokens.append(("AND", "&&"))
                continue
            if upper == "OR":
                tokens.append(("OR", "||"))
                continue
            if upper == "NOT":
                tokens.append(("NOT", "!"))
                continue
            if upper == "EXISTS!":
                tokens.append(("EXISTS", "EXISTS!"))
                continue
        tokens.append((kind, val))
    return tokens


def _unquote(raw: str) -> str:
    if len(raw) >= 2 and ((raw[0] == '"' and raw[-1] == '"') or (raw[0] == "'" and raw[-1] == "'")):
        return raw[1:-1]
    return raw


def _split_list_items(raw_list: str) -> Tuple[bool, List[str]]:
    """Return (is_and_list, items) for Arkime [a,b] or ]a,b[ syntax."""
    is_and = raw_list.startswith("]")
    inner = raw_list[1:-1].strip()
    if not inner:
        return is_and, []
    items = [p.strip() for p in re.split(r"\s*,\s*|\s+", inner) if p.strip()]
    return is_and, items


def _wildcard_to_regex(pat: str) -> str:
    out = ["^"]
    for ch in pat:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    out.append("$")
    return "".join(out)


def _match_mavlink_ids(raw_val: str) -> List[int]:
    """Resolve exact name, numeric id, wildcard, or /regex/ into MAVLink message IDs."""
    if raw_val.startswith("/") and raw_val.endswith("/") and len(raw_val) > 2:
        rx = re.compile(raw_val[1:-1], re.IGNORECASE)
        return sorted(mid for name, mid in _MAVLINK_NAME_TO_ID.items() if rx.search(name))

    clean = _unquote(raw_val).strip()
    if clean.isdigit():
        return [int(clean)]
    if "*" in clean or "?" in clean:
        pat = clean.upper()
        return sorted(mid for name, mid in _MAVLINK_NAME_TO_ID.items() if fnmatch.fnmatch(name, pat))
    upper = clean.upper()
    if upper in _MAVLINK_NAME_TO_ID:
        return [_MAVLINK_NAME_TO_ID[upper]]
    return sorted(mid for name, mid in _MAVLINK_NAME_TO_ID.items() if upper in name)


def _safe_str_literal(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _compile_atomic(field: str, op: str, raw_val: str, val_kind: str) -> str:
    """Compile a single Arkime `field OP value` leaf into a Wireshark display filter."""
    op = "==" if op == "=" else op
    lf = field.lower()

    if val_kind in ("LIST_OR", "LIST_AND"):
        is_and, items = _split_list_items(raw_val)
        if not items:
            raise ValueError(f"Empty list in filter for {field}")
        sub_op = "==" if op == "!=" else op
        parts = [_compile_atomic(field, sub_op, it, "STR") for it in items]
        joiner = " && " if is_and else " || "
        combined = f"({joiner.join(parts)})"
        return f"!{combined}" if op == "!=" else combined

    if val_kind == "EXISTS":
        if op not in ("==", "!="):
            raise ValueError("EXISTS! only supports == or !=")
        target = _resolve_exists_field(lf, field)
        return target if op == "==" else f"!({target})"

    clean = _unquote(raw_val).strip()

    # IP address & ip:port sockets
    if lf in ("ip.src", "ip.dst", "ip", "ip.addr"):
        ws_ip = {"ip.src": "ip.src", "ip.dst": "ip.dst"}.get(lf, "ip.addr")
        ws_port = {"ip.src": "udp.srcport", "ip.dst": "udp.dstport"}.get(lf, "udp.port")
        m_sock = _IP_PORT_RE.match(clean)
        if m_sock:
            ip_part, port_part = m_sock.group(1), int(m_sock.group(2))
            clause = f"({ws_ip} == {ip_part} && {ws_port} == {port_part})"
            return f"!{clause}" if op == "!=" else clause
        if _IPV4_RE.match(clean):
            return f"{ws_ip} {op} {clean}"
        if "*" in clean or "?" in clean:
            rx = _wildcard_to_regex(clean).strip("^$")
            expr = f"{ws_ip} matches {_safe_str_literal(rx)}"
            return f"!({expr})" if op == "!=" else expr
        raise ValueError(f"Invalid IP value {clean!r} for {field}")

    # Host / DVD node alias
    if lf in ("host", "node", "ip.dns", "source.host"):
        key = clean.lower()
        ips = [
            ip for label, ip in _HOST_NAME_TO_IP.items()
            if (fnmatch.fnmatch(label, key) if ("*" in key or "?" in key) else key in label)
        ]
        ips = sorted(set(ips))
        if not ips:
            raise ValueError(f"Unknown host/node {clean!r}")
        clause = "(" + " || ".join(f"ip.addr == {ip}" for ip in ips) + ")" if len(ips) > 1 else f"ip.addr == {ips[0]}"
        return f"!({clause})" if op == "!=" else clause

    # Ports
    if lf in ("port.src", "port.dst", "port", "udp.srcport", "udp.dstport", "udp.port"):
        ws_port = {"port.src": "udp.srcport", "port.dst": "udp.dstport", "port": "udp.port"}.get(lf, lf)
        if not clean.isdigit():
            raise ValueError(f"Port must be numeric, got {clean!r}")
        return f"{ws_port} {op} {int(clean)}"

    # Protocols
    if lf in ("protocols", "protocol", "proto"):
        proto_map = {
            "mavlink": "mavlink_proto",
            "mavlink2": "mavlink_proto.magic == 0xfd",
            "mavlink1": "mavlink_proto.magic == 0xfe",
            "mavlink_proto": "mavlink_proto",
            "udp": "udp",
            "tcp": "tcp",
            "ip": "ip",
            "eth": "eth",
        }
        pexpr = proto_map.get(clean.lower())
        if not pexpr:
            raise ValueError(f"Unsupported protocol {clean!r} (try mavlink, udp, tcp, ip)")
        return f"!({pexpr})" if op == "!=" else pexpr

    # Packet / Frame size
    if lf in ("bytes", "frame.len", "length", "bytes.tot"):
        if not clean.isdigit():
            raise ValueError(f"Byte length must be numeric, got {clean!r}")
        return f"frame.len {op} {int(clean)}"
    if lf in ("payload.bytes", "mavlink.length"):
        if not clean.isdigit():
            raise ValueError(f"Payload length must be numeric, got {clean!r}")
        return f"mavlink_proto.length {op} {int(clean)}"

    # MAVLink message name or numeric id
    if lf in ("mavlink.msg", "mavlink.type", "mavlink.message", "msg", "type"):
        ids = _match_mavlink_ids(raw_val if val_kind == "REGEX" else clean)
        if not ids:
            raise ValueError(f"No MAVLink message matched {clean!r}")
        clause = "(" + " || ".join(f"mavlink_proto.msgid == {mid}" for mid in ids[:24]) + ")" if len(ids) > 1 else f"mavlink_proto.msgid == {ids[0]}"
        return f"!({clause})" if op == "!=" else clause

    if lf in ("mavlink.msgid", "msgid", "mavlink_proto.msgid"):
        if not clean.isdigit():
            raise ValueError(f"MAVLink msgid must be numeric, got {clean!r}")
        return f"mavlink_proto.msgid {op} {int(clean)}"

    if lf in ("mavlink.sysid", "sysid", "mavlink_proto.sysid"):
        if not clean.isdigit():
            raise ValueError(f"System ID must be numeric, got {clean!r}")
        return f"mavlink_proto.sysid {op} {int(clean)}"

    if lf in ("mavlink.compid", "compid", "mavlink_proto.compid"):
        if not clean.isdigit():
            raise ValueError(f"Component ID must be numeric, got {clean!r}")
        return f"mavlink_proto.compid {op} {int(clean)}"

    if lf in ("mavlink.seq", "mavlink.sequence", "mavlink_proto.sequence"):
        if not clean.isdigit():
            raise ValueError(f"Sequence number must be numeric, got {clean!r}")
        return f"mavlink_proto.sequence {op} {int(clean)}"

    if lf in ("mavlink.version", "mavlink.magic"):
        magic = "0xfd" if clean in ("2", "2.0", "0xfd") else ("0xfe" if clean in ("1", "1.0", "0xfe") else clean)
        if magic not in ("0xfd", "0xfe"):
            raise ValueError(f"Unsupported MAVLink version/magic {clean!r}")
        return f"mavlink_proto.magic {op} {magic}"

    if lf in ("payload", "mavlink.payload", "raw"):
        if val_kind == "REGEX":
            pat = raw_val[1:-1]
            expr = f"udp.payload matches {_safe_str_literal(pat)}"
        else:
            expr = f"frame contains {_safe_str_literal(clean)}"
        return f"!({expr})" if op == "!=" else expr

    # Passthrough for native Wireshark fields
    if _PASSTHROUGH_FIELD_RE.match(field):
        if val_kind == "REGEX":
            expr = f"{field} matches {_safe_str_literal(raw_val[1:-1])}"
            return f"!({expr})" if op == "!=" else expr
        if _NUM_RE.match(clean) or _IPV4_RE.match(clean):
            return f"{field} {op} {clean}"
        return f"{field} {op} {_safe_str_literal(clean)}"

    raise ValueError(f"Unknown Arkime search field {field!r}")


def _resolve_exists_field(lf: str, orig: str) -> str:
    alias = {
        "ip.src": "ip.src",
        "ip.dst": "ip.dst",
        "ip": "ip",
        "port.src": "udp.srcport",
        "port.dst": "udp.dstport",
        "port": "udp.port",
        "mavlink": "mavlink_proto",
        "mavlink.msgid": "mavlink_proto.msgid",
        "mavlink.msg": "mavlink_proto.msgid",
        "mavlink.sysid": "mavlink_proto.sysid",
        "mavlink.compid": "mavlink_proto.compid",
        "mavlink.payload": "mavlink_proto.payload",
    }
    if lf in alias:
        return alias[lf]
    if _PASSTHROUGH_FIELD_RE.match(orig):
        return orig
    raise ValueError(f"Unknown field {orig!r} for EXISTS!")


def _compile_shorthand(tok: str) -> str:
    """Support quick bare tokens like `ip:10.13.0.4`, `10.13.0.4`, or `COMMAND_LONG`."""
    if ":" in tok and not _IPV4_RE.match(tok):
        k, v = tok.split(":", 1)
        lk = k.lower()
        if lk in ("ip", "src", "ip.src"):
            return _compile_atomic("ip.src" if lk == "src" else ("ip.src" if lk == "ip.src" else "ip"), "==", v, "STR")
        if lk in ("dst", "ip.dst"):
            return _compile_atomic("ip.dst", "==", v, "STR")
        if lk in ("port", "port.dst", "port.src"):
            return _compile_atomic(lk, "==", v, "STR")
        if lk in ("msg", "type", "proto", "mavlink.msg"):
            return _compile_atomic("mavlink.msg", "==", v, "STR")
        if lk in ("sysid", "mavlink.sysid"):
            return _compile_atomic("mavlink.sysid", "==", v, "STR")
    if _IPV4_RE.match(tok):
        return f"ip.addr == {tok}"
    upper = tok.upper()
    if upper in _MAVLINK_NAME_TO_ID:
        return f"mavlink_proto.msgid == {_MAVLINK_NAME_TO_ID[upper]}"
    if tok in ("mavlink", "mavlink_proto", "udp", "tcp", "ip"):
        return "mavlink_proto" if tok == "mavlink" else tok
    if _PASSTHROUGH_FIELD_RE.match(tok):
        return tok
    return f"frame contains {_safe_str_literal(tok)}"


class _ArkimeParser:
    def __init__(self, tokens: List[Tuple[str, str]]):
        self.tokens = tokens
        self.pos = 0

    def _peek(self) -> Optional[Tuple[str, str]]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self) -> Tuple[str, str]:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> str:
        res = self._parse_or()
        if self._peek() is not None:
            raise ValueError(f"Unexpected token {self._peek()[1]!r}")
        return res

    def _parse_or(self) -> str:
        left = self._parse_and()
        while self._peek() and self._peek()[0] == "OR":
            self._consume()
            right = self._parse_and()
            left = f"({left} || {right})"
        return left

    def _parse_and(self) -> str:
        left = self._parse_not()
        while self._peek() and (
            self._peek()[0] == "AND"
            or self._peek()[0] in ("STR", "NOT", "LPAREN")
        ):
            if self._peek()[0] == "AND":
                self._consume()
            right = self._parse_not()
            left = f"({left} && {right})"
        return left

    def _parse_not(self) -> str:
        if self._peek() and self._peek()[0] == "NOT":
            self._consume()
            return f"!({self._parse_not()})"
        return self._parse_primary()

    def _parse_primary(self) -> str:
        tok = self._peek()
        if tok is None:
            raise ValueError("Unexpected end of Arkime expression")

        if tok[0] == "LPAREN":
            self._consume()
            inner = self._parse_or()
            if not self._peek() or self._peek()[0] != "RPAREN":
                raise ValueError("Unclosed '(' in Arkime expression")
            self._consume()
            return f"({inner})"

        if tok[0] != "STR":
            raise ValueError(f"Expected field or expression near {tok[1]!r}")

        field_tok = self._consume()[1]
        nxt = self._peek()
        if nxt and nxt[0] == "OP":
            op = self._consume()[1]
            val = self._peek()
            if val is None or val[0] not in ("STR", "QUOTED", "REGEX", "LIST_OR", "LIST_AND", "EXISTS"):
                raise ValueError(f"Expected value after {field_tok} {op}")
            val_kind, raw_val = self._consume()
            return _compile_atomic(field_tok, op, raw_val, val_kind)

        return _compile_shorthand(field_tok)


def compile_arkime_to_tshark(expr: str) -> ArkimeCompileResult:
    """Compile an Arkime search expression into a TShark ``-Y`` display filter."""
    raw = (expr or "").strip()
    if not raw:
        return ArkimeCompileResult(arkime_query="", tshark_filter="", error=None)
    if len(raw) > 320 or any(ord(ch) < 32 for ch in raw):
        return ArkimeCompileResult(
            arkime_query=raw,
            tshark_filter="",
            error="Arkime expression exceeds 320 chars or contains control characters.",
        )
    try:
        tokens = _tokenize(raw)
        if not tokens:
            return ArkimeCompileResult(arkime_query=raw, tshark_filter="", error=None)
        tshark_flt = _ArkimeParser(tokens).parse()
        return ArkimeCompileResult(arkime_query=raw, tshark_filter=tshark_flt, error=None)
    except ValueError as exc:
        return ArkimeCompileResult(arkime_query=raw, tshark_filter="", error=f"Arkime syntax error: {exc}")


def build_arkime_spi_summary(packets: Sequence[Dict[str, Any]]) -> dict:
    """Aggregate TShark packets into Arkime-style Sessions and SPI field facets."""
    sessions_map: Dict[tuple, dict] = {}
    facets: Dict[str, Dict[str, int]] = {
        "ip.src": {},
        "port.dst": {},
        "mavlink.msg": {},
        "mavlink.sysid": {},
        "protocols": {},
    }

    for p in packets:
        src_ip = str(p.get("src_ip") or "")
        src_port = int(p.get("src_port") or 0)
        dst_ip = str(p.get("dst_ip") or "")
        dst_port = int(p.get("dst_port") or 0)
        proto = str(p.get("protocol") or "MAVLink")
        msg_name = str(p.get("msg_name") or "MAVLINK")
        sysid = str(p.get("sysid") if p.get("sysid") is not None else 0)
        ts = float(p.get("timestamp") or 0.0)
        length = int(p.get("length") or 0)

        if src_ip:
            facets["ip.src"][src_ip] = facets["ip.src"].get(src_ip, 0) + 1
        facets["port.dst"][str(dst_port)] = facets["port.dst"].get(str(dst_port), 0) + 1
        facets["mavlink.msg"][msg_name] = facets["mavlink.msg"].get(msg_name, 0) + 1
        facets["mavlink.sysid"][sysid] = facets["mavlink.sysid"].get(sysid, 0) + 1
        facets["protocols"][proto] = facets["protocols"].get(proto, 0) + 1

        skey = (src_ip, src_port, dst_ip, dst_port, proto)
        rec = sessions_map.get(skey)
        if rec is None:
            rec = {
                "session_id": f"{src_ip}:{src_port}->{dst_ip}:{dst_port}",
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": proto,
                "packets": 0,
                "bytes": 0,
                "first_seen": ts,
                "last_seen": ts,
                "msg_names": set(),
                "sysids": set(),
            }
            sessions_map[skey] = rec
        rec["packets"] += 1
        rec["bytes"] += length
        if ts:
            rec["first_seen"] = min(rec["first_seen"], ts)
            rec["last_seen"] = max(rec["last_seen"], ts)
        rec["msg_names"].add(msg_name)
        rec["sysids"].add(sysid)

    sessions = []
    for rec in sessions_map.values():
        sessions.append({
            **rec,
            "msg_names": sorted(rec["msg_names"]),
            "sysids": sorted(rec["sysids"]),
        })
    sessions.sort(key=lambda s: (s["packets"], s["last_seen"]), reverse=True)

    spi_facets = {
        field: [{"value": k, "count": v} for k, v in sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:8]]
        for field, counts in facets.items()
    }
    return {"sessions": sessions[:30], "spi_facets": spi_facets}
