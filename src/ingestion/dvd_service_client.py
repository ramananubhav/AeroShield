"""Independent Damn Vulnerable Drone (DVD) service discovery and health probes.

AeroShield treats DVD strictly as an external, independent target environment.
This client inspects running Docker containers, bridge network topology, and port
availability without injecting or mutating any DVD process state unless an
operator explicitly triggers a DVD management action.
"""

from __future__ import annotations

import json
import logging
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

logger = logging.getLogger(__name__)

_DEFAULT_HOST_LABELS: Dict[str, str] = {
    "10.13.0.1": "dvd-bridge-gateway",
    "10.13.0.2": "dvd-flight-controller",
    "10.13.0.3": "dvd-companion-computer",
    "10.13.0.4": "dvd-ground-control-station",
    "10.13.0.5": "dvd-simulator",
    "127.0.0.1": "localhost-loopback",
}

_DEFAULT_CAPTURE_IMAGES = (
    "n1ckaleks/damn-vulnerable-drone-flight-controller:latest",
    "n1ckaleks/damn-vulnerable-drone-companion-computer:latest",
    "n1ckaleks/damn-vulnerable-drone-ground-control-station:latest",
    "n1ckaleks/damn-vulnerable-drone-simulator:latest",
)


def _container_role(name: str) -> str:
    low = (name or "").lower()
    if "flight" in low or low == "fc":
        return "flight-controller"
    if "companion" in low:
        return "companion-computer"
    if "ground" in low or "gcs" in low:
        return "ground-control-station"
    if "sim" in low or "gazebo" in low:
        return "simulator"
    return "dvd-service"


class DVDServiceClient:
    """Read-only discovery and health probing for external DVD Docker services."""

    def __init__(
        self,
        network_name: str = "simulator",
        companion_url: str = "http://127.0.0.1:3000",
        simulator_url: str = "http://127.0.0.1:8000",
        cache_ttl: float = 4.0,
    ):
        self.network_name = network_name
        self.companion_url = companion_url.rstrip("/")
        self.simulator_url = simulator_url.rstrip("/")
        self.cache_ttl = float(cache_ttl)

        self._net_cache: Optional[tuple[float, dict]] = None
        self._probe_cache: Optional[tuple[float, dict]] = None
        self._ip_labels: Dict[str, str] = dict(_DEFAULT_HOST_LABELS)

    def _run_docker_json(self, args: List[str], timeout: float = 3.0) -> Any:
        try:
            proc = subprocess.run(
                ["docker", *args],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return None
            return json.loads(proc.stdout)
        except Exception as exc:
            logger.debug("docker %s failed: %s", " ".join(args), exc)
            return None

    def _find_network_name(self) -> str:
        try:
            proc = subprocess.run(
                ["docker", "network", "ls", "--format", "{{.Name}}"],
                capture_output=True,
                text=True,
                timeout=2.5,
            )
            names = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
            if self.network_name in names:
                return self.network_name
            for cand in names:
                if "simulator" in cand.lower() or "dvd" in cand.lower():
                    return cand
        except Exception:
            pass
        return self.network_name

    def _pick_capture_image(self, containers: Dict[str, dict]) -> Optional[str]:
        """Find a locally cached image carrying Python3 for AF_PACKET bridge capture."""
        candidates: List[str] = []
        for meta in containers.values():
            img = meta.get("image")
            if img and img not in candidates:
                candidates.append(img)
        for img in _DEFAULT_CAPTURE_IMAGES:
            if img not in candidates:
                candidates.append(img)

        try:
            proc = subprocess.run(
                ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
                capture_output=True,
                text=True,
                timeout=2.5,
            )
            available = {line.strip() for line in (proc.stdout or "").splitlines() if line.strip()}
            for img in candidates:
                if img in available:
                    return img
            for img in sorted(available):
                if "damn-vulnerable-drone" in img and "<none>" not in img:
                    return img
        except Exception:
            pass
        return None

    def discover_network(self, force: bool = False) -> dict:
        """Discover the DVD Docker bridge interface, subnet, gateway, and container IPs."""
        now = time.time()
        if not force and self._net_cache and (now - self._net_cache[0]) < 10.0:
            return self._net_cache[1]

        net_name = self._find_network_name()
        data = self._run_docker_json(["network", "inspect", net_name], timeout=3.0)
        entry = data[0] if isinstance(data, list) and data else {}
        net_id = str(entry.get("Id") or "")
        bridge_iface = f"br-{net_id[:12]}" if len(net_id) >= 12 else ""
        bridge_exists = bool(bridge_iface and Path(f"/sys/class/net/{bridge_iface}").exists())

        ipam_cfg = ((entry.get("IPAM") or {}).get("Config") or [{}])
        subnet = str(ipam_cfg[0].get("Subnet") or "10.13.0.0/24") if ipam_cfg else "10.13.0.0/24"
        gateway = str(ipam_cfg[0].get("Gateway") or "10.13.0.1") if ipam_cfg else "10.13.0.1"

        containers_by_ip: Dict[str, dict] = {}
        containers_by_name: Dict[str, dict] = {}
        raw_containers = entry.get("Containers") or {}
        labels = dict(_DEFAULT_HOST_LABELS)
        labels[gateway] = "dvd-bridge-gateway"

        for cid, info in raw_containers.items():
            cname = str(info.get("Name") or cid[:12])
            ip_cidr = str(info.get("IPv4Address") or "")
            ip_addr = ip_cidr.split("/", 1)[0].strip()
            meta = {
                "id": cid[:12],
                "name": cname,
                "ip": ip_addr,
                "mac": str(info.get("MacAddress") or ""),
                "role": _container_role(cname),
                "image": "",
            }
            if ip_addr:
                containers_by_ip[ip_addr] = meta
                labels[ip_addr] = f"dvd-{cname}" if not cname.startswith("dvd-") else cname
            containers_by_name[cname] = meta

        # Enrich image names cleanly via single docker ps call
        try:
            proc = subprocess.run(
                ["docker", "ps", "--format", "{{.Names}}|{{.Image}}|{{.Status}}"],
                capture_output=True,
                text=True,
                timeout=2.5,
            )
            for line in (proc.stdout or "").splitlines():
                parts = line.split("|", 2)
                if len(parts) == 3:
                    cname, image, status = parts
                    if cname in containers_by_name:
                        containers_by_name[cname]["image"] = image
                        containers_by_name[cname]["status"] = status
        except Exception:
            pass

        self._ip_labels = labels
        capture_image = self._pick_capture_image(containers_by_name)

        result = {
            "available": bool(net_id),
            "network_name": net_name,
            "network_id": net_id,
            "bridge_interface": bridge_iface or None,
            "bridge_exists": bridge_exists,
            "subnet": subnet,
            "gateway": gateway,
            "capture_image": capture_image,
            "containers": list(containers_by_name.values()),
            "containers_by_ip": containers_by_ip,
            "ip_labels": dict(labels),
        }
        self._net_cache = (now, result)
        return result

    def resolve_host_label(self, ip: str) -> str:
        """Resolve a container or host IP into a human-friendly DVD service label."""
        if ip in self._ip_labels:
            return self._ip_labels[ip]
        if ip.startswith("172."):
            return "docker-nat-gateway"
        return "external-host"

    @staticmethod
    def _check_tcp(host: str, port: int, timeout: float = 0.25) -> bool:
        try:
            with socket.create_connection((host, int(port)), timeout=timeout):
                return True
        except OSError:
            return False

    @staticmethod
    def _check_http(url: str, timeout: float = 0.6) -> dict:
        try:
            resp = httpx.get(url, timeout=timeout, follow_redirects=False)
            return {"alive": resp.status_code < 500, "http_status": resp.status_code}
        except Exception as exc:
            return {"alive": False, "error": str(exc)}

    def probe_services(self, ports_cfg: Optional[List[dict]] = None, use_cache: bool = True) -> dict:
        """Probe independent DVD containers and HTTP/TCP/UDP service ports."""
        now = time.time()
        if use_cache and self._probe_cache and (now - self._probe_cache[0]) < self.cache_ttl:
            return self._probe_cache[1]

        network = self.discover_network(force=not use_cache)
        endpoints: List[dict] = []
        for entry in (ports_cfg or []):
            proto = str(entry.get("proto") or "").upper()
            port = int(entry.get("port") or 0)
            target = str(entry.get("target") or "")
            alive = False
            detail: Dict[str, Any] = {}
            if proto == "HTTP" and target.startswith("http"):
                detail = self._check_http(target)
                alive = bool(detail.get("alive"))
            elif proto == "TCP" and port > 0:
                alive = self._check_tcp("127.0.0.1", port)
            elif proto == "UDP" and port > 0:
                alive = bool(network.get("containers"))
            endpoints.append({
                "id": entry.get("id"),
                "service": entry.get("service"),
                "proto": proto,
                "port": port,
                "target": target,
                "role": entry.get("role"),
                "alive": alive,
                **detail,
            })

        result = {
            "checked_at": now,
            "network": network,
            "endpoints": endpoints,
            "healthy_containers": len(network.get("containers", [])),
        }
        self._probe_cache = (now, result)
        return result
