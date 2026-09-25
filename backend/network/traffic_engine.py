"""
Flow aggregation and per-device traffic statistics from captured packets.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Tuple

from backend.core.config import settings
from backend.core.logging_setup import logger
from backend.network.discovery import is_local_client
from backend.ai.app_inference import (
    activity_state,
    match_service,
    rank_likely_apps,
)


KNOWN_SERVICE_HINTS: Dict[str, str] = {
    # kept for Flow.possible_service fallback; primary matching uses match_service()
    "youtube": "YouTube",
    "googlevideo": "YouTube",
    "ytimg": "YouTube",
    "whatsapp": "WhatsApp",
    "telegram": "Telegram",
    "discord": "Discord",
    "netflix": "Netflix",
    "spotify": "Spotify",
    "instagram": "Instagram",
    "tiktok": "TikTok",
    "steam": "Steam",
}


@dataclass
class Flow:
    flow_key: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    device_ip: str  # local client associated with this flow
    direction_init: str  # "up" if device initiated
    first_seen: float
    last_seen: float
    packets: int = 0
    bytes_total: int = 0
    bytes_up: int = 0
    bytes_down: int = 0
    pkt_sizes: Deque[int] = field(default_factory=lambda: deque(maxlen=200))
    inter_arrival: Deque[float] = field(default_factory=lambda: deque(maxlen=200))
    domains: set = field(default_factory=set)
    sni_hosts: set = field(default_factory=set)

    def update(
        self,
        length: int,
        is_upload: bool,
        now: float,
        domain: Optional[str] = None,
        sni: Optional[str] = None,
    ) -> None:
        if self.packets > 0:
            self.inter_arrival.append(now - self.last_seen)
        self.packets += 1
        self.bytes_total += length
        if is_upload:
            self.bytes_up += length
        else:
            self.bytes_down += length
        self.pkt_sizes.append(length)
        self.last_seen = now
        if domain:
            self.domains.add(domain.lower())
        if sni:
            self.sni_hosts.add(sni.lower())

    @property
    def duration(self) -> float:
        return max(self.last_seen - self.first_seen, 1e-6)

    @property
    def avg_pkt_size(self) -> float:
        if not self.pkt_sizes:
            return 0.0
        return sum(self.pkt_sizes) / len(self.pkt_sizes)

    @property
    def bytes_per_sec(self) -> float:
        return self.bytes_total / self.duration

    @property
    def up_down_ratio(self) -> float:
        if self.bytes_down <= 0:
            return float(self.bytes_up) if self.bytes_up else 0.0
        return self.bytes_up / self.bytes_down

    @property
    def burstiness(self) -> float:
        if len(self.inter_arrival) < 2:
            return 0.0
        mean = sum(self.inter_arrival) / len(self.inter_arrival)
        if mean <= 0:
            return 0.0
        var = sum((x - mean) ** 2 for x in self.inter_arrival) / len(self.inter_arrival)
        return (var ** 0.5) / mean  # coefficient of variation

    def observable_destinations(self) -> List[str]:
        names = sorted(self.domains | self.sni_hosts)
        if names:
            return names[:5]
        return [self.dst_ip if self.device_ip == self.src_ip else self.src_ip]

    def possible_service(self) -> Optional[str]:
        hay = " ".join(self.domains | self.sni_hosts)
        matched = match_service(hay)
        if matched:
            return matched[0]
        for needle, service in KNOWN_SERVICE_HINTS.items():
            if needle in hay:
                return service
        ports = {self.src_port, self.dst_port}
        if 53 in ports:
            return "DNS"
        return None

    def possible_category(self) -> Optional[str]:
        hay = " ".join(self.domains | self.sni_hosts)
        matched = match_service(hay)
        if matched:
            return matched[1]
        return None

    def feature_vector(self) -> Dict[str, float]:
        proto_map = {"TCP": 1.0, "UDP": 2.0, "QUIC": 3.0, "ICMP": 4.0, "OTHER": 0.0}
        return {
            "packets": float(self.packets),
            "bytes_total": float(self.bytes_total),
            "bytes_up": float(self.bytes_up),
            "bytes_down": float(self.bytes_down),
            "duration": float(self.duration),
            "avg_pkt_size": float(self.avg_pkt_size),
            "bytes_per_sec": float(self.bytes_per_sec),
            "up_down_ratio": float(self.up_down_ratio),
            "burstiness": float(self.burstiness),
            "protocol_code": proto_map.get(self.protocol, 0.0),
            "dst_port": float(min(self.dst_port, self.src_port) if False else self.dst_port),
            "pkt_rate": float(self.packets / self.duration),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flow_key": self.flow_key,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "device_ip": self.device_ip,
            "packets": self.packets,
            "bytes": self.bytes_total,
            "bytes_up": self.bytes_up,
            "bytes_down": self.bytes_down,
            "duration_sec": round(self.duration, 3),
            "avg_pkt_size": round(self.avg_pkt_size, 1),
            "destinations": self.observable_destinations(),
            "possible_service": self.possible_service(),
            "last_seen": self.last_seen,
        }


@dataclass
class DeviceStats:
    ip: str
    mac: Optional[str] = None
    hostname: Optional[str] = None
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    packets_sent: int = 0
    packets_recv: int = 0
    bytes_up: int = 0
    bytes_down: int = 0
    # Rolling window for rate calculation
    _byte_samples: Deque[Tuple[float, int, int]] = field(
        default_factory=lambda: deque(maxlen=30)
    )
    _pkt_samples: Deque[Tuple[float, int]] = field(
        default_factory=lambda: deque(maxlen=30)
    )
    classification: str = "Unknown"
    confidence: float = 0.0
    possible_service: Optional[str] = None
    classification_note: str = "inference"
    online: bool = True
    timeline: Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=120))
    protocol_counts: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    # App inference state
    app_bytes: Dict[str, float] = field(default_factory=lambda: defaultdict(float))
    app_meta: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    recent_domains: Deque[Tuple[float, str]] = field(
        default_factory=lambda: deque(maxlen=80)
    )
    _short_byte_samples: Deque[Tuple[float, int, int]] = field(
        default_factory=lambda: deque(maxlen=8)
    )
    likely_apps: List[Dict[str, Any]] = field(default_factory=list)
    activity: str = "Idle"
    primary_app: Optional[str] = None

    def touch(self, now: float) -> None:
        self.last_seen = now

    def note_domain(self, domain: Optional[str], now: float, nbytes: int = 0) -> None:
        if not domain:
            return
        domain = domain.lower().rstrip(".")
        self.recent_domains.append((now, domain))
        matched = match_service(domain)
        if not matched:
            return
        app, category = matched
        self.app_bytes[app] += max(nbytes, 1)
        meta = self.app_meta.setdefault(
            app, {"category": category, "evidence": set(), "last_seen": now}
        )
        meta["category"] = category
        meta["last_seen"] = now
        meta["evidence"].add(domain)

    def note_service_bytes(
        self, app: Optional[str], category: Optional[str], nbytes: int, now: float, evidence: Optional[str] = None
    ) -> None:
        if not app:
            return
        self.app_bytes[app] += max(nbytes, 1)
        meta = self.app_meta.setdefault(
            app, {"category": category or "Unknown", "evidence": set(), "last_seen": now}
        )
        if category:
            meta["category"] = category
        meta["last_seen"] = now
        if evidence:
            meta["evidence"].add(evidence)

    def add_packet(
        self, length: int, is_upload: bool, now: float, protocol: Optional[str] = None
    ) -> None:
        self.touch(now)
        if is_upload:
            self.packets_sent += 1
            self.bytes_up += length
        else:
            self.packets_recv += 1
            self.bytes_down += length
        if protocol:
            self.protocol_counts[protocol] += 1

    def sample_rates(self, now: float) -> None:
        self._byte_samples.append((now, self.bytes_up, self.bytes_down))
        self._short_byte_samples.append((now, self.bytes_up, self.bytes_down))
        self._pkt_samples.append(
            (now, self.packets_sent + self.packets_recv)
        )
        # Decay old app bytes slightly so ranking stays real-time
        for k in list(self.app_bytes.keys()):
            self.app_bytes[k] *= 0.97

        # Prepare meta for ranking (sets → lists)
        meta_out: Dict[str, Dict[str, Any]] = {}
        for app, m in self.app_meta.items():
            meta_out[app] = {
                "category": m.get("category"),
                "last_seen": m.get("last_seen", now),
                "evidence": list(m.get("evidence", set()))[:8],
            }
        self.likely_apps = rank_likely_apps(dict(self.app_bytes), meta_out, now=now)
        self.primary_app = self.likely_apps[0]["app"] if self.likely_apps else None
        ago = now - self.last_seen
        self.activity = activity_state(
            self.mbps_down_short(), self.mbps_up_short(), self.pps(), ago
        )

        self.timeline.append(
            {
                "ts": now,
                "mbps_up": round(self.mbps_up(), 4),
                "mbps_down": round(self.mbps_down(), 4),
                "mbps_up_live": round(self.mbps_up_short(), 4),
                "mbps_down_live": round(self.mbps_down_short(), 4),
                "pps": round(self.pps(), 2),
                "bytes_up": self.bytes_up,
                "bytes_down": self.bytes_down,
                "activity": self.activity,
                "primary_app": self.primary_app,
            }
        )

    def mbps_up(self) -> float:
        return self._mbps(self._byte_samples, True)

    def mbps_down(self) -> float:
        return self._mbps(self._byte_samples, False)

    def mbps_up_short(self) -> float:
        return self._mbps(self._short_byte_samples, True)

    def mbps_down_short(self) -> float:
        return self._mbps(self._short_byte_samples, False)

    def _mbps(self, samples: Deque[Tuple[float, int, int]], upload: bool) -> float:
        if len(samples) < 2:
            return 0.0
        t0, u0, d0 = samples[0]
        t1, u1, d1 = samples[-1]
        dt = t1 - t0
        if dt <= 0:
            return 0.0
        delta = (u1 - u0) if upload else (d1 - d0)
        return (delta * 8) / (dt * 1_000_000)

    def pps(self) -> float:
        if len(self._pkt_samples) < 2:
            return 0.0
        t0, p0 = self._pkt_samples[0]
        t1, p1 = self._pkt_samples[-1]
        dt = t1 - t0
        if dt <= 0:
            return 0.0
        return (p1 - p0) / dt

    def recent_domain_list(self, limit: int = 15) -> List[str]:
        seen = []
        used = set()
        for _, dom in reversed(self.recent_domains):
            if dom in used:
                continue
            used.add(dom)
            seen.append(dom)
            if len(seen) >= limit:
                break
        return seen

    def to_dict(self) -> Dict[str, Any]:
        offline_after = settings.device_offline_sec
        now = time.time()
        online = (now - self.last_seen) < offline_after
        self.online = online
        total_pkts = self.packets_sent + self.packets_recv
        total_bytes = self.bytes_up + self.bytes_down
        return {
            "ip": self.ip,
            "mac": self.mac,
            "hostname": self.hostname,
            "online": online,
            "status": "online" if online else "offline",
            "activity": self.activity,
            "packets_sent": self.packets_sent,
            "packets_recv": self.packets_recv,
            "packets_total": total_pkts,
            "bytes_up": self.bytes_up,
            "bytes_down": self.bytes_down,
            "bytes_total": total_bytes,
            "mbps_up": round(self.mbps_up(), 4),
            "mbps_down": round(self.mbps_down(), 4),
            "mbps_up_live": round(self.mbps_up_short(), 4),
            "mbps_down_live": round(self.mbps_down_short(), 4),
            "mbps_total": round(self.mbps_up() + self.mbps_down(), 4),
            "pps": round(self.pps(), 2),
            "avg_pkt_size": round(total_bytes / max(total_pkts, 1), 1),
            "up_down_ratio": round(
                self.bytes_up / self.bytes_down if self.bytes_down else float(self.bytes_up),
                4,
            ),
            "classification": self.classification,
            "confidence": round(self.confidence, 3),
            "possible_service": self.possible_service or self.primary_app,
            "primary_app": self.primary_app,
            "likely_apps": self.likely_apps,
            "recent_domains": self.recent_domain_list(),
            "classification_note": self.classification_note,
            "protocols": dict(self.protocol_counts),
            "last_seen": self.last_seen,
            "first_seen": self.first_seen,
            "last_seen_ago_sec": round(now - self.last_seen, 1),
            "session_duration_sec": round(now - self.first_seen, 1),
            "timeline": list(self.timeline),
        }


def make_flow_key(
    src: str, dst: str, sport: int, dport: int, proto: str
) -> str:
    """Bidirectional-normalized flow key."""
    a = (src, sport)
    b = (dst, dport)
    if a <= b:
        left, right = a, b
    else:
        left, right = b, a
    return f"{left[0]}:{left[1]}-{right[0]}:{right[1]}-{proto}"


class TrafficEngine:
    """Thread-safe engine that ingests packets and exposes aggregated state."""

    def __init__(self, gateway_ip: Optional[str] = None) -> None:
        self.gateway_ip = gateway_ip or settings.gateway_ip
        self.flows: Dict[str, Flow] = {}
        self.devices: Dict[str, DeviceStats] = {}
        self.dns_cache: Dict[str, str] = {}  # ip -> domain
        self.protocol_counts: Dict[str, int] = defaultdict(int)
        self.timeline: Deque[Dict[str, Any]] = deque(maxlen=120)
        self.total_packets = 0
        self.total_bytes = 0
        self.start_time = time.time()
        self._lock = threading.RLock()
        self._last_rates_sample = 0.0
        self._global_byte_samples: Deque[Tuple[float, int]] = deque(maxlen=30)
        self._global_pkt_samples: Deque[Tuple[float, int]] = deque(maxlen=30)

    def set_gateway(self, gateway_ip: Optional[str]) -> None:
        self.gateway_ip = gateway_ip

    def register_device(
        self, ip: str, mac: Optional[str] = None, hostname: Optional[str] = None
    ) -> None:
        with self._lock:
            if not is_local_client(ip, self.gateway_ip):
                return
            if ip not in self.devices:
                self.devices[ip] = DeviceStats(ip=ip, mac=mac, hostname=hostname)
                logger.info("Discovered device %s (MAC=%s)", ip, mac)
            else:
                d = self.devices[ip]
                if mac:
                    d.mac = mac
                if hostname:
                    d.hostname = hostname
                d.touch(time.time())

    def ingest(
        self,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        protocol: str,
        length: int,
        now: Optional[float] = None,
        domain: Optional[str] = None,
        sni: Optional[str] = None,
        src_mac: Optional[str] = None,
        dst_mac: Optional[str] = None,
        dns_bindings: Optional[List[Tuple[str, str]]] = None,
    ) -> None:
        now = now or time.time()
        with self._lock:
            self.total_packets += 1
            self.total_bytes += length
            self.protocol_counts[protocol] += 1

            if dns_bindings:
                for ip_addr, name in dns_bindings:
                    if ip_addr and name:
                        self.dns_cache[ip_addr] = name.lower().rstrip(".")

            if domain and dst_ip:
                self.dns_cache[dst_ip] = domain
            # Reverse DNS cache lookup for display
            if not domain:
                domain = self.dns_cache.get(dst_ip) or self.dns_cache.get(src_ip)

            device_ip: Optional[str] = None
            is_upload = False
            if is_local_client(src_ip, self.gateway_ip):
                device_ip = src_ip
                is_upload = True
                self.register_device(src_ip, mac=src_mac)
            elif is_local_client(dst_ip, self.gateway_ip):
                device_ip = dst_ip
                is_upload = False
                self.register_device(dst_ip, mac=dst_mac)

            # Even DNS-only packets should teach app names to the client
            if device_ip and dns_bindings:
                dev0 = self.devices[device_ip]
                for _, name in dns_bindings:
                    dev0.note_domain(name, now, nbytes=64)
            if device_ip and domain:
                self.devices[device_ip].note_domain(domain, now, nbytes=64)

            if device_ip is None:
                return

            key = make_flow_key(src_ip, dst_ip, src_port, dst_port, protocol)
            flow = self.flows.get(key)
            if flow is None:
                flow = Flow(
                    flow_key=key,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    device_ip=device_ip,
                    direction_init="up" if is_upload else "down",
                    first_seen=now,
                    last_seen=now,
                )
                self.flows[key] = flow
            flow.update(length, is_upload, now, domain=domain, sni=sni)

            # Resolve domains for remote IP from cache/SNI
            remote_ip = dst_ip if is_upload else src_ip
            resolved = domain or sni or self.dns_cache.get(remote_ip)
            if resolved and remote_ip:
                self.dns_cache[remote_ip] = resolved

            dev = self.devices[device_ip]
            if src_mac and is_upload:
                dev.mac = src_mac
            if dst_mac and not is_upload:
                dev.mac = dst_mac
            dev.add_packet(length, is_upload, now, protocol=protocol)

            # Feed app inference from observable names
            for name in (domain, sni, resolved):
                if name:
                    dev.note_domain(name, now, nbytes=length)
            svc = flow.possible_service()
            cat = flow.possible_category()
            if svc and svc != "DNS":
                evidence = resolved or (next(iter(flow.domains | flow.sni_hosts), None))
                dev.note_service_bytes(svc, cat, length, now, evidence=evidence)

    def tick(self) -> None:
        """Periodic housekeeping: rates, idle flows, timeline."""
        now = time.time()
        with self._lock:
            self._global_byte_samples.append((now, self.total_bytes))
            self._global_pkt_samples.append((now, self.total_packets))
            for dev in self.devices.values():
                dev.sample_rates(now)

            # Expire idle flows
            idle = settings.flow_idle_timeout_sec
            expired = [
                k for k, f in self.flows.items() if (now - f.last_seen) > idle
            ]
            for k in expired:
                del self.flows[k]

            # Timeline sample
            mbps = self.global_mbps()
            self.timeline.append(
                {
                    "ts": now,
                    "mbps_up": round(mbps["up"], 4),
                    "mbps_down": round(mbps["down"], 4),
                    "pps": round(self.global_pps(), 2),
                    "active_flows": len(self.flows),
                    "devices_online": sum(
                        1
                        for d in self.devices.values()
                        if (now - d.last_seen) < settings.device_offline_sec
                    ),
                }
            )

    def global_mbps(self) -> Dict[str, float]:
        # Approximate global from device sums (more accurate for LAN clients)
        up = sum(d.mbps_up() for d in self.devices.values())
        down = sum(d.mbps_down() for d in self.devices.values())
        return {"up": up, "down": down}

    def global_pps(self) -> float:
        if len(self._global_pkt_samples) < 2:
            return 0.0
        t0, p0 = self._global_pkt_samples[0]
        t1, p1 = self._global_pkt_samples[-1]
        dt = t1 - t0
        if dt <= 0:
            return 0.0
        return (p1 - p0) / dt

    def active_flows_for(self, device_ip: Optional[str] = None) -> List[Flow]:
        with self._lock:
            flows = list(self.flows.values())
            if device_ip:
                flows = [f for f in flows if f.device_ip == device_ip]
            flows.sort(key=lambda f: f.last_seen, reverse=True)
            return flows

    def top_destinations(self, limit: int = 10) -> List[Dict[str, Any]]:
        with self._lock:
            counts: Dict[str, int] = defaultdict(int)
            for f in self.flows.values():
                for dest in f.observable_destinations():
                    counts[dest] += f.bytes_total
            ranked = sorted(counts.items(), key=lambda x: x[1], reverse=True)[:limit]
            return [{"destination": d, "bytes": b} for d, b in ranked]

    def protocol_distribution(self) -> Dict[str, int]:
        with self._lock:
            return dict(self.protocol_counts)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            devices = [d.to_dict() for d in self.devices.values()]
            devices.sort(key=lambda x: x["ip"])
            flows = [f.to_dict() for f in sorted(
                self.flows.values(), key=lambda f: f.last_seen, reverse=True
            )[:50]]
            mbps = self.global_mbps()
            return {
                "ts": now,
                "uptime_sec": round(now - self.start_time, 1),
                "gateway_ip": self.gateway_ip,
                "local_subnet": settings.local_subnet,
                "totals": {
                    "devices": len(self.devices),
                    "active_devices": sum(1 for d in devices if d["online"]),
                    "packets": self.total_packets,
                    "bytes": self.total_bytes,
                    "mbps_up": round(mbps["up"], 4),
                    "mbps_down": round(mbps["down"], 4),
                    "pps": round(self.global_pps(), 2),
                    "active_flows": len(self.flows),
                },
                "devices": devices,
                "flows": flows,
                "protocols": self.protocol_distribution(),
                "top_destinations": self.top_destinations(),
                "timeline": list(self.timeline),
            }
