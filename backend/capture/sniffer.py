"""
Real packet capture using Scapy.

Does NOT decrypt HTTPS/QUIC or inspect private content.
Only extracts observable metadata:
  - IP/TCP/UDP/ICMP headers
  - DNS query names (plaintext DNS)
  - TLS ClientHello SNI (unencrypted handshake field) when present
"""
from __future__ import annotations

import platform
import threading
import time
from typing import Callable, Optional

from backend.core.config import settings
from backend.core.logging_setup import logger

try:
    from scapy.all import (  # type: ignore
        DNS,
        DNSQR,
        IP,
        IPv6,
        TCP,
        UDP,
        Ether,
        Raw,
        sniff,
    )

    SCAPY_OK = True
except Exception as exc:  # pragma: no cover
    SCAPY_OK = False
    logger.error("Scapy import failed: %s", exc)


def _extract_sni(payload: bytes) -> Optional[str]:
    """
    Best-effort TLS ClientHello SNI extraction from raw bytes.
    Returns hostname or None. Never decrypts application data.
    """
    try:
        # TLS record: ContentType(1)=0x16 Handshake, Version(2), Length(2)
        if len(payload) < 43 or payload[0] != 0x16:
            return None
        # Skip record header (5) + handshake header bits
        # Find extensions after cipher suites / compression
        # Simplified parser for ClientHello
        if payload[5] != 0x01:  # HandshakeType client_hello
            return None
        idx = 43  # rough skip into ClientHello body (varies with session id)
        # Re-parse more carefully
        pos = 5
        if pos >= len(payload) or payload[pos] != 0x01:
            return None
        pos += 1
        # handshake length
        if pos + 3 > len(payload):
            return None
        pos += 3
        # client version + random
        if pos + 34 > len(payload):
            return None
        pos += 34
        # session id
        if pos >= len(payload):
            return None
        sid_len = payload[pos]
        pos += 1 + sid_len
        # cipher suites
        if pos + 2 > len(payload):
            return None
        cs_len = int.from_bytes(payload[pos : pos + 2], "big")
        pos += 2 + cs_len
        # compression
        if pos >= len(payload):
            return None
        comp_len = payload[pos]
        pos += 1 + comp_len
        # extensions
        if pos + 2 > len(payload):
            return None
        ext_total = int.from_bytes(payload[pos : pos + 2], "big")
        pos += 2
        end = min(pos + ext_total, len(payload))
        while pos + 4 <= end:
            ext_type = int.from_bytes(payload[pos : pos + 2], "big")
            ext_len = int.from_bytes(payload[pos + 2 : pos + 4], "big")
            pos += 4
            if pos + ext_len > end:
                break
            if ext_type == 0x0000:  # server_name
                # SNI list
                sni_pos = pos
                if sni_pos + 2 > pos + ext_len:
                    break
                sni_pos += 2  # list length
                if sni_pos + 3 > pos + ext_len:
                    break
                name_type = payload[sni_pos]
                name_len = int.from_bytes(payload[sni_pos + 1 : sni_pos + 3], "big")
                sni_pos += 3
                if name_type == 0 and sni_pos + name_len <= pos + ext_len:
                    host = payload[sni_pos : sni_pos + name_len].decode(
                        "utf-8", errors="ignore"
                    )
                    if host:
                        return host
            pos += ext_len
    except Exception:
        return None
    return None


def _detect_quic(udp_payload: bytes) -> bool:
    """Heuristic: QUIC long/short header on UDP/443."""
    if not udp_payload:
        return False
    first = udp_payload[0]
    # Long header: form bit set (0x80), or short header common patterns
    return bool(first & 0x80) or True  # port 443 UDP treated as QUIC below


PacketHandler = Callable[..., None]


class PacketCapture:
    """Background Scapy sniffer feeding the traffic engine."""

    def __init__(
        self,
        iface: str,
        on_packet: PacketHandler,
        bpf_filter: Optional[str] = None,
    ) -> None:
        self.iface = iface
        self.on_packet = on_packet
        self.bpf_filter = bpf_filter if bpf_filter is not None else settings.bpf_filter
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self.running = False
        self.error: Optional[str] = None
        self.packets_seen = 0

    def start(self) -> None:
        if not SCAPY_OK:
            self.error = "Scapy is not available"
            logger.error(self.error)
            return
        if not settings.capture_enabled:
            self.error = "Capture disabled via CAPTURE_ENABLED=false"
            logger.warning(self.error)
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="pkt-capture", daemon=True)
        self._thread.start()
        logger.info(
            "Packet capture started on '%s' (filter=%r)",
            self.iface,
            self.bpf_filter,
        )

    def stop(self) -> None:
        self._stop.set()
        self.running = False
        logger.info("Packet capture stop requested")

    def _run(self) -> None:
        self.running = True
        try:
            sniff(
                iface=self.iface,
                prn=self._handle,
                store=False,
                filter=self.bpf_filter or None,
                stop_filter=lambda _: self._stop.is_set(),
            )
        except PermissionError as exc:
            self.error = (
                "Permission denied for packet capture. "
                "On Linux run with sudo or grant CAP_NET_RAW. "
                "On Windows install Npcap (WinPcap API-compatible) and run as Administrator."
            )
            logger.error("%s (%s)", self.error, exc)
        except OSError as exc:
            self.error = f"Capture OS error on interface '{self.iface}': {exc}"
            logger.error(self.error)
            if platform.system() == "Windows":
                logger.error(
                    "Ensure Npcap is installed from https://npcap.com/ and "
                    "the interface name matches exactly (see GET /api/interfaces)."
                )
        except Exception as exc:
            self.error = f"Capture failed: {exc}"
            logger.exception("Capture thread crashed")
        finally:
            self.running = False

    def _handle(self, pkt) -> None:  # noqa: ANN001
        try:
            self.packets_seen += 1
            now = time.time()

            src_mac = dst_mac = None
            if Ether in pkt:
                src_mac = pkt[Ether].src
                dst_mac = pkt[Ether].dst

            ip_layer = None
            if IP in pkt:
                ip_layer = pkt[IP]
                src_ip, dst_ip = ip_layer.src, ip_layer.dst
            elif IPv6 in pkt:
                # Focus on IPv4 LAN for this prototype
                return
            else:
                return

            length = len(pkt)
            src_port = dst_port = 0
            protocol = "OTHER"
            domain = None
            sni = None
            dns_bindings: list = []

            if UDP in pkt:
                udp = pkt[UDP]
                src_port, dst_port = int(udp.sport), int(udp.dport)
                protocol = "UDP"
                # DNS query + answer (maps resolved IPs → names for app inference)
                if DNS in pkt:
                    try:
                        dns = pkt[DNS]
                        qname = None
                        if DNSQR in pkt:
                            qname = pkt[DNSQR].qname
                            if isinstance(qname, bytes):
                                qname = qname.decode("utf-8", errors="ignore")
                            qname = str(qname).rstrip(".")
                        if dns.qr == 0 and qname:
                            domain = qname
                        elif dns.qr == 1 and qname:
                            domain = qname
                            # Parse answer RRs for A records
                            ancount = int(dns.ancount or 0)
                            for i in range(ancount):
                                try:
                                    rr = dns.an[i]
                                    rtype = int(getattr(rr, "type", 0) or 0)
                                    rdata = getattr(rr, "rdata", None)
                                    if rtype == 1 and rdata is not None:  # A
                                        ip_str = str(rdata)
                                        dns_bindings.append((ip_str, qname))
                                except Exception:
                                    continue
                    except Exception:
                        pass
                # QUIC heuristic: UDP 443
                if 443 in (src_port, dst_port):
                    protocol = "QUIC"
            elif TCP in pkt:
                tcp = pkt[TCP]
                src_port, dst_port = int(tcp.sport), int(tcp.dport)
                protocol = "TCP"
                if Raw in pkt:
                    sni = _extract_sni(bytes(pkt[Raw].load))
            elif pkt.haslayer("ICMP"):
                protocol = "ICMP"

            self.on_packet(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                length=length,
                now=now,
                domain=domain,
                sni=sni,
                src_mac=src_mac,
                dst_mac=dst_mac,
                dns_bindings=dns_bindings or None,
            )
        except Exception as exc:
            logger.debug("Packet parse error: %s", exc)
