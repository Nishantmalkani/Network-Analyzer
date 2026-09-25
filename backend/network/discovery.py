"""
Network interface detection, subnet helpers, ARP/MAC resolution.
"""
from __future__ import annotations

import ipaddress
import socket
from typing import Dict, List, Optional, Tuple

import psutil

from backend.core.config import settings
from backend.core.logging_setup import logger

# Optional Scapy imports guarded for environments without Npcap/libpcap
try:
    from scapy.all import ARP, Ether, conf, get_if_addr, get_if_hwaddr, srp  # type: ignore

    SCAPY_OK = True
except Exception as exc:  # pragma: no cover
    SCAPY_OK = False
    logger.warning("Scapy unavailable at import: %s", exc)


def list_interfaces() -> List[Dict[str, object]]:
    """Return usable network interfaces with IPv4 addresses."""
    result: List[Dict[str, object]] = []
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    for name, addr_list in addrs.items():
        ipv4s = []
        mac = None
        for a in addr_list:
            fam = getattr(a, "family", None)
            fam_name = getattr(fam, "name", str(fam))
            if fam == socket.AF_INET or fam_name == "AF_INET":
                ipv4s.append({"address": a.address, "netmask": a.netmask})
            # AF_LINK / AF_PACKET / Windows MAC (-1)
            is_mac_family = fam_name in ("AF_LINK", "AF_PACKET") or fam in (
                getattr(socket, "AF_LINK", object()),
                getattr(socket, "AF_PACKET", object()),
                -1,
            )
            if is_mac_family and a.address and a.address != "00:00:00:00:00:00":
                # Prefer colon-separated or hyphen MAC-looking addresses
                addr = a.address.replace("-", ":")
                if addr.count(":") == 5:
                    mac = addr.lower()
        if not ipv4s:
            continue
        st = stats.get(name)
        result.append(
            {
                "name": name,
                "ipv4": ipv4s,
                "mac": mac,
                "is_up": bool(st.isup) if st else False,
                "speed_mbps": getattr(st, "speed", 0) if st else 0,
            }
        )
    return result


def _score_interface(iface: Dict[str, object], preferred_subnet: str) -> int:
    """Higher score = likelier hotspot / LAN gateway iface (not uplink STA Wi-Fi)."""
    score = 0
    name = str(iface["name"]).lower()
    if iface.get("is_up"):
        score += 10

    # Windows mobile hotspot typically appears as "Local Area Connection* N"
    # or contains "hosted" / "microsoft wi-fi direct"
    hotspot_name_hints = (
        "local area connection*",
        "local area connection *",
        "hosted network",
        "wi-fi direct",
        "softap",
        "hotspot",
        "ap0",
        "br0",
        "androidap",
    )
    for kw in hotspot_name_hints:
        if kw in name:
            score += 50
            break

    # Generic wireless names are weaker signals (often the uplink STA, not AP)
    if any(k in name for k in ("wlan", "wi-fi", "wifi")) and score < 50:
        score += 5

    try:
        net = ipaddress.ip_network(preferred_subnet, strict=False)
    except ValueError:
        net = None

    for a in iface.get("ipv4", []):  # type: ignore
        try:
            ip = ipaddress.ip_address(a["address"])  # type: ignore
        except Exception:
            continue
        if ip.is_loopback or ip.is_link_local:
            score -= 50
            continue
        # Strong preference for Windows default mobile-hotspot subnet
        if str(ip).startswith("192.168.137."):
            score += 80
        if net and ip in net:
            score += 70
        # Typical private LAN gateway roles
        if ip.is_private and str(ip).endswith(".1"):
            score += 20
        if ip.is_private:
            score += 10
    return score


def detect_capture_interface(
    configured: Optional[str] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Detect best capture interface.
    Returns (interface_name, gateway_ipv4_on_that_iface).

    Prefers an interface whose IPv4 lies in LOCAL_SUBNET (e.g. 192.168.137.1
    on Windows mobile hotspot) over the uplink Wi-Fi/Ethernet NIC.
    """
    configured = configured or settings.capture_interface
    ifaces = list_interfaces()
    if configured:
        for iface in ifaces:
            if iface["name"] == configured:
                gw = _primary_ipv4(iface, settings.local_subnet)
                logger.info("Using configured interface %s (%s)", configured, gw)
                return configured, gw
        logger.warning(
            "Configured interface '%s' not found; falling back to auto-detect",
            configured,
        )

    if not ifaces:
        logger.error("No network interfaces with IPv4 found")
        return None, None

    # Prefer any iface that actually has an address in LOCAL_SUBNET
    subnet_matches = []
    try:
        net = ipaddress.ip_network(settings.local_subnet, strict=False)
        for iface in ifaces:
            for a in iface.get("ipv4", []):  # type: ignore
                try:
                    ip = ipaddress.ip_address(a["address"])  # type: ignore
                except Exception:
                    continue
                if ip in net:
                    subnet_matches.append(iface)
                    break
    except ValueError:
        net = None

    pool = subnet_matches or ifaces
    ranked = sorted(
        pool, key=lambda i: _score_interface(i, settings.local_subnet), reverse=True
    )
    best = ranked[0]
    gw = _primary_ipv4(best, settings.local_subnet)
    score = _score_interface(best, settings.local_subnet)
    logger.info(
        "Auto-selected interface '%s' (IP=%s, score=%s)",
        best["name"],
        gw,
        score,
    )
    if net and gw:
        try:
            if ipaddress.ip_address(gw) not in net:
                logger.warning(
                    "Selected interface IP %s is outside LOCAL_SUBNET %s. "
                    "Enable the M1 hotspot first, or set CAPTURE_INTERFACE / "
                    "LOCAL_SUBNET in .env. Clients on the hotspot will otherwise "
                    "not be associated. Available: %s",
                    gw,
                    settings.local_subnet,
                    [
                        (
                            i["name"],
                            [a["address"] for a in i.get("ipv4", [])],  # type: ignore
                        )
                        for i in ifaces
                    ],
                )
        except ValueError:
            pass
    elif not subnet_matches:
        logger.warning(
            "No interface has an address in LOCAL_SUBNET %s. "
            "Start Windows Mobile Hotspot (usually 192.168.137.1) or update .env. "
            "See GET /api/interfaces.",
            settings.local_subnet,
        )
    return str(best["name"]), gw


def _primary_ipv4(iface: Dict[str, object], preferred_subnet: str) -> Optional[str]:
    try:
        net = ipaddress.ip_network(preferred_subnet, strict=False)
    except ValueError:
        net = None
    candidates = []
    for a in iface.get("ipv4", []):  # type: ignore
        addr = a["address"]  # type: ignore
        try:
            ip = ipaddress.ip_address(addr)
        except Exception:
            continue
        if ip.is_loopback:
            continue
        score = 0
        if net and ip in net:
            score += 10
        if ip.is_private:
            score += 5
        candidates.append((score, addr))
    if not candidates:
        return None
    candidates.sort(reverse=True)
    return candidates[0][1]


def is_local_client(ip: str, gateway_ip: Optional[str] = None) -> bool:
    """True if IP belongs to the controlled LAN and is not the gateway itself."""
    try:
        addr = ipaddress.ip_address(ip)
        net = ipaddress.ip_network(settings.local_subnet, strict=False)
    except ValueError:
        return False
    if addr not in net:
        return False
    gw = gateway_ip or settings.gateway_ip
    if gw and ip == gw:
        return False
    # Exclude network / broadcast
    if addr == net.network_address or addr == net.broadcast_address:
        return False
    return True


def resolve_mac(ip: str, iface: Optional[str] = None) -> Optional[str]:
    """ARP resolve a single IP. Returns MAC string or None."""
    if not SCAPY_OK:
        return None
    try:
        # Check local ARP cache via Scapy first by sending who-has
        conf.verb = 0
        ans, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip),
            timeout=1,
            iface=iface,
            verbose=0,
        )
        for _, rcv in ans:
            return rcv.hwsrc
    except Exception as exc:
        logger.debug("ARP resolve failed for %s: %s", ip, exc)
    return None


def arp_scan(subnet: Optional[str] = None, iface: Optional[str] = None) -> Dict[str, str]:
    """
    Scan local subnet via ARP. Returns {ip: mac}.
    Requires elevated privileges / Npcap on Windows.
    """
    subnet = subnet or settings.local_subnet
    mapping: Dict[str, str] = {}
    if not SCAPY_OK:
        return mapping
    try:
        conf.verb = 0
        ans, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
            timeout=2,
            iface=iface,
            verbose=0,
        )
        for _, rcv in ans:
            mapping[rcv.psrc] = rcv.hwsrc
        logger.info("ARP scan found %d host(s) on %s", len(mapping), subnet)
    except Exception as exc:
        logger.warning("ARP scan failed: %s", exc)
    return mapping


def get_local_mac(iface: Optional[str]) -> Optional[str]:
    if not iface or not SCAPY_OK:
        return None
    try:
        return get_if_hwaddr(iface)
    except Exception:
        return None


def get_local_ip(iface: Optional[str]) -> Optional[str]:
    if not iface or not SCAPY_OK:
        return None
    try:
        return get_if_addr(iface)
    except Exception:
        return None
