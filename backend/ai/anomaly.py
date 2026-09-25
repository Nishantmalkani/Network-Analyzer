"""
Anomaly detection for unusual traffic patterns.

Flags are descriptive only — never claims malware or confirmed attacks.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional

from backend.core.logging_setup import logger
from backend.database.db import db


@dataclass
class AnomalyEvent:
    ts: float
    device_ip: str
    anomaly_type: str
    severity: str  # info | warning | high
    message: str
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ts": self.ts,
            "device_ip": self.device_ip,
            "anomaly_type": self.anomaly_type,
            "severity": self.severity,
            "message": self.message,
            "metrics": self.metrics,
            "disclaimer": (
                "Flag only — does not confirm malware, intrusion, or malicious intent."
            ),
        }


class AnomalyDetector:
    def __init__(self) -> None:
        self.recent: Deque[AnomalyEvent] = deque(maxlen=100)
        self._bw_history: Dict[str, Deque[float]] = defaultdict(
            lambda: deque(maxlen=60)
        )
        self._conn_history: Dict[str, Deque[int]] = defaultdict(
            lambda: deque(maxlen=60)
        )
        self._dst_ports: Dict[str, Deque[int]] = defaultdict(lambda: deque(maxlen=200))
        self._last_emit: Dict[str, float] = {}
        self.cooldown_sec = 20.0

    def _allow(self, key: str) -> bool:
        now = time.time()
        last = self._last_emit.get(key, 0)
        if now - last < self.cooldown_sec:
            return False
        self._last_emit[key] = now
        return True

    def _emit(self, event: AnomalyEvent) -> None:
        self.recent.appendleft(event)
        try:
            db.insert_anomaly(
                event.device_ip,
                event.anomaly_type,
                event.severity,
                event.message,
                event.metrics,
            )
        except Exception as exc:
            logger.debug("Anomaly DB insert failed: %s", exc)
        logger.warning(
            "Anomaly [%s/%s] %s: %s",
            event.severity,
            event.anomaly_type,
            event.device_ip,
            event.message,
        )

    def evaluate_device(
        self,
        device_ip: str,
        mbps_up: float,
        mbps_down: float,
        active_flows: int,
        unique_dst_ports: Optional[List[int]] = None,
    ) -> List[AnomalyEvent]:
        now = time.time()
        emitted: List[AnomalyEvent] = []

        total_bw = mbps_up + mbps_down
        hist = self._bw_history[device_ip]
        hist.append(total_bw)

        # Bandwidth spike: current >> recent mean
        if len(hist) >= 10:
            mean = sum(hist) / len(hist)
            if mean > 0.05 and total_bw > max(mean * 5, mean + 5):
                key = f"{device_ip}:bw_spike"
                if self._allow(key):
                    ev = AnomalyEvent(
                        ts=now,
                        device_ip=device_ip,
                        anomaly_type="bandwidth_spike",
                        severity="warning",
                        message=(
                            f"Unusual bandwidth spike observed "
                            f"({total_bw:.2f} Mbps vs recent avg {mean:.2f} Mbps)."
                        ),
                        metrics={"mbps": total_bw, "avg_mbps": round(mean, 4)},
                    )
                    self._emit(ev)
                    emitted.append(ev)

        # Abnormal upload (possible large upload / sync)
        if mbps_up > 8 and mbps_up > mbps_down * 3:
            key = f"{device_ip}:upload"
            if self._allow(key):
                ev = AnomalyEvent(
                    ts=now,
                    device_ip=device_ip,
                    anomaly_type="abnormal_upload",
                    severity="warning",
                    message=(
                        f"Elevated upload rate ({mbps_up:.2f} Mbps) relative to download."
                    ),
                    metrics={"mbps_up": mbps_up, "mbps_down": mbps_down},
                )
                self._emit(ev)
                emitted.append(ev)

        # High connection count
        self._conn_history[device_ip].append(active_flows)
        if active_flows >= 80:
            key = f"{device_ip}:conn"
            if self._allow(key):
                ev = AnomalyEvent(
                    ts=now,
                    device_ip=device_ip,
                    anomaly_type="high_connection_count",
                    severity="info",
                    message=f"Unusually high active flow count ({active_flows}).",
                    metrics={"active_flows": active_flows},
                )
                self._emit(ev)
                emitted.append(ev)

        # Possible scanning pattern: many unique destination ports in short window
        if unique_dst_ports:
            port_q = self._dst_ports[device_ip]
            for p in unique_dst_ports:
                port_q.append(p)
            unique = len(set(port_q))
            if unique >= 40 and len(port_q) >= 40:
                key = f"{device_ip}:scan"
                if self._allow(key):
                    ev = AnomalyEvent(
                        ts=now,
                        device_ip=device_ip,
                        anomaly_type="possible_scanning_pattern",
                        severity="high",
                        message=(
                            f"Many unique destination ports observed recently ({unique}). "
                            "This may indicate scanning or port probing — not confirmed."
                        ),
                        metrics={"unique_dst_ports": unique},
                    )
                    self._emit(ev)
                    emitted.append(ev)

        return emitted

    def list_recent(self, limit: int = 30) -> List[Dict[str, Any]]:
        return [e.to_dict() for e in list(self.recent)[:limit]]
