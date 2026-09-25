"""
Main analyzer service: wires capture → traffic engine → AI → persistence.
"""
from __future__ import annotations

import asyncio
import threading
import time
from typing import Any, Dict, List, Optional, Set

from backend.ai.anomaly import AnomalyDetector
from backend.ai.classifier import TrafficClassifier, export_feature_schema
from backend.capture.sniffer import PacketCapture
from backend.core.config import settings
from backend.core.logging_setup import logger
from backend.database.db import db
from backend.network.discovery import (
    arp_scan,
    detect_capture_interface,
    list_interfaces,
    resolve_mac,
)
from backend.network.traffic_engine import TrafficEngine


class AnalyzerService:
    def __init__(self) -> None:
        self.engine = TrafficEngine()
        self.classifier = TrafficClassifier()
        self.anomaly = AnomalyDetector()
        self.capture: Optional[PacketCapture] = None
        self.iface: Optional[str] = None
        self.gateway_ip: Optional[str] = None
        self._ws_clients: Set[Any] = set()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._bg_thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self.status: Dict[str, Any] = {
            "running": False,
            "capture_running": False,
            "capture_error": None,
            "iface": None,
            "gateway_ip": None,
            "classifier_mode": self.classifier.mode,
        }

    def start(self) -> None:
        export_feature_schema()
        iface, gw = detect_capture_interface(settings.capture_interface)
        if settings.gateway_ip:
            gw = settings.gateway_ip
        self.iface = iface
        self.gateway_ip = gw
        self.engine.set_gateway(gw)
        self.status.update(
            {
                "iface": iface,
                "gateway_ip": gw,
                "classifier_mode": self.classifier.mode,
            }
        )

        if not iface:
            logger.error(
                "No capture interface found. Set CAPTURE_INTERFACE in .env. "
                "Available: %s",
                [i["name"] for i in list_interfaces()],
            )
            self.status["capture_error"] = "No interface detected"
        else:
            # Initial ARP discovery of M2/M3
            try:
                hosts = arp_scan(settings.local_subnet, iface=iface)
                for ip, mac in hosts.items():
                    self.engine.register_device(ip, mac=mac)
                    db.upsert_device(ip, mac=mac)
            except Exception as exc:
                logger.warning("Initial ARP scan issue: %s", exc)

            self.capture = PacketCapture(iface=iface, on_packet=self.engine.ingest)
            self.capture.start()

        self._stop.clear()
        self._bg_thread = threading.Thread(
            target=self._background_loop, name="analyzer-bg", daemon=True
        )
        self._bg_thread.start()
        self.status["running"] = True
        logger.info("Analyzer service started")

    def stop(self) -> None:
        self._stop.set()
        if self.capture:
            self.capture.stop()
        self.status["running"] = False
        logger.info("Analyzer service stopped")

    def _background_loop(self) -> None:
        last_arp = 0.0
        while not self._stop.is_set():
            try:
                self.engine.tick()
                self._classify_devices()
                self._run_anomaly_checks()
                self._persist_snapshots()
                self.status["capture_running"] = bool(
                    self.capture and self.capture.running
                )
                self.status["capture_error"] = (
                    self.capture.error if self.capture else None
                )
                self.status["packets_captured"] = (
                    self.capture.packets_seen if self.capture else 0
                )

                # Periodic ARP refresh
                now = time.time()
                if self.iface and now - last_arp > 20:
                    last_arp = now
                    for ip, mac in arp_scan(settings.local_subnet, iface=self.iface).items():
                        self.engine.register_device(ip, mac=mac)
                        db.upsert_device(ip, mac=mac)
                    # Fill missing MACs
                    for ip, dev in list(self.engine.devices.items()):
                        if not dev.mac:
                            mac = resolve_mac(ip, self.iface)
                            if mac:
                                dev.mac = mac
                                db.upsert_device(ip, mac=mac)

                # Push to websockets
                if self._loop and self._ws_clients:
                    payload = self.build_dashboard_payload()
                    asyncio.run_coroutine_threadsafe(
                        self._broadcast(payload), self._loop
                    )
            except Exception:
                logger.exception("Background loop error")
            self._stop.wait(settings.update_interval_sec)

    def _classify_devices(self) -> None:
        for ip, dev in self.engine.devices.items():
            flows = self.engine.active_flows_for(ip)
            hint = {
                "likely_apps": dev.likely_apps,
                "primary_app": dev.primary_app,
            }
            result = self.classifier.classify_device_flows(flows, device_hint=hint)
            for f in flows:
                fr = self.classifier.classify_flow(f)
                f._classification = fr  # type: ignore[attr-defined]
            # Prefer live primary app when available
            if dev.primary_app and not result.get("possible_service"):
                result["possible_service"] = dev.primary_app
            if dev.likely_apps and dev.likely_apps[0].get("active_now"):
                result["possible_service"] = dev.likely_apps[0]["app"]
                result["classification"] = dev.likely_apps[0].get(
                    "category", result["classification"]
                )
            dev.classification = result["classification"]
            dev.confidence = float(result["confidence"])
            dev.possible_service = result.get("possible_service")
            dev.classification_note = result.get("note", "inference")

    def _run_anomaly_checks(self) -> None:
        for ip, dev in self.engine.devices.items():
            flows = self.engine.active_flows_for(ip)
            ports = []
            for f in flows:
                # remote port relative to device
                if f.src_ip == ip:
                    ports.append(f.dst_port)
                else:
                    ports.append(f.src_port)
            self.anomaly.evaluate_device(
                device_ip=ip,
                mbps_up=dev.mbps_up(),
                mbps_down=dev.mbps_down(),
                active_flows=len(flows),
                unique_dst_ports=ports,
            )

    def _persist_snapshots(self) -> None:
        for ip, dev in self.engine.devices.items():
            d = dev.to_dict()
            try:
                db.insert_snapshot(
                    ip,
                    {
                        "packets_sent": d["packets_sent"],
                        "packets_recv": d["packets_recv"],
                        "bytes_up": d["bytes_up"],
                        "bytes_down": d["bytes_down"],
                        "mbps_up": d["mbps_up"],
                        "mbps_down": d["mbps_down"],
                        "pps": d["pps"],
                        "classification": d["classification"],
                        "confidence": d["confidence"],
                    },
                )
                db.upsert_device(ip, mac=d.get("mac"), hostname=d.get("hostname"))
            except Exception as exc:
                logger.debug("Snapshot persist failed: %s", exc)

    def build_dashboard_payload(self) -> Dict[str, Any]:
        snap = self.engine.snapshot()
        # Enrich flows with classification if present
        for fdict, flow in zip(
            snap["flows"],
            sorted(self.engine.flows.values(), key=lambda f: f.last_seen, reverse=True)[:50],
        ):
            cls = getattr(flow, "_classification", None)
            if cls:
                fdict["classification"] = cls.get("classification")
                fdict["confidence"] = cls.get("confidence")
                fdict["possible_service"] = cls.get("possible_service") or fdict.get(
                    "possible_service"
                )
                fdict["classification_note"] = cls.get("note")
            else:
                fdict["classification"] = "Unknown"
                fdict["confidence"] = 0.0
                fdict["classification_note"] = "inference"

        snap["status"] = dict(self.status)
        snap["anomalies"] = self.anomaly.list_recent(20)
        snap["classifier"] = {
            "mode": self.classifier.mode,
            "model_path": str(settings.ml_model_path),
            "disclaimer": (
                "Classifications and Possible Service labels are inferences from "
                "observable metadata (DNS/SNI when present) and traffic patterns. "
                "HTTPS/QUIC payloads are not decrypted."
            ),
        }
        return snap

    def build_device_detail(self, device_ip: str) -> Optional[Dict[str, Any]]:
        """Full detail payload for one connected device."""
        with self.engine._lock:
            dev = self.engine.devices.get(device_ip)
            if not dev:
                return None
            device = dev.to_dict()

        flows_raw = self.engine.active_flows_for(device_ip)
        flows = []
        proto_from_flows: Dict[str, int] = {}
        dest_bytes: Dict[str, int] = {}
        for f in flows_raw:
            d = f.to_dict()
            cls = getattr(f, "_classification", None)
            if cls:
                d["classification"] = cls.get("classification")
                d["confidence"] = cls.get("confidence")
                d["possible_service"] = cls.get("possible_service") or d.get(
                    "possible_service"
                )
                d["classification_note"] = cls.get("note")
                d["features"] = cls.get("features")
            else:
                fr = self.classifier.classify_flow(f)
                d["classification"] = fr.get("classification")
                d["confidence"] = fr.get("confidence")
                d["possible_service"] = fr.get("possible_service") or d.get(
                    "possible_service"
                )
                d["classification_note"] = fr.get("note")
                d["features"] = fr.get("features")
            flows.append(d)
            proto_from_flows[f.protocol] = proto_from_flows.get(f.protocol, 0) + f.packets
            for dest in f.observable_destinations():
                dest_bytes[dest] = dest_bytes.get(dest, 0) + f.bytes_total

        top_destinations = [
            {"destination": k, "bytes": v}
            for k, v in sorted(dest_bytes.items(), key=lambda x: x[1], reverse=True)[:20]
        ]
        anomalies = [
            a
            for a in self.anomaly.list_recent(50)
            if a.get("device_ip") == device_ip
        ]

        return {
            "device": device,
            "flows": flows,
            "active_flows": len(flows),
            "protocols": device.get("protocols") or proto_from_flows,
            "top_destinations": top_destinations,
            "anomalies": anomalies,
            "classifier": {
                "mode": self.classifier.mode,
                "disclaimer": (
                    "Classifications and Possible Service labels are inferences from "
                    "observable metadata (DNS/SNI when present) and traffic patterns. "
                    "HTTPS/QUIC payloads are not decrypted."
                ),
            },
        }

    async def _broadcast(self, payload: Dict[str, Any]) -> None:
        dead = []
        for ws in list(self._ws_clients):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._ws_clients.discard(ws)

    def attach_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def register_ws(self, ws: Any) -> None:
        self._ws_clients.add(ws)

    def unregister_ws(self, ws: Any) -> None:
        self._ws_clients.discard(ws)


# Singleton used by API
analyzer = AnalyzerService()
