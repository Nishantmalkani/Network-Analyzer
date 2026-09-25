"""
Traffic classification: feature pipeline + optional sklearn model + heuristics.

Labels (inference, not exact application identification):
  Video Streaming | Web Browsing | Gaming | Messaging | File Transfer | Unknown

Metadata (DNS/SNI) always wins over pure ML shape for service/category when present.
Small/idle flows do not report inflated ML confidence.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np

from backend.ai.app_inference import match_service
from backend.core.config import ROOT_DIR, settings
from backend.core.logging_setup import logger
from backend.network.traffic_engine import Flow

LABELS = [
    "Video Streaming",
    "Web Browsing",
    "Gaming",
    "Messaging",
    "File Transfer",
    "Unknown",
]

FEATURE_NAMES = [
    "packets",
    "bytes_total",
    "bytes_up",
    "bytes_down",
    "duration",
    "avg_pkt_size",
    "bytes_per_sec",
    "up_down_ratio",
    "burstiness",
    "protocol_code",
    "dst_port",
    "pkt_rate",
]


def features_from_flow(flow: Flow) -> Dict[str, float]:
    return flow.feature_vector()


def features_to_vector(feats: Dict[str, float]) -> np.ndarray:
    return np.array([feats.get(n, 0.0) for n in FEATURE_NAMES], dtype=float)


def heuristic_classify(flow: Flow) -> Tuple[str, float, Optional[str]]:
    service = flow.possible_service()
    cat = flow.possible_category()
    bps = flow.bytes_per_sec
    ratio = flow.up_down_ratio
    avg = flow.avg_pkt_size
    down = flow.bytes_down
    up = flow.bytes_up
    duration = flow.duration
    pkt_rate = flow.packets / max(duration, 1e-6)
    ports = {flow.src_port, flow.dst_port}
    dest_blob = " ".join(flow.domains | flow.sni_hosts).lower()

    matched = match_service(dest_blob)
    if matched:
        app, category = matched
        return category, 0.85, app

    if service and cat:
        return cat, 0.8, service

    if down > 500_000 and ratio < 0.25 and avg > 800 and duration > 3:
        conf = min(0.55 + min(down / 5_000_000, 0.25), 0.8)
        return "Video Streaming", conf, service

    if (down > 2_000_000 or up > 2_000_000) and duration > 2:
        return "File Transfer", 0.6, service

    if flow.protocol in ("UDP", "QUIC") and 20 < pkt_rate < 400 and avg < 600 and duration > 5:
        if 0.3 < ratio < 3.0:
            return "Gaming", 0.55, service

    # Low-volume idle-ish traffic — do not force Messaging
    if flow.bytes_total < 80_000 and flow.packets < 120:
        if flow.protocol in ("TCP", "QUIC") and (80 in ports or 443 in ports):
            return "Web Browsing", 0.35, service
        return "Unknown", 0.25, service

    if avg < 400 and bps < 50_000 and flow.packets < 80:
        return "Messaging", 0.4, service

    if flow.protocol in ("TCP", "QUIC") and (80 in ports or 443 in ports):
        if down > 20_000:
            return "Web Browsing", 0.5, service
        return "Web Browsing", 0.4, service

    if flow.packets < 5:
        return "Unknown", 0.2, service

    return "Unknown", 0.3, service


class TrafficClassifier:
    def __init__(self, model_path: Optional[Path] = None) -> None:
        self.model_path = Path(model_path or settings.ml_model_path)
        self.model = None
        self.mode = "heuristic"
        self._load()

    def _load(self) -> None:
        if self.model_path.exists():
            try:
                bundle = joblib.load(self.model_path)
                self.model = bundle.get("model")
                self.mode = "ml+heuristic"
                logger.info("Loaded ML model from %s", self.model_path)
            except Exception as exc:
                logger.warning("Failed to load model (%s); using heuristics", exc)
                self.model = None
                self.mode = "heuristic"
        else:
            logger.info(
                "No trained model at %s — using heuristic classifier.",
                self.model_path,
            )

    def classify_flow(self, flow: Flow) -> Dict[str, Any]:
        feats = features_from_flow(flow)
        h_label, h_conf, h_svc = heuristic_classify(flow)
        service = h_svc or flow.possible_service()

        # Metadata / heuristic wins when service fingerprints exist
        if service and service != "DNS" and h_conf >= 0.75:
            return {
                "classification": h_label,
                "confidence": round(h_conf, 3),
                "possible_service": service,
                "mode": "metadata",
                "note": "inference — DNS/SNI fingerprint (not exact app proof)",
                "features": feats,
            }

        # Tiny flows: never trust high ML confidence
        if flow.bytes_total < 100_000 or flow.packets < 40:
            return {
                "classification": h_label,
                "confidence": round(min(h_conf, 0.55), 3),
                "possible_service": service,
                "mode": "heuristic",
                "note": "inference — low traffic volume; ML suppressed",
                "features": feats,
            }

        if self.model is not None:
            try:
                vec = features_to_vector(feats).reshape(1, -1)
                if hasattr(self.model, "predict_proba"):
                    proba = self.model.predict_proba(vec)[0]
                    classes = list(self.model.classes_)
                    idx = int(np.argmax(proba))
                    label = str(classes[idx])
                    conf = float(proba[idx]) * 0.85  # dampen overconfidence
                else:
                    label = str(self.model.predict(vec)[0])
                    conf = 0.55
                # If heuristic strongly disagrees and has metadata, prefer heuristic
                if h_conf >= 0.7 and h_label != label:
                    label, conf = h_label, h_conf
                return {
                    "classification": label,
                    "confidence": round(min(conf, 0.9), 3),
                    "possible_service": service,
                    "mode": "ml+heuristic",
                    "note": "inference — not exact application identification",
                    "features": feats,
                }
            except Exception as exc:
                logger.debug("ML classify failed: %s", exc)

        return {
            "classification": h_label,
            "confidence": round(h_conf, 3),
            "possible_service": service,
            "mode": "heuristic",
            "note": "inference — not exact application identification",
            "features": feats,
        }

    def classify_device_flows(
        self, flows: List[Flow], device_hint: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        if not flows:
            primary = None
            category = "Unknown"
            if device_hint and device_hint.get("likely_apps"):
                top = device_hint["likely_apps"][0]
                primary = top.get("app")
                category = top.get("category", "Unknown")
            return {
                "classification": category,
                "confidence": 0.3 if primary else 0.0,
                "possible_service": primary,
                "mode": self.mode,
                "note": "inference — no active flows" + (f"; last app hint: {primary}" if primary else ""),
            }

        # Prefer app fingerprint from device aggregate if strong
        if device_hint and device_hint.get("likely_apps"):
            top = device_hint["likely_apps"][0]
            if top.get("active_now") and top.get("confidence", 0) >= 0.45:
                return {
                    "classification": top.get("category", "Unknown"),
                    "confidence": round(float(top["confidence"]), 3),
                    "possible_service": top.get("app"),
                    "mode": "metadata",
                    "note": (
                        "inference — likely open app from DNS/SNI + live traffic share; "
                        "HTTPS/QUIC content not read"
                    ),
                }

        weighted: Dict[str, float] = {l: 0.0 for l in LABELS}
        services: Dict[str, float] = {}
        total_bytes = sum(f.bytes_total for f in flows)
        last_mode = self.mode

        for f in flows:
            result = self.classify_flow(f)
            last_mode = result["mode"]
            w = max(f.bytes_total, 1)
            label = result["classification"]
            if label not in weighted:
                weighted[label] = 0.0
            weighted[label] += w * result["confidence"]
            if result.get("possible_service"):
                services[result["possible_service"]] = (
                    services.get(result["possible_service"], 0) + w
                )

        best_label = max(weighted, key=weighted.get)
        conf = weighted[best_label] / max(sum(weighted.values()), 1e-6)
        if total_bytes < 150_000:
            conf = min(conf, 0.55)

        best_service = max(services, key=services.get) if services else None
        if device_hint and device_hint.get("primary_app") and not best_service:
            best_service = device_hint["primary_app"]

        return {
            "classification": best_label,
            "confidence": round(float(conf), 3),
            "possible_service": best_service,
            "mode": last_mode,
            "note": "inference — based on observable metadata and traffic patterns only",
        }


def export_feature_schema(path: Optional[Path] = None) -> Path:
    path = path or (ROOT_DIR / "datasets" / "feature_schema.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    schema = {
        "labels": LABELS,
        "features": FEATURE_NAMES,
        "description": (
            "Each training sample is a flow feature vector labeled with one of LABELS. "
            "Collect via POST /api/training/sample while generating real traffic, "
            "then run python -m backend.ai.train"
        ),
    }
    path.write_text(json.dumps(schema, indent=2), encoding="utf-8")
    return path
