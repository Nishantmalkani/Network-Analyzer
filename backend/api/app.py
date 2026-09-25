"""
FastAPI application: REST + WebSocket dashboard API.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.ai.classifier import FEATURE_NAMES, LABELS
from backend.api.service import analyzer
from backend.core.config import ROOT_DIR, settings
from backend.core.logging_setup import logger
from backend.database.db import db
from backend.network.discovery import list_interfaces

FRONTEND_DIR = ROOT_DIR / "frontend"


app = FastAPI(
    title="AI Network Traffic Analyzer",
    description=(
        "Real-time LAN traffic analyzer for a controlled test network "
        "(M1 gateway/hotspot, M2/M3 clients). Does not decrypt HTTPS/QUIC."
    ),
    version="1.0.0",
)


class TrainSampleIn(BaseModel):
    label: str = Field(..., description=f"One of {LABELS}")
    device_ip: Optional[str] = None
    flow_key: Optional[str] = None
    notes: str = ""


class ConfigOut(BaseModel):
    host: str
    port: int
    capture_interface: Optional[str]
    local_subnet: str
    gateway_ip: Optional[str]
    update_interval_sec: float
    capture_enabled: bool
    model_path: str


@app.on_event("startup")
async def on_startup() -> None:
    import asyncio

    analyzer.attach_loop(asyncio.get_running_loop())
    analyzer.start()
    logger.info(
        "API startup complete — dashboard at http://%s:%s/",
        settings.host,
        settings.port,
    )


@app.on_event("shutdown")
async def on_shutdown() -> None:
    analyzer.stop()


@app.get("/api/health")
async def health() -> Dict[str, Any]:
    return {
        "ok": True,
        "status": analyzer.status,
        "capture_enabled": settings.capture_enabled,
    }


@app.get("/api/config", response_model=ConfigOut)
async def get_config() -> ConfigOut:
    return ConfigOut(
        host=settings.host,
        port=settings.port,
        capture_interface=analyzer.iface or settings.capture_interface,
        local_subnet=settings.local_subnet,
        gateway_ip=analyzer.gateway_ip or settings.gateway_ip,
        update_interval_sec=settings.update_interval_sec,
        capture_enabled=settings.capture_enabled,
        model_path=str(settings.ml_model_path),
    )


@app.get("/api/interfaces")
async def interfaces() -> List[Dict[str, Any]]:
    return list_interfaces()


@app.get("/api/snapshot")
async def snapshot() -> Dict[str, Any]:
    return analyzer.build_dashboard_payload()


@app.get("/api/devices")
async def devices() -> List[Dict[str, Any]]:
    payload = analyzer.build_dashboard_payload()
    return payload["devices"]


@app.get("/api/devices/{device_ip}")
async def device_detail(device_ip: str) -> Dict[str, Any]:
    detail = analyzer.build_device_detail(device_ip)
    if not detail:
        raise HTTPException(404, f"Device {device_ip} not found / not seen yet")
    return detail


@app.get("/api/flows")
async def flows(device_ip: Optional[str] = None) -> List[Dict[str, Any]]:
    fl = analyzer.engine.active_flows_for(device_ip)
    out = []
    for f in fl:
        d = f.to_dict()
        cls = getattr(f, "_classification", None)
        if cls:
            d.update(
                {
                    "classification": cls.get("classification"),
                    "confidence": cls.get("confidence"),
                    "possible_service": cls.get("possible_service")
                    or d.get("possible_service"),
                    "classification_note": cls.get("note"),
                }
            )
        out.append(d)
    return out


@app.get("/api/anomalies")
async def anomalies(limit: int = 50) -> List[Dict[str, Any]]:
    return analyzer.anomaly.list_recent(limit)


@app.get("/api/labels")
async def labels() -> Dict[str, Any]:
    return {"labels": LABELS, "features": FEATURE_NAMES}


@app.post("/api/training/sample")
async def add_training_sample(body: TrainSampleIn) -> Dict[str, Any]:
    if body.label not in LABELS:
        raise HTTPException(400, f"label must be one of {LABELS}")

    features = None
    if body.flow_key and body.flow_key in analyzer.engine.flows:
        features = analyzer.engine.flows[body.flow_key].feature_vector()
    elif body.device_ip:
        flow_list = analyzer.engine.active_flows_for(body.device_ip)
        if not flow_list:
            raise HTTPException(404, "No active flows for device")
        flow_list.sort(key=lambda f: f.bytes_total, reverse=True)
        features = flow_list[0].feature_vector()
    else:
        raise HTTPException(400, "Provide flow_key or device_ip with active traffic")

    db.insert_training_sample(body.label, features, body.notes)
    return {
        "ok": True,
        "label": body.label,
        "features": features,
        "message": "Sample stored. Train with: python -m backend.ai.train",
    }


@app.get("/api/training/samples")
async def list_training_samples() -> List[Dict[str, Any]]:
    return db.get_training_samples()


@app.websocket("/ws/live")
async def ws_live(websocket: WebSocket) -> None:
    await websocket.accept()
    analyzer.register_ws(websocket)
    try:
        await websocket.send_json(analyzer.build_dashboard_payload())
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        analyzer.unregister_ws(websocket)


if FRONTEND_DIR.exists():
    app.mount(
        "/static",
        StaticFiles(directory=str(FRONTEND_DIR / "static")),
        name="static",
    )


@app.get("/")
async def index() -> FileResponse:
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(404, "frontend/index.html missing")
    return FileResponse(index_path)
