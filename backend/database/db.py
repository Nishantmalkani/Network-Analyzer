"""
SQLite persistence for devices, flows, snapshots, and training samples.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from backend.core.config import settings
from backend.core.logging_setup import logger


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path or settings.db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.init_schema()

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self._lock, self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    ip TEXT PRIMARY KEY,
                    mac TEXT,
                    hostname TEXT,
                    first_seen TEXT,
                    last_seen TEXT,
                    is_local INTEGER DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS flow_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    flow_key TEXT,
                    src_ip TEXT,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT,
                    packets INTEGER,
                    bytes INTEGER,
                    duration_sec REAL,
                    classification TEXT,
                    confidence REAL,
                    possible_service TEXT,
                    closed_at TEXT
                );

                CREATE TABLE IF NOT EXISTS traffic_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT,
                    device_ip TEXT,
                    packets_sent INTEGER,
                    packets_recv INTEGER,
                    bytes_up INTEGER,
                    bytes_down INTEGER,
                    mbps_up REAL,
                    mbps_down REAL,
                    pps REAL,
                    classification TEXT,
                    confidence REAL
                );

                CREATE TABLE IF NOT EXISTS training_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT,
                    label TEXT,
                    features_json TEXT,
                    notes TEXT
                );

                CREATE TABLE IF NOT EXISTS anomalies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT,
                    device_ip TEXT,
                    anomaly_type TEXT,
                    severity TEXT,
                    message TEXT,
                    metrics_json TEXT
                );
                """
            )
        logger.info("Database initialized at %s", self.path)

    def upsert_device(
        self,
        ip: str,
        mac: Optional[str] = None,
        hostname: Optional[str] = None,
    ) -> None:
        now = _utc_now()
        with self._lock, self.connect() as conn:
            row = conn.execute("SELECT ip FROM devices WHERE ip = ?", (ip,)).fetchone()
            if row:
                conn.execute(
                    """
                    UPDATE devices SET
                        mac = COALESCE(?, mac),
                        hostname = COALESCE(?, hostname),
                        last_seen = ?
                    WHERE ip = ?
                    """,
                    (mac, hostname, now, ip),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO devices (ip, mac, hostname, first_seen, last_seen, is_local)
                    VALUES (?, ?, ?, ?, ?, 1)
                    """,
                    (ip, mac, hostname, now, now),
                )

    def list_devices(self) -> List[Dict[str, Any]]:
        with self._lock, self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM devices ORDER BY last_seen DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def insert_snapshot(self, device_ip: str, stats: Dict[str, Any]) -> None:
        with self._lock, self.connect() as conn:
            conn.execute(
                """
                INSERT INTO traffic_snapshots (
                    ts, device_ip, packets_sent, packets_recv, bytes_up, bytes_down,
                    mbps_up, mbps_down, pps, classification, confidence
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _utc_now(),
                    device_ip,
                    stats.get("packets_sent", 0),
                    stats.get("packets_recv", 0),
                    stats.get("bytes_up", 0),
                    stats.get("bytes_down", 0),
                    stats.get("mbps_up", 0.0),
                    stats.get("mbps_down", 0.0),
                    stats.get("pps", 0.0),
                    stats.get("classification"),
                    stats.get("confidence"),
                ),
            )

    def insert_flow_history(self, flow: Dict[str, Any]) -> None:
        with self._lock, self.connect() as conn:
            conn.execute(
                """
                INSERT INTO flow_history (
                    flow_key, src_ip, dst_ip, src_port, dst_port, protocol,
                    packets, bytes, duration_sec, classification, confidence,
                    possible_service, closed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    flow.get("flow_key"),
                    flow.get("src_ip"),
                    flow.get("dst_ip"),
                    flow.get("src_port"),
                    flow.get("dst_port"),
                    flow.get("protocol"),
                    flow.get("packets", 0),
                    flow.get("bytes", 0),
                    flow.get("duration_sec", 0.0),
                    flow.get("classification"),
                    flow.get("confidence"),
                    flow.get("possible_service"),
                    _utc_now(),
                ),
            )

    def insert_training_sample(
        self, label: str, features: Dict[str, Any], notes: str = ""
    ) -> None:
        with self._lock, self.connect() as conn:
            conn.execute(
                """
                INSERT INTO training_samples (ts, label, features_json, notes)
                VALUES (?, ?, ?, ?)
                """,
                (_utc_now(), label, json.dumps(features), notes),
            )

    def get_training_samples(self) -> List[Dict[str, Any]]:
        with self._lock, self.connect() as conn:
            rows = conn.execute(
                "SELECT id, ts, label, features_json, notes FROM training_samples"
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["features"] = json.loads(d.pop("features_json"))
                out.append(d)
            return out

    def insert_anomaly(
        self,
        device_ip: str,
        anomaly_type: str,
        severity: str,
        message: str,
        metrics: Optional[Dict[str, Any]] = None,
    ) -> None:
        with self._lock, self.connect() as conn:
            conn.execute(
                """
                INSERT INTO anomalies (ts, device_ip, anomaly_type, severity, message, metrics_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    _utc_now(),
                    device_ip,
                    anomaly_type,
                    severity,
                    message,
                    json.dumps(metrics or {}),
                ),
            )

    def recent_anomalies(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM anomalies ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["metrics"] = json.loads(d.pop("metrics_json") or "{}")
                out.append(d)
            return out

    def prune_snapshots(self, keep: int = 5000) -> None:
        with self._lock, self.connect() as conn:
            conn.execute(
                """
                DELETE FROM traffic_snapshots WHERE id NOT IN (
                    SELECT id FROM traffic_snapshots ORDER BY id DESC LIMIT ?
                )
                """,
                (keep,),
            )


db = Database()
