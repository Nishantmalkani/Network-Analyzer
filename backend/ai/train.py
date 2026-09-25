"""
Train a RandomForest traffic classifier from labeled SQLite samples
and/or CSV files in datasets/.

Usage:
  python -m backend.ai.train
  python -m backend.ai.train --csv datasets/demo_flows.csv
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import List, Tuple

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

from backend.ai.classifier import FEATURE_NAMES, LABELS, export_feature_schema
from backend.core.config import ROOT_DIR, settings
from backend.core.logging_setup import logger
from backend.database.db import db


def _load_db_samples() -> Tuple[List[List[float]], List[str]]:
    X, y = [], []
    for sample in db.get_training_samples():
        feats = sample["features"]
        label = sample["label"]
        if label not in LABELS:
            continue
        X.append([float(feats.get(n, 0.0)) for n in FEATURE_NAMES])
        y.append(label)
    return X, y


def _load_csv(path: Path) -> Tuple[List[List[float]], List[str]]:
    import pandas as pd

    X, y = [], []
    df = pd.read_csv(path)
    if "label" not in df.columns:
        return X, y
    for _, row in df.iterrows():
        label = str(row["label"]).strip()
        if label not in LABELS:
            continue
        X.append([float(row.get(n, 0) or 0) for n in FEATURE_NAMES])
        y.append(label)
    return X, y


def _write_demo_csv(path: Path) -> None:
    """
    Write a small synthetic FEATURE template CSV for pipeline testing.
    These rows are clearly marked demo features for training pipeline only —
    live capture still never uses fake predictions from hard-coded dashboard values.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    # Minimal seed so sklearn can fit if user has no real samples yet
    rows = [
        # Video-like
        {
            "label": "Video Streaming",
            "packets": 800,
            "bytes_total": 5_000_000,
            "bytes_up": 200_000,
            "bytes_down": 4_800_000,
            "duration": 30,
            "avg_pkt_size": 1200,
            "bytes_per_sec": 166666,
            "up_down_ratio": 0.04,
            "burstiness": 0.8,
            "protocol_code": 3,
            "dst_port": 443,
            "pkt_rate": 26,
        },
        {
            "label": "Video Streaming",
            "packets": 1200,
            "bytes_total": 8_000_000,
            "bytes_up": 300_000,
            "bytes_down": 7_700_000,
            "duration": 45,
            "avg_pkt_size": 1300,
            "bytes_per_sec": 177777,
            "up_down_ratio": 0.04,
            "burstiness": 0.7,
            "protocol_code": 1,
            "dst_port": 443,
            "pkt_rate": 26,
        },
        # Web
        {
            "label": "Web Browsing",
            "packets": 120,
            "bytes_total": 400_000,
            "bytes_up": 80_000,
            "bytes_down": 320_000,
            "duration": 15,
            "avg_pkt_size": 700,
            "bytes_per_sec": 26666,
            "up_down_ratio": 0.25,
            "burstiness": 1.5,
            "protocol_code": 1,
            "dst_port": 443,
            "pkt_rate": 8,
        },
        {
            "label": "Web Browsing",
            "packets": 90,
            "bytes_total": 250_000,
            "bytes_up": 60_000,
            "bytes_down": 190_000,
            "duration": 12,
            "avg_pkt_size": 650,
            "bytes_per_sec": 20833,
            "up_down_ratio": 0.3,
            "burstiness": 1.2,
            "protocol_code": 1,
            "dst_port": 443,
            "pkt_rate": 7.5,
        },
        # Gaming
        {
            "label": "Gaming",
            "packets": 2000,
            "bytes_total": 600_000,
            "bytes_up": 280_000,
            "bytes_down": 320_000,
            "duration": 40,
            "avg_pkt_size": 300,
            "bytes_per_sec": 15000,
            "up_down_ratio": 0.87,
            "burstiness": 0.4,
            "protocol_code": 2,
            "dst_port": 27015,
            "pkt_rate": 50,
        },
        {
            "label": "Gaming",
            "packets": 1800,
            "bytes_total": 550_000,
            "bytes_up": 260_000,
            "bytes_down": 290_000,
            "duration": 35,
            "avg_pkt_size": 280,
            "bytes_per_sec": 15714,
            "up_down_ratio": 0.9,
            "burstiness": 0.35,
            "protocol_code": 2,
            "dst_port": 3074,
            "pkt_rate": 51,
        },
        # Messaging
        {
            "label": "Messaging",
            "packets": 40,
            "bytes_total": 12_000,
            "bytes_up": 5_000,
            "bytes_down": 7_000,
            "duration": 60,
            "avg_pkt_size": 200,
            "bytes_per_sec": 200,
            "up_down_ratio": 0.7,
            "burstiness": 2.0,
            "protocol_code": 1,
            "dst_port": 443,
            "pkt_rate": 0.66,
        },
        {
            "label": "Messaging",
            "packets": 55,
            "bytes_total": 18_000,
            "bytes_up": 8_000,
            "bytes_down": 10_000,
            "duration": 50,
            "avg_pkt_size": 220,
            "bytes_per_sec": 360,
            "up_down_ratio": 0.8,
            "burstiness": 1.8,
            "protocol_code": 1,
            "dst_port": 443,
            "pkt_rate": 1.1,
        },
        # File transfer
        {
            "label": "File Transfer",
            "packets": 3000,
            "bytes_total": 20_000_000,
            "bytes_up": 19_000_000,
            "bytes_down": 1_000_000,
            "duration": 25,
            "avg_pkt_size": 1400,
            "bytes_per_sec": 800000,
            "up_down_ratio": 19,
            "burstiness": 0.3,
            "protocol_code": 1,
            "dst_port": 443,
            "pkt_rate": 120,
        },
        {
            "label": "File Transfer",
            "packets": 2500,
            "bytes_total": 15_000_000,
            "bytes_up": 500_000,
            "bytes_down": 14_500_000,
            "duration": 20,
            "avg_pkt_size": 1350,
            "bytes_per_sec": 750000,
            "up_down_ratio": 0.03,
            "burstiness": 0.25,
            "protocol_code": 1,
            "dst_port": 22,
            "pkt_rate": 125,
        },
        # Unknown
        {
            "label": "Unknown",
            "packets": 10,
            "bytes_total": 5_000,
            "bytes_up": 2_500,
            "bytes_down": 2_500,
            "duration": 5,
            "avg_pkt_size": 500,
            "bytes_per_sec": 1000,
            "up_down_ratio": 1.0,
            "burstiness": 1.0,
            "protocol_code": 0,
            "dst_port": 0,
            "pkt_rate": 2,
        },
        {
            "label": "Unknown",
            "packets": 8,
            "bytes_total": 3_000,
            "bytes_up": 1_500,
            "bytes_down": 1_500,
            "duration": 4,
            "avg_pkt_size": 400,
            "bytes_per_sec": 750,
            "up_down_ratio": 1.0,
            "burstiness": 1.1,
            "protocol_code": 0,
            "dst_port": 0,
            "pkt_rate": 2,
        },
    ]
    # Duplicate with noise to reach enough samples
    fieldnames = ["label"] + FEATURE_NAMES
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for base in rows:
            for i in range(5):
                row = dict(base)
                for k in FEATURE_NAMES:
                    if k == "protocol_code" or k == "dst_port":
                        continue
                    row[k] = float(row[k]) * (1.0 + (i - 2) * 0.03)
                w.writerow(row)
    logger.info("Wrote demo training CSV to %s", path)


def train(csv_path: Path | None = None, use_demo_if_empty: bool = True) -> Path:
    export_feature_schema()
    X, y = _load_db_samples()
    if csv_path and csv_path.exists():
        cx, cy = _load_csv(csv_path)
        X.extend(cx)
        y.extend(cy)

    if len(X) < 12 and use_demo_if_empty:
        demo = ROOT_DIR / "datasets" / "demo_flows.csv"
        if not demo.exists():
            _write_demo_csv(demo)
        cx, cy = _load_csv(demo)
        X.extend(cx)
        y.extend(cy)
        logger.warning(
            "Using demo_flows.csv seed features for model fit. "
            "Replace with real labeled captures for production-quality inference."
        )

    if len(X) < 6:
        raise SystemExit(
            "Not enough training samples. Label real flows via POST /api/training/sample "
            "or provide --csv datasets/your_flows.csv"
        )

    X_arr = np.array(X, dtype=float)
    y_arr = np.array(y)

    # Stratified split when possible
    try:
        X_train, X_test, y_train, y_test = train_test_split(
            X_arr, y_arr, test_size=0.25, random_state=42, stratify=y_arr
        )
    except ValueError:
        X_train, X_test, y_train, y_test = train_test_split(
            X_arr, y_arr, test_size=0.25, random_state=42
        )

    clf = RandomForestClassifier(
        n_estimators=120, max_depth=12, random_state=42, n_jobs=-1
    )
    clf.fit(X_train, y_train)
    preds = clf.predict(X_test)
    report = classification_report(y_test, preds, zero_division=0)
    logger.info("Training report:\n%s", report)

    out = settings.ml_model_path
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": clf, "features": FEATURE_NAMES, "labels": LABELS}, out)

    meta = ROOT_DIR / "models" / "model_meta.json"
    meta.write_text(
        json.dumps(
            {
                "path": str(out),
                "n_samples": len(X),
                "features": FEATURE_NAMES,
                "labels": LABELS,
                "report": report,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    logger.info("Saved model to %s", out)
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Train NTA traffic classifier")
    parser.add_argument("--csv", type=Path, default=None, help="Optional CSV of labeled flows")
    parser.add_argument(
        "--no-demo",
        action="store_true",
        help="Do not fall back to demo_flows.csv",
    )
    args = parser.parse_args()
    train(csv_path=args.csv, use_demo_if_empty=not args.no_demo)


if __name__ == "__main__":
    main()
