"""Unit tests — no live packet capture required."""
from __future__ import annotations

import time

from backend.ai.anomaly import AnomalyDetector
from backend.ai.classifier import TrafficClassifier, heuristic_classify
from backend.network.traffic_engine import Flow, TrafficEngine, make_flow_key


def test_flow_key_bidirectional():
    a = make_flow_key("10.0.0.2", "1.2.3.4", 5000, 443, "TCP")
    b = make_flow_key("1.2.3.4", "10.0.0.2", 443, 5000, "TCP")
    assert a == b


def test_engine_associates_local_client(monkeypatch):
    # Use default 192.168.137.0/24
    eng = TrafficEngine(gateway_ip="192.168.137.1")
    now = time.time()
    # Upload from M2
    eng.ingest(
        src_ip="192.168.137.20",
        dst_ip="8.8.8.8",
        src_port=55555,
        dst_port=443,
        protocol="TCP",
        length=100,
        now=now,
        src_mac="aa:bb:cc:dd:ee:01",
    )
    # Download to M2
    eng.ingest(
        src_ip="8.8.8.8",
        dst_ip="192.168.137.20",
        src_port=443,
        dst_port=55555,
        protocol="TCP",
        length=1400,
        now=now + 0.01,
        domain="googlevideo.com",
    )
    assert "192.168.137.20" in eng.devices
    dev = eng.devices["192.168.137.20"]
    assert dev.packets_sent == 1
    assert dev.packets_recv == 1
    assert dev.bytes_up == 100
    assert dev.bytes_down == 1400
    assert len(eng.flows) == 1
    flow = next(iter(eng.flows.values()))
    assert "googlevideo.com" in flow.domains
    assert flow.possible_service() == "YouTube"


def test_youtube_heuristic():
    flow = Flow(
        flow_key="k",
        src_ip="192.168.137.20",
        dst_ip="1.2.3.4",
        src_port=40000,
        dst_port=443,
        protocol="QUIC",
        device_ip="192.168.137.20",
        direction_init="up",
        first_seen=time.time() - 10,
        last_seen=time.time(),
        packets=500,
        bytes_total=3_000_000,
        bytes_up=100_000,
        bytes_down=2_900_000,
    )
    flow.domains.add("r1---sn-abc.googlevideo.com")
    label, conf, svc = heuristic_classify(flow)
    assert label == "Video Streaming"
    assert svc == "YouTube"
    assert conf >= 0.7


def test_classifier_device_aggregation():
    clf = TrafficClassifier()
    flow = Flow(
        flow_key="k2",
        src_ip="192.168.137.20",
        dst_ip="1.2.3.4",
        src_port=40001,
        dst_port=443,
        protocol="TCP",
        device_ip="192.168.137.20",
        direction_init="up",
        first_seen=time.time() - 20,
        last_seen=time.time(),
        packets=900,
        bytes_total=6_000_000,
        bytes_up=200_000,
        bytes_down=5_800_000,
    )
    flow.sni_hosts.add("www.youtube.com")
    result = clf.classify_device_flows([flow])
    assert result["classification"] == "Video Streaming"
    assert result["possible_service"] == "YouTube"
    assert "inference" in result["note"].lower() or result.get("note")


def test_anomaly_bandwidth_spike():
    det = AnomalyDetector()
    det.cooldown_sec = 0
    # Build history of low bandwidth
    for _ in range(12):
        det.evaluate_device("192.168.137.20", mbps_up=0.1, mbps_down=0.2, active_flows=2)
    events = det.evaluate_device(
        "192.168.137.20", mbps_up=1.0, mbps_down=20.0, active_flows=5
    )
    assert any(e.anomaly_type == "bandwidth_spike" for e in events)


def test_snapshot_structure():
    eng = TrafficEngine(gateway_ip="192.168.137.1")
    eng.ingest(
        "192.168.137.30",
        "9.9.9.9",
        12345,
        53,
        "UDP",
        80,
        domain="example.com",
    )
    eng.tick()
    snap = eng.snapshot()
    assert "totals" in snap
    assert "devices" in snap
    assert snap["totals"]["devices"] == 1
