# AI-Powered Network Traffic Analyzer

Real-time network traffic analyzer for a **controlled test network**:

| Machine | Role |
|---------|------|
| **M1** | Analyzer + Wi-Fi hotspot / gateway with Internet (mobile data or uplink) |
| **M2 / M3** | Client devices connected to M1’s hotspot |

When M2 plays YouTube, M1 captures **real packets** on the hotspot interface, associates them with M2’s IP/MAC, aggregates flows, computes live stats, runs an AI/heuristic traffic classifier, and streams results to a Chart.js dashboard over WebSockets (~1 s).

> **Privacy:** This prototype does **not** decrypt HTTPS/QUIC, inspect private content, capture credentials, or bypass encryption. Classifications and “Possible Service” labels are **inferences** from observable metadata (DNS names, TLS ClientHello SNI when present) and traffic patterns—not exact application identification.

---

## Features

- Automatic interface detection (configurable override)
- ARP discovery of LAN clients (M2 / M3)
- Real Scapy-based packet capture → flow aggregation
- Per-device: IP, MAC, online/offline, packets ↑↓, bytes ↑↓, Mbps, pps, avg packet size
- Protocol mix: TCP / UDP / QUIC / ICMP
- Observable destinations (DNS / SNI / IP)
- Classification: Video Streaming, Web Browsing, Gaming, Messaging, File Transfer, Unknown + confidence
- “Possible Service: YouTube” when DNS/SNI/pattern support it (**inference**)
- Anomaly flags: bandwidth spikes, abnormal upload, high connection count, possible scanning patterns (never auto-claims malware)
- Training mode to label real flows and train a scikit-learn RandomForest
- SQLite persistence, logging, FastAPI + WebSocket dashboard

---

## Project structure

```
DCN/
├── run.py                 # Start here
├── requirements.txt
├── .env.example
├── backend/
│   ├── api/               # FastAPI + WebSocket
│   ├── capture/           # Scapy sniffer
│   ├── network/           # Interface detection, ARP, flow engine
│   ├── ai/                # Classifier, anomaly, training
│   ├── database/          # SQLite
│   └── core/              # Config + logging
├── frontend/              # HTML/CSS/JS + Chart.js
├── models/                # Trained .joblib models
├── datasets/              # Feature schema + training CSV
├── data/                  # SQLite DB
├── logs/
└── tests/
```

---

## Requirements

- Python 3.10+ (tested with 3.12)
- **Windows:** [Npcap](https://npcap.com/) (check “WinPcap API-compatible mode”), run terminal **as Administrator**
- **Linux:** root or `CAP_NET_RAW` / `CAP_NET_ADMIN` (e.g. `sudo`), and `libpcap`
- Optional: Wireshark/TShark if you later extend to PyShark (this build uses **Scapy**)

---

## Installation

```powershell
cd "c:\Users\namra parikh\Desktop\DCN"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

Optional — train the initial ML model (uses `datasets/demo_flows.csv` seed if you have no labeled samples yet; live dashboard never invents packet counters):

```powershell
python -m backend.ai.train
```

---

## Hotspot / gateway setup (M1)

### Windows mobile hotspot (typical lab)

1. On **M1**, enable **Mobile hotspot** (Settings → Network & Internet → Mobile hotspot).
2. Share Internet from Wi-Fi / Ethernet / cellular.
3. Default client subnet is often **`192.168.137.0/24`** (already the default in `.env.example`).
4. Connect **M2** and **M3** to the hotspot SSID.
5. On M1, list interfaces after install:

   ```powershell
   # After starting once, or:
   python -c "from backend.network.discovery import list_interfaces; import json; print(json.dumps(list_interfaces(), indent=2))"
   ```

6. If auto-detect fails, set in `.env`:

   ```env
   CAPTURE_INTERFACE=Local Area Connection* 12
   LOCAL_SUBNET=192.168.137.0/24
   GATEWAY_IP=192.168.137.1
   ```

   Interface names vary — use the exact name from `/api/interfaces`.

### Linux (hostapd / NetworkManager AP / phone tether)

```env
CAPTURE_INTERFACE=wlan0
LOCAL_SUBNET=192.168.4.0/24
GATEWAY_IP=192.168.4.1
```

Run with:

```bash
sudo python run.py
# or
sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python))
python run.py
```

---

## Start the analyzer (M1)

**Run as Administrator (Windows) or with sudo (Linux):**

```powershell
cd "c:\Users\namra parikh\Desktop\DCN"
.\.venv\Scripts\Activate.ps1
python run.py
```

Useful flags:

```powershell
python run.py --iface "Wi-Fi" --subnet 192.168.137.0/24
python run.py --port 8000
python run.py --no-capture   # UI only (not for the YouTube test)
```

Open the dashboard: **http://127.0.0.1:8000/**

---

## Step-by-step test procedure

1. **Start M1 hotspot** and confirm Internet works on M1.
2. **Start the analyzer** on M1 (`python run.py` elevated). Confirm Capture badge turns green / “Capturing”.
3. **Connect M2 and M3** to M1’s hotspot. Browse briefly on each so ARP/traffic appears.
4. On the dashboard, verify **both devices** show with IP (and MAC when ARP succeeds), status **online**.
5. On **M2**, open **YouTube** and play a video (HD if possible).
6. On M1 dashboard within ~1–2 seconds observe for M2:
   - Rising **packets received** and **download bytes**
   - Higher **Mbps ↓** and **pps**
   - Flows with **TCP/UDP/QUIC**, destinations such as `*googlevideo*` / `*youtube*` when DNS/SNI is visible
   - Classification leaning **Video Streaming** with a confidence score
   - **Possible Service: YouTube** when metadata/pattern supports it (labeled inference)
7. **Stop the video** / close YouTube. Within several seconds, Mbps/pps should drop and activity state should calm (flows idle out after ~30 s).
8. Optional: check **Anomaly Flags** if you generate a large spike (informational only).

API checks:

```powershell
curl http://127.0.0.1:8000/api/health
curl http://127.0.0.1:8000/api/devices
curl http://127.0.0.1:8000/api/snapshot
```

---

## Training / demo mode (ML)

1. While real traffic is flowing, label a sample:

   ```powershell
   curl -X POST http://127.0.0.1:8000/api/training/sample `
     -H "Content-Type: application/json" `
     -d "{\"label\":\"Video Streaming\",\"device_ip\":\"192.168.137.45\",\"notes\":\"youtube test\"}"
   ```

2. Labels allowed: `Video Streaming`, `Web Browsing`, `Gaming`, `Messaging`, `File Transfer`, `Unknown`.

3. Train:

   ```powershell
   python -m backend.ai.train
   ```

4. Restart `python run.py` — status shows `classifier_mode: ml` when `models/traffic_classifier.joblib` loads.

Feature schema: `datasets/feature_schema.json`.  
If no real labels exist, `train` can seed from `datasets/demo_flows.csv` so the pipeline is testable; **live packet stats are never faked**.

---

## Windows / Npcap notes

1. Install Npcap from https://npcap.com/
2. Prefer **WinPcap API-compatible mode**
3. Run PowerShell/Terminal **as Administrator**
4. If capture fails, open http://127.0.0.1:8000/api/interfaces and set `CAPTURE_INTERFACE` exactly
5. Corporate VPN adapters can steal traffic — disconnect VPN for the lab test if needed

---

## Linux permissions

```bash
sudo python run.py
# or grant capabilities to the venv python, then run without full root
```

---

## API overview

| Endpoint | Description |
|----------|-------------|
| `GET /` | Dashboard |
| `GET /api/health` | Status / capture errors |
| `GET /api/config` | Runtime config |
| `GET /api/interfaces` | Detected NICs |
| `GET /api/snapshot` | Full JSON snapshot |
| `GET /api/devices` | Per-device stats |
| `GET /api/flows` | Active flows |
| `GET /api/anomalies` | Recent flags |
| `WS /ws/live` | ~1 Hz live push |
| `POST /api/training/sample` | Label current flow features |

---

## Tests

```powershell
pytest -q
```

Unit tests cover flow aggregation, heuristics, and anomaly logic without requiring Npcap.

---

## Limitations (by design)

- Encrypted payloads are opaque; service names are best-effort inferences
- QUIC is detected heuristically (e.g. UDP/443), not fully parsed
- Accurate analysis requires M1 to be on-path (hotspot/gateway) for M2/M3 traffic
- Promiscuous/monitor mode on pure Wi-Fi STA interfaces without hotspot may not see other clients’ traffic
