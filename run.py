#!/usr/bin/env python3
"""
AI-Powered Network Traffic Analyzer — entry point.

Usage (from project root, preferably elevated):
  python run.py
  python run.py --host 0.0.0.0 --port 8000
  python run.py --iface "Wi-Fi"
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> None:
    parser = argparse.ArgumentParser(description="Network Traffic Analyzer")
    parser.add_argument("--host", default=None, help="Bind host (default from .env)")
    parser.add_argument("--port", type=int, default=None, help="Bind port")
    parser.add_argument("--iface", default=None, help="Capture interface name")
    parser.add_argument(
        "--subnet",
        default=None,
        help="Local client subnet CIDR (e.g. 192.168.137.0/24)",
    )
    parser.add_argument(
        "--gateway",
        default=None,
        help="Gateway IP (e.g. 192.168.1.1 or 192.168.29.1)",
    )
    parser.add_argument(
        "--no-capture",
        action="store_true",
        help="Disable packet capture (API/UI only)",
    )
    args = parser.parse_args()

    # Apply CLI overrides before settings are heavily used
    if args.host:
        os.environ["HOST"] = args.host
    if args.port:
        os.environ["PORT"] = str(args.port)
    if args.iface:
        os.environ["CAPTURE_INTERFACE"] = args.iface
    if args.subnet:
        os.environ["LOCAL_SUBNET"] = args.subnet
    if args.gateway:
        os.environ["GATEWAY_IP"] = args.gateway
    if args.no_capture:
        os.environ["CAPTURE_ENABLED"] = "false"

    # Ensure dirs exist
    for d in ("data", "logs", "models", "datasets"):
        (ROOT / d).mkdir(parents=True, exist_ok=True)

    # Copy .env.example → .env if missing
    env_path = ROOT / ".env"
    example = ROOT / ".env.example"
    if not env_path.exists() and example.exists():
        env_path.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
        print(f"Created {env_path} from .env.example — edit if needed.")

    import uvicorn
    from backend.core.config import settings

    host = settings.host
    port = settings.port
    print("=" * 60)
    print("  AI Network Traffic Analyzer")
    print(f"  Dashboard: http://127.0.0.1:{port}/")
    print(f"  Subnet:    {settings.local_subnet}")
    print(f"  Interface: {settings.capture_interface or '(auto-detect)'}")
    print(f"  Capture:   {settings.capture_enabled}")
    print("=" * 60)
    print("NOTE: Packet capture usually requires Administrator (Windows) or sudo (Linux).")
    print("      Install Npcap on Windows: https://npcap.com/")
    print()

    uvicorn.run(
        "backend.api.app:app",
        host=host,
        port=port,
        reload=False,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
