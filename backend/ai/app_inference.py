"""
Best-effort app / service inference from observable metadata only.

Uses DNS names, TLS SNI, and traffic volume — NEVER decrypts HTTPS/QUIC payloads.
Results are always labeled as inference, not exact app identification.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

# (needle_substring_lower, app_name, default_category)
SERVICE_SIGNATURES: List[Tuple[str, str, str]] = [
    # Video / streaming
    ("googlevideo", "YouTube", "Video Streaming"),
    ("youtube", "YouTube", "Video Streaming"),
    ("ytimg", "YouTube", "Video Streaming"),
    ("yt.be", "YouTube", "Video Streaming"),
    ("ggpht", "YouTube", "Video Streaming"),
    ("netflix", "Netflix", "Video Streaming"),
    ("nflx", "Netflix", "Video Streaming"),
    ("nflximg", "Netflix", "Video Streaming"),
    ("primevideo", "Amazon Prime Video", "Video Streaming"),
    ("aiv-cdn", "Amazon Prime Video", "Video Streaming"),
    ("hotstar", "Disney+ Hotstar", "Video Streaming"),
    ("disney", "Disney+", "Video Streaming"),
    ("hulu", "Hulu", "Video Streaming"),
    ("twitch", "Twitch", "Video Streaming"),
    ("tiktok", "TikTok", "Video Streaming"),
    ("musical.ly", "TikTok", "Video Streaming"),
    ("byteoversea", "TikTok", "Video Streaming"),
    ("instagram", "Instagram", "Video Streaming"),
    ("cdninstagram", "Instagram", "Video Streaming"),
    ("spotify", "Spotify", "Video Streaming"),
    ("scdn.co", "Spotify", "Video Streaming"),
    ("deezer", "Deezer", "Video Streaming"),
    # Messaging / social
    ("whatsapp", "WhatsApp", "Messaging"),
    ("wa.me", "WhatsApp", "Messaging"),
    ("telegram", "Telegram", "Messaging"),
    ("t.me", "Telegram", "Messaging"),
    ("discord", "Discord", "Messaging"),
    ("discordapp", "Discord", "Messaging"),
    ("signal.org", "Signal", "Messaging"),
    ("facebook", "Facebook", "Messaging"),
    ("fbcdn", "Facebook", "Messaging"),
    ("messenger", "Facebook Messenger", "Messaging"),
    ("snapchat", "Snapchat", "Messaging"),
    ("sc-cdn", "Snapchat", "Messaging"),
    ("twitter", "X / Twitter", "Messaging"),
    ("twimg", "X / Twitter", "Messaging"),
    ("x.com", "X / Twitter", "Messaging"),
    ("linkedin", "LinkedIn", "Messaging"),
    ("slack", "Slack", "Messaging"),
    ("teams.microsoft", "Microsoft Teams", "Messaging"),
    ("skype", "Skype", "Messaging"),
    # Gaming
    ("steam", "Steam", "Gaming"),
    ("steampowered", "Steam", "Gaming"),
    ("steamcontent", "Steam", "Gaming"),
    ("epicgames", "Epic Games", "Gaming"),
    ("riotgames", "Riot Games", "Gaming"),
    ("xboxlive", "Xbox Live", "Gaming"),
    ("playstation", "PlayStation", "Gaming"),
    ("ea.com", "EA", "Gaming"),
    ("battle.net", "Battle.net", "Gaming"),
    ("blizzard", "Battle.net", "Gaming"),
    # Cloud / file / productivity
    ("drive.google", "Google Drive", "File Transfer"),
    ("docs.google", "Google Docs", "Web Browsing"),
    ("googleapis", "Google Services", "Web Browsing"),
    ("gstatic", "Google Services", "Web Browsing"),
    ("google.com", "Google", "Web Browsing"),
    ("dropbox", "Dropbox", "File Transfer"),
    ("onedrive", "OneDrive", "File Transfer"),
    ("sharepoint", "SharePoint", "File Transfer"),
    ("icloud", "iCloud", "File Transfer"),
    ("mega.nz", "MEGA", "File Transfer"),
    ("mediafire", "MediaFire", "File Transfer"),
    # Meet / calls
    ("zoom.us", "Zoom", "Messaging"),
    ("zoomcdn", "Zoom", "Messaging"),
    ("meet.google", "Google Meet", "Messaging"),
    ("webex", "Webex", "Messaging"),
    # Dev / other
    ("github", "GitHub", "Web Browsing"),
    ("gitlab", "GitLab", "Web Browsing"),
    ("cloudflare", "Cloudflare", "Web Browsing"),
    ("amazon", "Amazon", "Web Browsing"),
    ("aws", "AWS", "Web Browsing"),
    ("microsoft", "Microsoft", "Web Browsing"),
    ("office", "Microsoft 365", "Web Browsing"),
    ("apple.com", "Apple", "Web Browsing"),
    ("windowsupdate", "Windows Update", "File Transfer"),
    ("play.google", "Google Play", "File Transfer"),
    ("app-measurement", "Google Analytics / Apps", "Web Browsing"),
    ("doubleclick", "Ads / Tracking", "Web Browsing"),
    ("googlesyndication", "Ads / Tracking", "Web Browsing"),
]


def match_service(name: str) -> Optional[Tuple[str, str]]:
    """Return (app_name, category) if domain/SNI matches a known signature."""
    if not name:
        return None
    low = name.lower().rstrip(".")
    for needle, app, cat in SERVICE_SIGNATURES:
        if needle in low:
            return app, cat
    return None


def activity_state(mbps_down: float, mbps_up: float, pps: float, last_seen_ago: float) -> str:
    if last_seen_ago > 10:
        return "Idle"
    total = mbps_down + mbps_up
    if mbps_down >= 1.5 or total >= 2.0:
        return "Heavy download (possible streaming)"
    if mbps_up >= 1.0 and mbps_up > mbps_down * 2:
        return "Heavy upload (possible file transfer)"
    if total >= 0.15 or pps >= 20:
        return "Active"
    if total >= 0.02 or pps >= 3:
        return "Light activity"
    return "Mostly idle"


def rank_likely_apps(
    app_bytes: Dict[str, float],
    app_meta: Dict[str, Dict[str, Any]],
    now: Optional[float] = None,
    window_sec: float = 45.0,
) -> List[Dict[str, Any]]:
    """
    Rank inferred apps by recent traffic weight.
    app_meta[app] = {category, evidence: set/list, last_seen, recent_bytes}
    """
    now = now or time.time()
    ranked = []
    total = sum(app_bytes.values()) or 1.0
    for app, nbytes in sorted(app_bytes.items(), key=lambda x: x[1], reverse=True):
        meta = app_meta.get(app, {})
        last = float(meta.get("last_seen", now))
        age = now - last
        if age > window_sec * 3 and nbytes < 5000:
            continue
        share = nbytes / total
        # Freshness boost
        freshness = 1.0 if age < 15 else (0.7 if age < 45 else 0.4)
        score = min(0.95, share * 0.75 + freshness * 0.2)
        evidence = list(meta.get("evidence", []))[:6]
        ranked.append(
            {
                "app": app,
                "category": meta.get("category", "Unknown"),
                "confidence": round(score, 3),
                "bytes": int(nbytes),
                "last_seen_ago_sec": round(age, 1),
                "active_now": age < 12,
                "evidence": evidence,
                "note": "inference — from DNS/SNI/domains + traffic share; not exact app ID",
            }
        )
    return ranked[:12]
