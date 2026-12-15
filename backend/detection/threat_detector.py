"""
LogLens — Threat Detection Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Loads attack signatures from ``signatures.json`` and scans every parsed
log entry for matches.  Also performs behavioural detection (brute-force
login attempts) by tracking 401 responses per source IP.
"""

import json
import os
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

from geoip.lookup import lookup_ip

# ---------------------------------------------------------------------------
# Signature loading
# ---------------------------------------------------------------------------

_SIGNATURES_PATH = os.path.join(os.path.dirname(__file__), "signatures.json")


def _load_signatures() -> list[dict]:
    """Load and compile signature patterns from the JSON file."""
    with open(_SIGNATURES_PATH, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    sigs = []
    for sig in data["signatures"]:
        try:
            compiled = re.compile(sig["pattern"], re.IGNORECASE)
        except re.error:
            # Skip malformed patterns so the rest of the engine still works
            continue
        sigs.append({**sig, "_compiled": compiled})
    return sigs


_SIGNATURES: list[dict] = _load_signatures()

# ---------------------------------------------------------------------------
# Brute-force tracking
# ---------------------------------------------------------------------------

_BRUTE_THRESHOLD = 10         # number of 401s
_BRUTE_WINDOW = timedelta(minutes=5)  # within this window


def _detect_brute_force(entries: list[dict]) -> list[dict]:
    """Identify brute-force login attempts.

    An IP is flagged when it generates more than ``_BRUTE_THRESHOLD``
    HTTP 401 responses within a sliding window of ``_BRUTE_WINDOW``.
    """
    # Collect 401s grouped by IP
    per_ip: dict[str, list[dict]] = defaultdict(list)
    for entry in entries:
        if entry["status_code"] == 401:
            per_ip[entry["ip"]].append(entry)

    threats: list[dict] = []
    for ip, failed_entries in per_ip.items():
        # Sort by timestamp (ISO strings sort lexicographically)
        failed_entries.sort(key=lambda e: e["timestamp"])

        # Sliding-window check
        window_start = 0
        for window_end in range(len(failed_entries)):
            end_ts = _safe_parse_ts(failed_entries[window_end]["timestamp"])
            if end_ts is None:
                continue

            # Advance the window start
            while window_start < window_end:
                start_ts = _safe_parse_ts(failed_entries[window_start]["timestamp"])
                if start_ts and (end_ts - start_ts) > _BRUTE_WINDOW:
                    window_start += 1
                else:
                    break

            count_in_window = window_end - window_start + 1
            if count_in_window >= _BRUTE_THRESHOLD:
                # Flag all entries in the current window
                for idx in range(window_start, window_end + 1):
                    entry = failed_entries[idx]
                    geo = lookup_ip(entry["ip"])
                    threats.append({
                        **entry,
                        "type": "brute_force",
                        "severity": "high",
                        "matched_pattern": f"{count_in_window}x 401 from {ip} in 5 min",
                        "signature_id": "bf_001",
                        "country": geo.get("country", "Unknown"),
                        "city": geo.get("city", "Unknown"),
                        "latitude": geo.get("latitude", 0),
                        "longitude": geo.get("longitude", 0),
                    })
                break  # Already flagged this IP

    return threats


def _safe_parse_ts(ts_str: str):
    """Try parsing an ISO timestamp; return ``None`` on failure."""
    try:
        return datetime.fromisoformat(ts_str)
    except (ValueError, TypeError):
        return None

# ---------------------------------------------------------------------------
# Signature-based detection
# ---------------------------------------------------------------------------


def detect_entry(entry: dict) -> dict | None:
    """Check a single parsed log entry against all compiled regex signatures."""
    for sig in _SIGNATURES:
        field_value = entry.get(sig["field"], "")
        match = sig["_compiled"].search(field_value)
        if not match and "%" in field_value:
            match = sig["_compiled"].search(unquote_plus(field_value))
        if match:
            geo = lookup_ip(entry["ip"])
            return {
                "line_number": entry["line_number"],
                "ip": entry["ip"],
                "timestamp": entry["timestamp"],
                "method": entry["method"],
                "path": entry["path"],
                "status_code": entry["status_code"],
                "user_agent": entry["user_agent"],
                "type": sig["type"],
                "severity": sig["severity"],
                "matched_pattern": match.group(0),
                "signature_id": sig["id"],
                "country": geo.get("country", "Unknown"),
                "city": geo.get("city", "Unknown"),
                "latitude": geo.get("latitude", 0),
                "longitude": geo.get("longitude", 0),
            }
    return None


class BruteForceTracker:
    """Streaming sliding-window detector for high-frequency 401 responses."""

    def __init__(self, threshold: int = _BRUTE_THRESHOLD, window: timedelta = _BRUTE_WINDOW):
        self._threshold = threshold
        self._window = window
        self._windows: dict[str, deque] = defaultdict(deque)
        self._flagged_ips: set[str] = set()

    def process(self, entry: dict) -> list[dict]:
        """Track a 401 entry; return newly flagged threat dicts when threshold is met."""
        if entry["status_code"] != 401:
            return []

        ip = entry["ip"]
        if ip in self._flagged_ips:
            return []

        ts = _safe_parse_ts(entry["timestamp"])
        if ts is None:
            return []

        dq = self._windows[ip]
        dq.append((ts, entry))

        # Evict entries outside the sliding time window
        while dq and (ts - dq[0][0]) > self._window:
            dq.popleft()

        if len(dq) >= self._threshold:
            self._flagged_ips.add(ip)
            geo = lookup_ip(ip)
            count = len(dq)
            flagged = []
            for _ts, item in dq:
                flagged.append({
                    "line_number": item["line_number"],
                    "ip": item["ip"],
                    "timestamp": item["timestamp"],
                    "method": item["method"],
                    "path": item["path"],
                    "status_code": item["status_code"],
                    "user_agent": item["user_agent"],
                    "type": "brute_force",
                    "severity": "high",
                    "matched_pattern": f"{count}x 401 from {ip} in 5 min",
                    "signature_id": "bf_001",
                    "country": geo.get("country", "Unknown"),
                    "city": geo.get("city", "Unknown"),
                    "latitude": geo.get("latitude", 0),
                    "longitude": geo.get("longitude", 0),
                })
            dq.clear()
            return flagged
        return []


def detect_threats(entries: list[dict], progress_callback=None) -> list[dict]:
    """Run all detection rules across the given parsed log entries.

    Parameters
    ----------
    entries : list[dict]
        List of dicts produced by ``log_parser.stream_parse``.
    progress_callback : callable, optional
        Called with ``(processed, total)`` for progress reporting.

    Returns
    -------
    list[dict]
        Threat objects enriched with type, severity, geo, etc.
    """
    threats: list[dict] = []
    seen_brute: set[tuple] = set()  # deduplicate brute-force entries later
    total = len(entries)

    for idx, entry in enumerate(entries):
        # Check each signature against the appropriate field (raw and URL-decoded)
        for sig in _SIGNATURES:
            field_value = entry.get(sig["field"], "")
            match = sig["_compiled"].search(field_value)
            if not match and "%" in field_value:
                match = sig["_compiled"].search(unquote_plus(field_value))
            if match:
                geo = lookup_ip(entry["ip"])
                threats.append({
                    **entry,
                    "type": sig["type"],
                    "severity": sig["severity"],
                    "matched_pattern": match.group(0),
                    "signature_id": sig["id"],
                    "country": geo.get("country", "Unknown"),
                    "city": geo.get("city", "Unknown"),
                    "latitude": geo.get("latitude", 0),
                    "longitude": geo.get("longitude", 0),
                })
                break  # One match per entry is sufficient

        if progress_callback and idx % 200 == 0:
            progress_callback(idx, total)

    # Behavioural: brute-force detection
    bf_threats = _detect_brute_force(entries)

    # Deduplicate: don't double-flag lines already caught by signature rules
    flagged_lines = {t["line_number"] for t in threats}
    for t in bf_threats:
        if t["line_number"] not in flagged_lines:
            threats.append(t)

    # Sort by line number for a stable, predictable order
    threats.sort(key=lambda t: t["line_number"])

    if progress_callback:
        progress_callback(total, total)

    return threats
