"""
LogLens — CLF Log Parser with Streaming Support
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Parses Apache Common Log Format (CLF) and Combined Log Format files
line-by-line using generators so that arbitrarily large files never
need to be loaded entirely into memory.
"""

import os
import re
from datetime import datetime

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

# Combined Log Format (with referer + user-agent)
_COMBINED_RE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) \S+" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"'
)

# Simple / Common Log Format (without referer + user-agent)
_SIMPLE_RE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) \S+" (\d{3}) (\d+|-)'
)

# CLF timestamp format: 15/Jan/2026:08:30:00 +0000
_TS_FMT = "%d/%b/%Y:%H:%M:%S %z"


def _parse_timestamp(raw: str) -> str:
    """Parse a CLF timestamp string into an ISO-8601 string.

    If parsing fails the raw string is returned unchanged so downstream
    code can still use it.
    """
    try:
        return datetime.strptime(raw, _TS_FMT).isoformat()
    except ValueError:
        return raw


def parse_line(line: str, line_number: int) -> dict | None:
    """Parse a single log line into a structured dict.

    Returns ``None`` when the line is malformed or empty.
    """
    line = line.strip()
    if not line:
        return None

    # Try combined format first (most common)
    match = _COMBINED_RE.match(line)
    if match:
        ip, ts_raw, method, path, status, size, _referer, ua = match.groups()
        return {
            "ip": ip,
            "timestamp": _parse_timestamp(ts_raw),
            "method": method,
            "path": path,
            "status_code": int(status),
            "bytes": int(size) if size != "-" else 0,
            "user_agent": ua,
            "raw_line": line,
            "line_number": line_number,
        }

    # Fallback: simple CLF
    match = _SIMPLE_RE.match(line)
    if match:
        ip, ts_raw, method, path, status, size = match.groups()
        return {
            "ip": ip,
            "timestamp": _parse_timestamp(ts_raw),
            "method": method,
            "path": path,
            "status_code": int(status),
            "bytes": int(size) if size != "-" else 0,
            "user_agent": "-",
            "raw_line": line,
            "line_number": line_number,
        }

    # Malformed — caller decides how to handle
    return None


def stream_parse(file_path: str, progress_callback=None):
    """Generator that yields parsed log entry dicts one at a time in a single pass.

    Uses byte-offset progress against file size so large (500 MB–1 GB+) files
    do not require a second pass to count lines.
    """
    file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
    bytes_read = 0

    with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
        for idx, raw_line in enumerate(fh, start=1):
            bytes_read += len(raw_line.encode("utf-8", errors="replace"))
            entry = parse_line(raw_line, idx)
            if entry is None:
                continue
            yield entry

            if progress_callback and idx % 1000 == 0 and file_size > 0:
                progress_callback(min(bytes_read, file_size), file_size)

    if progress_callback:
        progress_callback(file_size or 1, file_size or 1)
