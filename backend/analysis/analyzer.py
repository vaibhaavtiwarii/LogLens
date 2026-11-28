"""
LogLens — Analysis & Aggregation Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Consumes parsed log entries and detected threats, then builds every
aggregate data structure the frontend dashboard needs:

* **summary** — high-level counters
* **timeline** — threats grouped by hour
* **top_attackers** — IPs ranked by threat count
* **geo_data** — threats grouped by country
* **attack_distribution** — counts per attack type
"""

from collections import defaultdict
from datetime import datetime

from geoip.lookup import lookup_ip


def _safe_parse_ts(ts_str: str):
    """Parse an ISO timestamp; return *None* on failure."""
    try:
        return datetime.fromisoformat(ts_str)
    except (ValueError, TypeError):
        return None


def build_report(entries: list[dict], threats: list[dict],
                 file_size: int = 0) -> dict:
    """Build the full analysis report dict.

    Parameters
    ----------
    entries : list[dict]
        Every parsed log line from the file.
    threats : list[dict]
        Detected threat objects (enriched with geo data).
    file_size : int
        Size of the original log file in bytes.

    Returns
    -------
    dict
        Report conforming to the LogLens Report Schema.
    """
    report: dict = {}

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    timestamps = [_safe_parse_ts(e["timestamp"]) for e in entries]
    timestamps = [t for t in timestamps if t is not None]
    time_range = {}
    if timestamps:
        time_range = {
            "start": min(timestamps).isoformat(),
            "end": max(timestamps).isoformat(),
        }

    unique_attackers = len({t["ip"] for t in threats})

    report["summary"] = {
        "total_lines": len(entries),
        "total_threats": len(threats),
        "unique_attackers": unique_attackers,
        "time_range": time_range,
        "file_size_bytes": file_size,
    }

    # ------------------------------------------------------------------
    # Threats (already built by the detector, just pass through)
    # ------------------------------------------------------------------
    report["threats"] = threats

    # ------------------------------------------------------------------
    # Timeline — group threats by hour
    # ------------------------------------------------------------------
    hourly: dict[str, dict] = defaultdict(lambda: {"count": 0, "types": defaultdict(int)})
    for t in threats:
        dt = _safe_parse_ts(t["timestamp"])
        if dt is None:
            continue
        hour_key = dt.replace(minute=0, second=0, microsecond=0).isoformat()
        hourly[hour_key]["count"] += 1
        hourly[hour_key]["types"][t["type"]] += 1

    report["timeline"] = sorted(
        [
            {"hour": h, "count": v["count"], "types": dict(v["types"])}
            for h, v in hourly.items()
        ],
        key=lambda x: x["hour"],
    )

    # ------------------------------------------------------------------
    # Top Attackers — group threats by IP
    # ------------------------------------------------------------------
    per_ip: dict[str, dict] = {}
    for t in threats:
        ip = t["ip"]
        if ip not in per_ip:
            geo = lookup_ip(ip)
            per_ip[ip] = {
                "ip": ip,
                "count": 0,
                "types": set(),
                "country": geo.get("country", "Unknown"),
                "severity": t["severity"],
            }
        per_ip[ip]["count"] += 1
        per_ip[ip]["types"].add(t["type"])
        # Escalate severity to the highest seen
        if t["severity"] == "critical":
            per_ip[ip]["severity"] = "critical"
        elif t["severity"] == "high" and per_ip[ip]["severity"] != "critical":
            per_ip[ip]["severity"] = "high"

    report["top_attackers"] = sorted(
        [
            {**v, "types": sorted(v["types"])}
            for v in per_ip.values()
        ],
        key=lambda x: x["count"],
        reverse=True,
    )[:20]  # top 20

    # ------------------------------------------------------------------
    # Geo Data — group by country
    # ------------------------------------------------------------------
    per_country: dict[str, dict] = {}
    for t in threats:
        cc = t.get("country", "Unknown")
        if cc not in per_country:
            per_country[cc] = {
                "country": cc,
                "country_code": cc,
                "count": 0,
                "lat_sum": 0.0,
                "lng_sum": 0.0,
            }
        per_country[cc]["count"] += 1
        per_country[cc]["lat_sum"] += t.get("latitude", 0)
        per_country[cc]["lng_sum"] += t.get("longitude", 0)

    report["geo_data"] = sorted(
        [
            {
                "country": v["country"],
                "country_code": v["country_code"],
                "count": v["count"],
                "latitude": round(v["lat_sum"] / v["count"], 4) if v["count"] else 0,
                "longitude": round(v["lng_sum"] / v["count"], 4) if v["count"] else 0,
            }
            for v in per_country.values()
        ],
        key=lambda x: x["count"],
        reverse=True,
    )

    # ------------------------------------------------------------------
    # Attack Distribution — count per attack type
    # ------------------------------------------------------------------
    per_type: dict[str, dict] = {}
    severity_map = {
        "sql_injection": "high",
        "xss": "high",
        "directory_traversal": "high",
        "command_injection": "critical",
        "scanner": "medium",
        "brute_force": "high",
    }
    for t in threats:
        atype = t["type"]
        if atype not in per_type:
            per_type[atype] = {"type": atype, "count": 0, "severity": t["severity"]}
        per_type[atype]["count"] += 1

    total_threats = len(threats) or 1  # avoid division by zero
    report["attack_distribution"] = sorted(
        [
            {
                **v,
                "percentage": round(v["count"] / total_threats * 100, 1),
            }
            for v in per_type.values()
        ],
        key=lambda x: x["count"],
        reverse=True,
    )

    return report
