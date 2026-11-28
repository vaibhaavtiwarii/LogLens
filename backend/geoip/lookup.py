"""
LogLens — Mock GeoIP Lookup
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Provides IP-to-location resolution for the demo environment without
requiring a real MaxMind database or external API.

For IPs not in the static table the IP is hashed to deterministically
select a location from a built-in world-cities list so the same IP
always maps to the same place across runs.
"""

import hashlib

# ---------------------------------------------------------------------------
# Static IP → Location table (covers demo.log IPs + common ranges)
# ---------------------------------------------------------------------------

_KNOWN_IPS: dict[str, dict] = {
    # North America
    "192.168.1.100": {"country": "US", "country_code": "US", "city": "New York", "latitude": 40.7128, "longitude": -74.0060},
    "192.168.1.101": {"country": "US", "country_code": "US", "city": "San Francisco", "latitude": 37.7749, "longitude": -122.4194},
    "192.168.1.102": {"country": "US", "country_code": "US", "city": "Chicago", "latitude": 41.8781, "longitude": -87.6298},
    "192.168.1.103": {"country": "US", "country_code": "US", "city": "Los Angeles", "latitude": 34.0522, "longitude": -118.2437},
    "192.168.1.104": {"country": "CA", "country_code": "CA", "city": "Toronto", "latitude": 43.6532, "longitude": -79.3832},
    "10.0.0.1":      {"country": "US", "country_code": "US", "city": "Seattle", "latitude": 47.6062, "longitude": -122.3321},
    "10.0.0.2":      {"country": "US", "country_code": "US", "city": "Austin", "latitude": 30.2672, "longitude": -97.7431},
    "10.0.0.5":      {"country": "US", "country_code": "US", "city": "Denver", "latitude": 39.7392, "longitude": -104.9903},

    # Europe
    "203.0.113.10":  {"country": "GB", "country_code": "GB", "city": "London", "latitude": 51.5074, "longitude": -0.1278},
    "203.0.113.11":  {"country": "DE", "country_code": "DE", "city": "Berlin", "latitude": 52.5200, "longitude": 13.4050},
    "203.0.113.12":  {"country": "FR", "country_code": "FR", "city": "Paris", "latitude": 48.8566, "longitude": 2.3522},
    "203.0.113.13":  {"country": "NL", "country_code": "NL", "city": "Amsterdam", "latitude": 52.3676, "longitude": 4.9041},
    "203.0.113.14":  {"country": "RU", "country_code": "RU", "city": "Moscow", "latitude": 55.7558, "longitude": 37.6173},

    # Asia-Pacific
    "198.51.100.20": {"country": "CN", "country_code": "CN", "city": "Beijing", "latitude": 39.9042, "longitude": 116.4074},
    "198.51.100.21": {"country": "JP", "country_code": "JP", "city": "Tokyo", "latitude": 35.6762, "longitude": 139.6503},
    "198.51.100.22": {"country": "IN", "country_code": "IN", "city": "Mumbai", "latitude": 19.0760, "longitude": 72.8777},
    "198.51.100.23": {"country": "KR", "country_code": "KR", "city": "Seoul", "latitude": 37.5665, "longitude": 126.9780},
    "198.51.100.24": {"country": "AU", "country_code": "AU", "city": "Sydney", "latitude": -33.8688, "longitude": 151.2093},
    "198.51.100.25": {"country": "SG", "country_code": "SG", "city": "Singapore", "latitude": 1.3521, "longitude": 103.8198},

    # South America / Africa / Middle East
    "172.16.0.1":    {"country": "BR", "country_code": "BR", "city": "São Paulo", "latitude": -23.5505, "longitude": -46.6333},
    "172.16.0.2":    {"country": "ZA", "country_code": "ZA", "city": "Cape Town", "latitude": -33.9249, "longitude": 18.4241},
    "172.16.0.3":    {"country": "AE", "country_code": "AE", "city": "Dubai", "latitude": 25.2048, "longitude": 55.2708},
    "172.16.0.4":    {"country": "NG", "country_code": "NG", "city": "Lagos", "latitude": 6.5244, "longitude": 3.3792},

    # Additional demo IPs
    "45.33.32.156":  {"country": "US", "country_code": "US", "city": "Fremont", "latitude": 37.5485, "longitude": -121.9886},
    "185.220.101.1": {"country": "DE", "country_code": "DE", "city": "Frankfurt", "latitude": 50.1109, "longitude": 8.6821},
    "91.219.236.100":{"country": "RO", "country_code": "RO", "city": "Bucharest", "latitude": 44.4268, "longitude": 26.1025},
    "178.128.0.1":   {"country": "NL", "country_code": "NL", "city": "Amsterdam", "latitude": 52.3676, "longitude": 4.9041},
    "159.65.0.1":    {"country": "IN", "country_code": "IN", "city": "Bangalore", "latitude": 12.9716, "longitude": 77.5946},
    "104.248.0.1":   {"country": "US", "country_code": "US", "city": "Santa Clara", "latitude": 37.3541, "longitude": -121.9552},
}

# ---------------------------------------------------------------------------
# Fallback cities for hash-based lookup of unknown IPs
# ---------------------------------------------------------------------------

_FALLBACK_CITIES: list[dict] = [
    {"country": "US", "country_code": "US", "city": "New York", "latitude": 40.7128, "longitude": -74.0060},
    {"country": "GB", "country_code": "GB", "city": "London", "latitude": 51.5074, "longitude": -0.1278},
    {"country": "DE", "country_code": "DE", "city": "Berlin", "latitude": 52.5200, "longitude": 13.4050},
    {"country": "JP", "country_code": "JP", "city": "Tokyo", "latitude": 35.6762, "longitude": 139.6503},
    {"country": "AU", "country_code": "AU", "city": "Sydney", "latitude": -33.8688, "longitude": 151.2093},
    {"country": "BR", "country_code": "BR", "city": "São Paulo", "latitude": -23.5505, "longitude": -46.6333},
    {"country": "FR", "country_code": "FR", "city": "Paris", "latitude": 48.8566, "longitude": 2.3522},
    {"country": "CN", "country_code": "CN", "city": "Shanghai", "latitude": 31.2304, "longitude": 121.4737},
    {"country": "IN", "country_code": "IN", "city": "Delhi", "latitude": 28.7041, "longitude": 77.1025},
    {"country": "CA", "country_code": "CA", "city": "Vancouver", "latitude": 49.2827, "longitude": -123.1207},
    {"country": "KR", "country_code": "KR", "city": "Seoul", "latitude": 37.5665, "longitude": 126.9780},
    {"country": "ZA", "country_code": "ZA", "city": "Johannesburg", "latitude": -26.2041, "longitude": 28.0473},
    {"country": "MX", "country_code": "MX", "city": "Mexico City", "latitude": 19.4326, "longitude": -99.1332},
    {"country": "SG", "country_code": "SG", "city": "Singapore", "latitude": 1.3521, "longitude": 103.8198},
    {"country": "SE", "country_code": "SE", "city": "Stockholm", "latitude": 59.3293, "longitude": 18.0686},
]


def lookup_ip(ip: str) -> dict:
    """Resolve an IP address to a geographic location.

    Returns a dict with keys: country, country_code, city, latitude, longitude.
    For unknown IPs a deterministic hash selects a fallback city so the
    same IP always maps to the same location.
    """
    if ip in _KNOWN_IPS:
        return dict(_KNOWN_IPS[ip])  # copy to prevent mutation

    # Deterministic fallback
    digest = int(hashlib.md5(ip.encode()).hexdigest(), 16)
    idx = digest % len(_FALLBACK_CITIES)
    return dict(_FALLBACK_CITIES[idx])
