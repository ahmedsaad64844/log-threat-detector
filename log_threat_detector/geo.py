"""Source address geolocation.

The detector ships no location database. It reads a JSON map from disk, either
exact addresses or CIDR blocks, and anything else is simply unknown. That keeps
the tool offline by default and lets an operator plug in their own data.
"""

from __future__ import annotations

import ipaddress
import json
import math
from dataclasses import dataclass


@dataclass(frozen=True)
class GeoPoint:
    latitude: float
    longitude: float
    country: str = ""
    label: str = ""

    def to_dict(self) -> dict:
        return {
            "latitude": self.latitude,
            "longitude": self.longitude,
            "country": self.country,
            "label": self.label,
        }


class GeoProvider:
    """Interface every lookup backend implements."""

    def lookup(self, ip: str):
        raise NotImplementedError


class NullGeoProvider(GeoProvider):
    """Answers "unknown" for every address."""

    def lookup(self, ip: str):
        return None


class StaticGeoProvider(GeoProvider):
    """Looks addresses up in a JSON map loaded at start-up.

    Keys are either single addresses (``"203.0.113.7"``) or networks
    (``"198.51.100.0/24"``); the most specific match wins.
    """

    def __init__(self, mapping: dict):
        self._exact = {}
        self._networks = []
        for key, value in mapping.items():
            point = GeoPoint(
                latitude=float(value["lat"] if "lat" in value else value["latitude"]),
                longitude=float(value["lon"] if "lon" in value else value["longitude"]),
                country=value.get("country", ""),
                label=value.get("label", ""),
            )
            if "/" in key:
                self._networks.append((ipaddress.ip_network(key, strict=False), point))
            else:
                self._exact[key] = point
        # Most specific network first so a /24 beats a /16.
        self._networks.sort(key=lambda item: item[0].prefixlen, reverse=True)

    @classmethod
    def from_file(cls, path: str) -> "StaticGeoProvider":
        with open(path, encoding="utf-8") as handle:
            return cls(json.load(handle))

    def lookup(self, ip: str):
        point = self._exact.get(ip)
        if point is not None:
            return point
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for network, point in self._networks:
            if address.version == network.version and address in network:
                return point
        return None


def haversine_km(start: GeoPoint, end: GeoPoint) -> float:
    """Great-circle distance in kilometres."""

    radius = 6371.0088
    lat1, lon1 = math.radians(start.latitude), math.radians(start.longitude)
    lat2, lon2 = math.radians(end.latitude), math.radians(end.longitude)
    dlat, dlon = lat2 - lat1, lon2 - lon1
    a = math.sin(dlat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
    return 2 * radius * math.asin(math.sqrt(a))
