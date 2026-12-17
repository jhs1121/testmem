from __future__ import annotations

import gzip
import json
import math
from functools import lru_cache
from typing import Any

AIRPORTS_PATH = __file__.replace("geointel.py", "data/airports.json.gz")


@lru_cache(maxsize=1)
def airports() -> tuple[dict[str, Any], ...]:
    try:
        with gzip.open(AIRPORTS_PATH, "rt", encoding="utf-8") as handle:
            return tuple(json.load(handle))
    except (OSError, json.JSONDecodeError):
        return ()


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    value = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 6371.0088 * 2 * math.atan2(math.sqrt(value), math.sqrt(1 - value))


@lru_cache(maxsize=20000)
def nearest_airport(latitude: float, longitude: float) -> dict[str, Any]:
    best: dict[str, Any] | None = None
    best_distance = float("inf")
    for airport in airports():
        try:
            distance = haversine_km(latitude, longitude, float(airport["lat"]), float(airport["lon"]))
        except (KeyError, TypeError, ValueError):
            continue
        if distance < best_distance:
            best_distance = distance
            best = airport
    if best is None:
        return {}
    return {
        "nearest_airport_name": best.get("name", ""),
        "nearest_airport_iata": best.get("iata", ""),
        "nearest_airport_icao": best.get("icao", ""),
        "nearest_airport_city": best.get("city", ""),
        "nearest_airport_country": best.get("country", ""),
        "nearest_airport_distance_km": round(best_distance, 3),
    }


def numeric(value: Any) -> float | None:
    try:
        if value in {"", None}:
            return None
        result = float(str(value).strip())
        return result if math.isfinite(result) else None
    except (TypeError, ValueError):
        return None


def row_coordinates(row: dict[str, Any]) -> tuple[float, float] | None:
    lowered = {str(key).lower(): key for key in row}
    lat_key = next((lowered[key] for key in ["latitude", "lat"] if key in lowered), None)
    lon_key = next((lowered[key] for key in ["longitude", "lon", "lng", "long"] if key in lowered), None)
    if lat_key is None or lon_key is None:
        return None
    lat = numeric(row.get(lat_key))
    lon = numeric(row.get(lon_key))
    if lat is None or lon is None or not (-90 <= lat <= 90) or not (-180 <= lon <= 180) or (lat == 0 and lon == 0):
        return None
    return lat, lon


def enrich_location_row(row: dict[str, Any]) -> dict[str, Any]:
    coordinates = row_coordinates(row)
    if coordinates:
        row.update(nearest_airport(*coordinates))
    return row
