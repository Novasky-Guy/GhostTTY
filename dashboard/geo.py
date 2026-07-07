"""Self-contained geolocation + world-map helpers for the dashboard.

All lookups use bundled/at-build data files -- attacker IPs are NEVER sent to a
third-party service. Data:
  * geo/ip2country.csv   -- DB-IP lite (start_int,end_int,cc); build-downloaded
  * geo/centroids.csv    -- cc(A2) -> lat,lon,name  (bundled)
  * geo/world.geo.json   -- world land outline (A3 polygons; bundled)

IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0.
"""
from __future__ import annotations

import bisect
import csv
import json
import os
from array import array

_HERE = os.path.dirname(os.path.abspath(__file__))
_GEO = os.path.join(_HERE, "geo")

# equirectangular canvas the SVG map is drawn in
MAP_W, MAP_H = 1000, 500

_ip_starts = None      # array('Q') of range starts
_ip_ends = None        # array('Q') of range ends
_ip_cc = None          # list of A2 codes (parallel)
_centroids = {}        # A2 -> (lat, lon, name)
_a2a3 = {}             # A2 -> A3 (ISO alpha-2 -> alpha-3)
_country_paths = {}    # A3 -> SVG path (one per country, for the choropleth)
_a3_name = {}          # A3 -> country name (from the GeoJSON)
_loaded = False


def _ip_to_int(ip):
    try:
        parts = ip.split(".")
        if len(parts) != 4:
            return None
        a, b, c, d = (int(p) for p in parts)
        if not all(0 <= x <= 255 for x in (a, b, c, d)):
            return None
        return (a << 24) | (b << 16) | (c << 8) | d
    except (ValueError, AttributeError):
        return None


def _load_centroids():
    path = os.path.join(_GEO, "centroids.csv")
    try:
        with open(path, encoding="utf-8") as fh:
            r = csv.reader(fh)
            next(r, None)  # header
            for row in r:
                if len(row) < 6:
                    continue
                name = row[0].strip().strip('"')
                a2 = row[1].strip().strip('" ')
                a3 = row[2].strip().strip('" ')
                try:
                    lat = float(row[4].strip().strip('" '))
                    lon = float(row[5].strip().strip('" '))
                except ValueError:
                    continue
                if a2:
                    _centroids[a2] = (lat, lon, name)
                    if a3:
                        _a2a3[a2] = a3
    except OSError:
        pass


def _load_ipdb():
    global _ip_starts, _ip_ends, _ip_cc
    _ip_starts, _ip_ends, _ip_cc = array("Q"), array("Q"), []
    path = os.path.join(_GEO, "ip2country.csv")
    interned = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                parts = line.rstrip("\n").split(",")
                if len(parts) < 3:
                    continue
                try:
                    s, e = int(parts[0]), int(parts[1])
                except ValueError:
                    continue
                cc = parts[2].strip()
                cc = interned.setdefault(cc, cc)
                _ip_starts.append(s)
                _ip_ends.append(e)
                _ip_cc.append(cc)
    except OSError:
        pass


def _load_paths():
    """Build one SVG path per country (keyed by ISO A3) for the choropleth."""
    path = os.path.join(_GEO, "world.geo.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except OSError:
        return

    def proj(lon, lat):
        return (lon + 180.0) / 360.0 * MAP_W, (90.0 - lat) / 180.0 * MAP_H

    def ring(coords, segs):
        pts = []
        for lon, lat in coords:
            x, y = proj(lon, lat)
            pts.append(f"{x:.1f},{y:.1f}")
        if pts:
            segs.append("M" + "L".join(pts) + "Z")

    for feat in data.get("features", []):
        a3 = feat.get("id")
        if not (isinstance(a3, str) and len(a3) == 3 and a3.isalpha()):
            continue
        geom = feat.get("geometry") or {}
        gt = geom.get("type")
        coords = geom.get("coordinates", [])
        segs = []
        if gt == "Polygon":
            for r in coords:
                ring(r, segs)
        elif gt == "MultiPolygon":
            for poly in coords:
                for r in poly:
                    ring(r, segs)
        if segs:
            _country_paths[a3] = "".join(segs)
            _a3_name[a3] = (feat.get("properties") or {}).get("name", a3)


def _ensure():
    global _loaded
    if _loaded:
        return
    _loaded = True
    _load_centroids()
    _load_ipdb()
    _load_paths()


def country_of(ip):
    """Return the A2 country code for an IPv4 address, or None."""
    _ensure()
    n = _ip_to_int(ip)
    if n is None or not _ip_starts:
        return None
    idx = bisect.bisect_right(_ip_starts, n) - 1
    if 0 <= idx < len(_ip_starts) and _ip_starts[idx] <= n <= _ip_ends[idx]:
        cc = _ip_cc[idx]
        return cc if cc and cc != "ZZ" else None
    return None


def country_name(cc):
    _ensure()
    ent = _centroids.get(cc)
    return ent[2] if ent else cc


def centroid(cc):
    _ensure()
    ent = _centroids.get(cc)
    return (ent[0], ent[1]) if ent else None


def project(lat, lon):
    x = (lon + 180.0) / 360.0 * MAP_W
    y = (90.0 - lat) / 180.0 * MAP_H
    return x, y


def country_paths():
    """Return {A3: svg_path} for every country (for the choropleth)."""
    _ensure()
    return _country_paths


def a3_of_a2(a2):
    _ensure()
    return _a2a3.get(a2)


def a3_name(a3):
    _ensure()
    return _a3_name.get(a3, a3)


def available():
    _ensure()
    return bool(_ip_starts) and bool(_country_paths)
