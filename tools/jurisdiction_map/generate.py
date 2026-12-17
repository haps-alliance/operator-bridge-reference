"""Generator for the HATM PSI v1.0 canonical jurisdiction artifact (spec S9.4).

Maps every H3 resolution-3 cell to the set of jurisdictions it intersects,
from Natural Earth 1:10m Admin 0 Countries (public domain). Cells wholly over
the high seas map to {INTL}; a cell touching both a state's territory and the
high seas gets both.

Determinism is the entire point of this file: every operator must load
byte-identical bytes (see spec/discovery/artifacts/README.md), so this script reads
only the vendored, hash-pinned copy of the source data in sources/, does no
network access, and orders every collection explicitly rather than relying on
dict/set iteration order.

    python3 generate.py

Requires: h3 (>=4.4, for the 'overlap'/'full' containment modes in
h3shape_to_cells_experimental), shapely (>=2.0), pyshp (>=3.1). See README.md.
"""
from __future__ import annotations

import hashlib
import os
import sys

import h3
import shapefile
import shapely.geometry as sgeom
from shapely.ops import transform as shp_transform
from shapely.ops import unary_union

from jurisdiction_data import (
    ASSIGNED_ISO_A2,
    MANUAL_CODE_OVERRIDE,
    RESIDUAL_CELL_OVERRIDE,
)

HERE = os.path.dirname(os.path.abspath(__file__))
SHP_PATH = os.path.join(HERE, "sources", "ne_10m_admin_0_countries.shp")
OUT_DIR = os.path.abspath(os.path.join(HERE, "..", "..", "spec", "discovery", "artifacts"))

RESOLUTION = 3
EXPECTED_RECORDS = 2 + 120 * 7 ** 3  # 41162 -- H3 resolution-3 cell count
FORMAT_LINE = "hatm-jurisdiction-artifact/1"
CODE_ALPHABET_RE_LEN = 2  # alpha-2, or the literal "INTL"


# --------------------------------------------------------------- geometry --

def load_features():
    """Yield (record_index, name, iso_a2, iso_a2_eh, shapely_geometry) for
    every feature, in shapefile record order (fixed by the vendored file)."""
    sf = shapefile.Reader(SHP_PATH)
    field_names = [f[0] for f in sf.fields[1:]]
    idx = {name: i for i, name in enumerate(field_names)}
    for i, rec in enumerate(sf.records()):
        geom = sgeom.shape(sf.shape(i).__geo_interface__)
        if not geom.is_valid:
            geom = geom.buffer(0)
        yield i, rec[idx["NAME"]], rec[idx["ISO_A2"]], rec[idx["ISO_A2_EH"]], geom


def resolve_feature_code(name, iso_a2, iso_a2_eh):
    """A feature's own code(s), or None if it contributes no code of its own.

    Resolution order: ISO_A2, then ISO_A2_EH, then the documented manual
    override table. A feature with none of these still participates in the
    land/high-seas determination below -- it just adds no code by itself.
    """
    if iso_a2 != "-99" and iso_a2 in ASSIGNED_ISO_A2:
        return (iso_a2,)
    if iso_a2_eh != "-99" and iso_a2_eh in ASSIGNED_ISO_A2:
        return (iso_a2_eh,)
    if name in MANUAL_CODE_OVERRIDE:
        return MANUAL_CODE_OVERRIDE[name]
    return None


def to_h3_multipoly(geom):
    """shapely Polygon/MultiPolygon -> h3.LatLngMultiPoly (lat,lng order)."""
    polys = geom.geoms if geom.geom_type == "MultiPolygon" else [geom]
    loops = []
    for p in polys:
        if p.is_empty:
            continue
        exterior = [(lat, lon) for lon, lat in p.exterior.coords]
        holes = [[(lat, lon) for lon, lat in ring.coords] for ring in p.interiors]
        loops.append(h3.LatLngPoly(exterior, *holes))
    return h3.LatLngMultiPoly(*loops)


def _shift_lon(x, y, z=None):
    """Antimeridian normalisation for a single dateline-straddling H3 cell:
    map negative longitudes into [180, 360) so the cell and the handful of
    nearby feature slivers it touches share one continuous local frame.

    Applied only per-cell, to geometry already clipped to a +-15 deg band
    around the dateline at that cell's latitude (see `leftover_area`) --
    never to a whole feature. A feature like Russia or Antarctica can
    legitimately have vertices at every longitude; shifting those wholesale
    would fold the far side of the globe into this cell's neighbourhood
    (verified against Russia, Fiji and Kiribati -- see README.md).
    """
    return (x + 360 if x < 0 else x, y)


def leftover_area(cell, touching_geoms):
    """True if `cell`'s hex boundary has area not covered by any of
    `touching_geoms` -- i.e. the cell touches the high seas."""
    boundary = h3.cell_to_boundary(cell)  # tuple of (lat, lon)
    lons = [lon for _lat, lon in boundary]
    lats = [lat for lat, _lon in boundary]
    spans_dateline = (max(lons) - min(lons)) > 180
    lat_lo, lat_hi = min(lats) - 0.5, max(lats) + 0.5

    if spans_dateline:
        cell_poly = sgeom.Polygon([(_shift_lon(lon, lat)[0], lat) for lat, lon in boundary])
        clip_region = sgeom.box(165, lat_lo, 180, lat_hi).union(sgeom.box(-180, lat_lo, -165, lat_hi))
        pieces = []
        for g in touching_geoms:
            clipped = g.intersection(clip_region)
            if not clipped.is_empty:
                pieces.append(shp_transform(_shift_lon, clipped))
    else:
        lon_lo, lon_hi = min(lons) - 0.5, max(lons) + 0.5
        cell_poly = sgeom.Polygon([(lon, lat) for lat, lon in boundary])
        clip_region = sgeom.box(lon_lo, lat_lo, lon_hi, lat_hi)
        pieces = []
        for g in touching_geoms:
            clipped = g.intersection(clip_region)
            if not clipped.is_empty:
                pieces.append(clipped)

    if not pieces:
        return True
    local_union = unary_union(pieces)
    return cell_poly.difference(local_union).area > 1e-9


def all_resolution3_cells():
    """The full resolution-3 index space, generated independently of the
    polyfill above (S9.4 requires verifying totality against this, not
    assuming it)."""
    cells = set()
    for base in h3.get_res0_cells():
        cells.update(h3.cell_to_children(base, RESOLUTION))
    return cells


def build_mapping():
    """Return {h3_index: frozenset(codes)} for every resolution-3 cell."""
    feature_geoms = {}
    cell_codes = {}             # cell -> set(codes) from coded features only
    cell_touch_any = set()      # cell -> touched by >=1 feature, coded or not
    cell_full_by_any = set()    # cell -> fully inside >=1 single feature
    cell_touching_features = {}  # cell -> [record_index, ...]

    for i, name, iso_a2, iso_a2_eh, geom in load_features():
        feature_geoms[i] = geom
        multipoly = to_h3_multipoly(geom)
        overlap = h3.h3shape_to_cells_experimental(multipoly, RESOLUTION, "overlap")
        full = h3.h3shape_to_cells_experimental(multipoly, RESOLUTION, "full")

        cell_touch_any.update(overlap)
        cell_full_by_any.update(full)
        for c in overlap:
            cell_touching_features.setdefault(c, []).append(i)

        code = resolve_feature_code(name, iso_a2, iso_a2_eh)
        if code is not None:
            for c in overlap:
                cell_codes.setdefault(c, set()).update(code)

    mapping = {}
    for cell in all_resolution3_cells():
        codes = set(cell_codes.get(cell, ()))
        if cell not in cell_touch_any:
            codes.add("INTL")
        elif cell not in cell_full_by_any:
            feats = cell_touching_features.get(cell, [])
            if leftover_area(cell, [feature_geoms[j] for j in feats]):
                codes.add("INTL")
        if not codes:
            if cell not in RESIDUAL_CELL_OVERRIDE:
                raise SystemExit(
                    f"FATAL: cell {cell} has no code from geometry and no entry in "
                    f"RESIDUAL_CELL_OVERRIDE. Add a documented resolution before "
                    f"re-running -- do not default this silently (see prompt "
                    f"constraint 3 / spec S9.4 totality)."
                )
            codes = set(RESIDUAL_CELL_OVERRIDE[cell])
        mapping[cell] = frozenset(codes)

    return mapping


# ------------------------------------------------------------------ output --

def render_artifact(mapping, overrides):
    """Render the mapping + override table to the exact S9.4 wire format."""
    records = sorted(mapping.items(), key=lambda kv: kv[0])  # ascending hex string
    override_rows = sorted(overrides.items())

    lines = [
        FORMAT_LINE,
        f"resolution={RESOLUTION}",
        f"records={len(records)}",
        f"overrides={len(override_rows)}",
        "--",
    ]
    for h3_index, codes in records:
        lines.append(f"{h3_index},{';'.join(sorted(codes))}")
    lines.append("--")
    for code, rule in override_rows:
        lines.append(f"{code},{rule}")

    return ("\n".join(lines) + "\n").encode("utf-8")


def validate_artifact_bytes(data):
    """Re-derive every S9.4 invariant from the rendered bytes -- the
    generator must not trust its own in-memory state, only what it wrote."""
    text = data.decode("utf-8")
    assert not text.startswith("﻿"), "no BOM"
    lines = text.split("\n")
    assert lines[-1] == "", "exactly one trailing newline"
    lines = lines[:-1]
    assert "\r" not in text, "LF line endings only"

    assert lines[0] == FORMAT_LINE
    assert lines[1] == f"resolution={RESOLUTION}"
    records_decl = int(lines[2].split("=", 1)[1])
    overrides_decl = int(lines[3].split("=", 1)[1])
    assert lines[4] == "--"

    body = lines[5:]
    sep_positions = [i for i, l in enumerate(body) if l == "--"]
    assert len(sep_positions) == 1, "exactly two sections, one '--' separator remaining"
    sep = sep_positions[0]
    record_lines = body[:sep]
    override_lines = body[sep + 1:]

    assert len(record_lines) == records_decl == EXPECTED_RECORDS

    seen_cells = []
    parsed = {}
    for line in record_lines:
        h3_index, code_field = line.split(",", 1)
        assert h3_index == h3_index.lower()
        codes = code_field.split(";")
        assert codes, "non-empty image"
        assert codes == sorted(codes), f"codes sorted within record: {line}"
        assert len(codes) == len(set(codes)), f"no duplicate codes: {line}"
        for code in codes:
            assert code == "INTL" or (len(code) == 2 and code.isupper() and code in ASSIGNED_ISO_A2), (
                f"invalid code {code!r} in record {line!r}"
            )
        seen_cells.append(h3_index)
        parsed[h3_index] = frozenset(codes)

    assert seen_cells == sorted(seen_cells), "records sorted ascending by hex string"
    assert len(set(seen_cells)) == len(seen_cells), "every index appears exactly once"
    assert set(seen_cells) == all_resolution3_cells(), "mapping is total over the res-3 index space"

    assert len(override_lines) == overrides_decl
    override_codes = []
    for line in override_lines:
        code, rule = line.split(",", 1)
        assert rule == "strict", "only 'strict' is a permitted override value in v1.0"
        assert code != "INTL", "INTL MUST NOT carry a border-rule override"
        assert code in ASSIGNED_ISO_A2
        override_codes.append(code)
    assert override_codes == sorted(override_codes), "overrides sorted ascending by code"
    assert len(set(override_codes)) == len(override_codes), "no duplicate override codes"

    return parsed


def main():
    print("Loading Natural Earth features and building the resolution-3 mapping...", file=sys.stderr)
    mapping = build_mapping()
    assert len(mapping) == EXPECTED_RECORDS, (len(mapping), EXPECTED_RECORDS)
    assert all(codes for codes in mapping.values()), "every cell's image must be non-empty"

    overrides = {}  # v1.0 ships with zero border-rule overrides; see README.md

    data = render_artifact(mapping, overrides)
    parsed = validate_artifact_bytes(data)
    assert parsed == mapping, "round-trip: parsing the emitted file reproduces the mapping"

    # Fixed point: re-rendering the parsed content must reproduce the same bytes.
    data2 = render_artifact(parsed, overrides)
    assert data2 == data, "parse-then-re-emit is a fixed point"

    digest16 = hashlib.sha256(data).digest()[:8].hex()
    os.makedirs(OUT_DIR, exist_ok=True)
    out_path = os.path.join(OUT_DIR, f"jurisdiction-{digest16}.txt")
    with open(out_path, "wb") as f:
        f.write(data)

    print(f"Wrote {out_path}", file=sys.stderr)
    print(f"jurisdiction_mapping_version = {digest16}")
    return digest16, mapping


if __name__ == "__main__":
    main()
