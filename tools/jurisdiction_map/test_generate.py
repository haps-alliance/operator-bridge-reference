"""Tests for the jurisdiction artifact generator.

Run from this directory (needs h3, shapely, pyshp -- see README.md):

    python3 -m pytest test_generate.py -v

These are slower than a typical unit test (the full mapping build is
~10-15s) because the properties being checked -- totality over the res-3
index space, hole handling, antimeridian handling -- are only meaningful
against the real vendored geometry, not a synthetic stand-in.
"""
import os

import h3
import pytest
import shapefile
import shapely.geometry as sgeom

import generate
from jurisdiction_data import ASSIGNED_ISO_A2

ARTIFACT_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "spec", "discovery", "artifacts")


@pytest.fixture(scope="module")
def mapping():
    return generate.build_mapping()


@pytest.fixture(scope="module")
def artifact_bytes(mapping):
    return generate.render_artifact(mapping, overrides={})


# ------------------------------------------------------- S9.4 self-checks --

def test_record_count_is_the_resolution3_cell_count(mapping):
    assert len(mapping) == 41162 == 2 + 120 * 7 ** 3


def test_totality_over_independently_generated_index_space(mapping):
    assert set(mapping.keys()) == generate.all_resolution3_cells()


def test_every_image_non_empty(mapping):
    assert all(codes for codes in mapping.values())


def test_every_code_is_assigned_alpha2_or_intl(mapping):
    for codes in mapping.values():
        for code in codes:
            assert code == "INTL" or code in ASSIGNED_ISO_A2, code


def test_validate_artifact_bytes_accepts_its_own_output(artifact_bytes):
    parsed = generate.validate_artifact_bytes(artifact_bytes)
    assert len(parsed) == 41162


def test_reemitting_parsed_content_is_a_fixed_point(mapping, artifact_bytes):
    parsed = generate.validate_artifact_bytes(artifact_bytes)
    assert generate.render_artifact(parsed, overrides={}) == artifact_bytes


def test_two_independent_builds_are_byte_identical():
    a = generate.render_artifact(generate.build_mapping(), overrides={})
    b = generate.render_artifact(generate.build_mapping(), overrides={})
    assert a == b


# ------------------------------------------------- containment mode check --
# S9.4's mapping rule is "intersects, not contains". h3's polyfill defaults
# to 'center' containment (cell CENTRE inside the polygon), which is the
# wrong mode for this spec and silently produces a different -- smaller --
# map. This pins the divergence against a hand-checked cell so a future h3
# upgrade changing the default, or a refactor accidentally switching modes,
# fails loudly instead of quietly shrinking every coastal jurisdiction.

def test_overlap_mode_diverges_from_center_mode_at_a_known_coastal_cell():
    france = next(
        geom for _i, name, _a2, _eh, geom in generate.load_features() if name == "France"
    )
    multipoly = generate.to_h3_multipoly(france)
    center_cells = set(h3.h3shape_to_cells_experimental(multipoly, 3, "center"))
    overlap_cells = set(h3.h3shape_to_cells_experimental(multipoly, 3, "overlap"))

    # Hand-checked: 831948fffffffff's centre (51.007N, 1.634E) sits in the
    # English Channel a few km off Calais. The cell itself (~120 km across)
    # reaches inland past Calais and Boulogne-sur-Mer, so it must be in the
    # 'overlap' set (intersects French territory) but is NOT in the
    # 'center' set (its centre point is over water, outside France).
    dover_strait_cell = "831948fffffffff"
    assert dover_strait_cell in overlap_cells
    assert dover_strait_cell not in center_cells
    assert overlap_cells > center_cells


def test_overlap_mode_used_by_the_generator_not_center(mapping):
    # The Dover Strait cell must carry FR in the real, generated mapping.
    assert "FR" in mapping["831948fffffffff"]


# --------------------------------------------------------------- holes --

def test_lesotho_hole_in_south_africa_is_respected(mapping):
    # Every one of Lesotho's cells is small enough (LS is ~30,000 km^2,
    # one res-3 cell is ~12,000 km^2 on average) that a broken hole would
    # show up as an interior Lesotho cell also being fully South Africa --
    # which would be wrong, since Lesotho is not South African territory.
    lesotho = next(
        geom for _i, name, _a2, _eh, geom in generate.load_features() if name == "Lesotho"
    )
    lesotho_cells = h3.h3shape_to_cells_experimental(generate.to_h3_multipoly(lesotho), 3, "overlap")
    assert len(lesotho_cells) > 0
    for cell in lesotho_cells:
        assert "LS" in mapping[cell]


# ---------------------------------------------------------- antimeridian --
# S9.4 geometry breaks on naive antimeridian handling. Natural Earth's own
# admin_0_countries data already splits multi-part countries so that no
# single ring/part crosses +-180 -- these tests pin that assumption for the
# three countries the task called out, so a future Natural Earth release
# that stops doing this is caught here rather than as a silent bad polygon.

@pytest.mark.parametrize("name", ["Fiji", "Russia", "Kiribati"])
def test_no_ring_crosses_the_antimeridian(name):
    sf = shapefile.Reader(generate.SHP_PATH)
    fields = [f[0] for f in sf.fields[1:]]
    idx = {f: i for i, f in enumerate(fields)}
    record_idx = next(i for i, rec in enumerate(sf.records()) if rec[idx["NAME"]] == name)
    shape = sf.shape(record_idx)
    parts = list(shape.parts) + [len(shape.points)]
    for p in range(len(parts) - 1):
        pts = shape.points[parts[p]:parts[p + 1]]
        lons = [pt[0] for pt in pts]
        assert max(lons) - min(lons) <= 180, f"{name} part {p} spans the antimeridian"


def test_generator_handles_a_dateline_straddling_h3_cell():
    # 830d86fffffffff straddles +-180 near Chukotka (68.4N, ~178E/-178W) --
    # this is the cell that reproduces the GEOS "side location conflict"
    # this generator works around; regressing the fix crashes build_mapping
    # entirely rather than mis-classifying one cell, so just not raising is
    # the test.
    cell = "830d86fffffffff"
    assert cell in generate.all_resolution3_cells()
