"""§5 sizing guidance (`psi_discovery.sizing`).

The cap is a published number (`size.CAP_PUBLISHED`); these tests pin the yardstick
the specification gives a sponsor for judging one. The closed form for cells per
craft is held to values measured against H3 by simulation on 2026-09-10 (600
random positions per radius, 20°–45° N), so a change to the formula, or to the
cell constants, fails here rather than in someone's cap review.
"""
import math

import pytest

from psi_discovery import sizing


def test_cells_per_craft_is_the_grown_cell_over_the_cell() -> None:
    assert sizing.cells_per_craft(0) == 1.0
    # Measured by simulation: 40 km → 2.64, 60 km → 3.70, 108 km → 7.07, 162 km → 12.18.
    for reach, measured in ((40, 2.64), (60, 3.70), (108, 7.07), (162, 12.18)):
        assert abs(sizing.cells_per_craft(reach) - measured) / measured < 0.02
    # Monotone in the reach, and the linear term dominates at these scales.
    values = [sizing.cells_per_craft(r) for r in range(0, 200, 10)]
    assert values == sorted(values)
    assert sizing.cells_per_craft(20) < 2


def test_reach_is_speed_times_horizon_plus_staleness() -> None:
    assert sizing.reach_km(30, 3600, 1800) == pytest.approx(162.0)
    assert sizing.reach_km(0, 3600, 1800) == 0.0
    with pytest.raises(ValueError):
        sizing.reach_km(-1, 3600, 1800)


def test_the_worked_examples_of_the_specification() -> None:
    # Four station-keeping craft declaring from forecast volumes: C 4, B 2, K 2,
    # and S 64, the one craft that may be climbing: 128, a cap of about 160.
    budget = sizing.fleet_budget(4, 4, 2, 2, phase_surplus=64)
    assert budget == 128
    assert sizing.suggested_cap(budget) == math.ceil(128 * 1.25) + 1 == 161
    # Lighter-than-air craft drifting at an average of 15 m/s with no forecast:
    # C 5.1, about 21 elements per craft.
    cells = sizing.cells_per_craft(sizing.reach_km(15, 3600, 1800))
    assert 5.0 < cells < 5.1
    per_craft = sizing.fleet_budget(1, cells, 2, 2)
    assert per_craft == 21


def test_the_cap_always_leaves_room_for_the_canary() -> None:
    assert sizing.suggested_cap(0) == 1
    assert sizing.suggested_cap(1, margin=1.0) == 2
    with pytest.raises(ValueError):
        sizing.suggested_cap(10, margin=0.5)
    with pytest.raises(ValueError):
        sizing.fleet_budget(1, 1, 0, 2)


def test_cell_geometry_matches_the_constants_at_mid_latitudes() -> None:
    h3 = pytest.importorskip("h3")
    assert int(h3.__version__.split(".")[0]) >= 4
    area, perimeter = sizing.cell_geometry(33.4, -104.5)
    assert abs(area - sizing.RES3_MEAN_AREA_KM2) / sizing.RES3_MEAN_AREA_KM2 < 0.15
    assert abs(perimeter - sizing.RES3_MEAN_PERIMETER_KM) / sizing.RES3_MEAN_PERIMETER_KM < 0.15
