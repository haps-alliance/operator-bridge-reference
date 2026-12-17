"""§5 sizing guidance, as code.

`size.CAP_PUBLISHED` makes the declaration cap a number each party publishes and
its sponsors judge. This module is the yardstick the specification hands them: the
elements a fleet needs, from its size, the cells one craft's occupancy volume
touches over the window, the bands it spans and the buckets the window intersects.
Nothing here is enforced on the wire — `Party` takes the published cap as given and
checks every declaration against it — so a party may size its cap any way it can
explain in its `coverage_policy` row. This is the explanation the specification
suggests.

The one non-obvious piece is `cells_per_craft`. For a craft whose position is known,
the sky it can occupy over the window is a disk of radius `r = v × (horizon +
staleness)`. The number of cells that disk touches, for a position random relative
to the grid, is `(A + P·r + π·r²) / A` with `A` the cell area and `P` its perimeter
— the area of the cell grown by the disk, over the area of the cell. It matches H3
resolution-3 cells to within 1 % in simulation. A single craft can exceed it by
about a third when it sits on a cell corner; a fleet's total concentrates near the
sum, which is why a fleet-average speed is the right input and a modest margin is
enough.
"""
from __future__ import annotations

import math

#: Mean resolution-3 cell geometry between 20° and 45° latitude, measured over
#: random H3 cells. A party operating elsewhere measures its own with
#: `cell_geometry`; cells shrink towards the poles.
RES3_MEAN_AREA_KM2 = 13_800.0
RES3_MEAN_PERIMETER_KM = 437.0

#: The customary margin over the fleet's need: about a quarter.
DEFAULT_MARGIN = 1.25


def reach_km(speed_mps: float, horizon_s: int, staleness_max_s: int) -> float:
    """How far a craft can move between its last fix and the end of the window."""
    if speed_mps < 0 or horizon_s <= 0 or staleness_max_s < 0:
        raise ValueError("speed must be non-negative, the horizon positive")
    return speed_mps * (horizon_s + staleness_max_s) / 1000.0


def cells_per_craft(reach_km: float, area_km2: float = RES3_MEAN_AREA_KM2,
                    perimeter_km: float = RES3_MEAN_PERIMETER_KM) -> float:
    """Expected cells touched by a disk of radius `reach_km`: `(A + P·r + π·r²) / A`.

    Use the cell count of the forecast volume instead when the party declares
    from one; then speed drops out, because the forecast already absorbed it."""
    if reach_km < 0 or area_km2 <= 0 or perimeter_km <= 0:
        raise ValueError("reach must be non-negative and the cell geometry positive")
    return (area_km2 + perimeter_km * reach_km + math.pi * reach_km * reach_km) / area_km2


def fleet_budget(fleet_size: int, cells: float, bands: int, buckets: int,
                 phase_surplus: int = 0) -> int:
    """`N × C × B × K + S`, rounded up: the elements the fleet needs, canary excluded.

    `phase_surplus` is the one craft that may be climbing or descending: its cells
    times its extra bands times the buckets."""
    if fleet_size < 0 or cells < 0 or bands < 1 or buckets < 1 or phase_surplus < 0:
        raise ValueError("fleet size, cells and surplus non-negative; bands and buckets positive")
    return math.ceil(fleet_size * cells * bands * buckets) + phase_surplus


def suggested_cap(budget: int, margin: float = DEFAULT_MARGIN) -> int:
    """The budget with a margin, plus one for the canary the cap always includes."""
    if budget < 0 or margin < 1:
        raise ValueError("budget non-negative, margin at least 1")
    return math.ceil(budget * margin) + 1


def cell_geometry(lat: float, lon: float, resolution: int = 3) -> tuple[float, float]:
    """Area in km² and perimeter in km of the cell containing a point, from H3.

    Average a few hundred random points over the operating region to get the
    constants `cells_per_craft` defaults to."""
    import h3  # a dependency of the vector generator; kept local so this module
    #          # imports without it for parties that supply their own geometry
    cell = h3.latlng_to_cell(lat, lon, resolution)
    ring = list(h3.cell_to_boundary(cell))
    perimeter = sum(h3.great_circle_distance(ring[i], ring[(i + 1) % len(ring)], unit="km")
                    for i in range(len(ring)))
    return h3.cell_area(cell, unit="km^2"), perimeter
