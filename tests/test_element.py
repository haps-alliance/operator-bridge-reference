"""§3.1 element strings, the buckets a window covers, and §4's band index."""
from __future__ import annotations

import pytest

from psi_discovery.element import (
    KIND_CANARY, KIND_DECLARED, band_index, bucket_of, buckets_for_window, element,
    parse,
)
from psi_discovery.pairs import pair_id
from psi_discovery.params import SharedParameters

P = SharedParameters()
CELL = "832a10fffffffff"
PAIR = pair_id("alpha", "bravo")


def test_the_grammar_is_d_cell_band_bucket() -> None:
    assert element(CELL, 16, 0) == f"d:{CELL}:16:0"
    assert element(CELL, 0, 0) == f"d:{CELL}:0:0"


def test_round_trip_the_declared_shape() -> None:
    s = element(CELL, 16, 482_136)
    assert parse(s) == (KIND_DECLARED, CELL, 16, 482_136)


def test_round_trip_the_canary_shape() -> None:
    """`canary_string`'s own grammar, `k:<pair_id>:<cycle>` -- built here from
    `pair_id` alone, without depending on `canary.py`, since it is `element.py`'s
    `CANARY_RE`/`parse` this test is pinning."""
    s = f"{KIND_CANARY}:{PAIR}:5785633"
    assert parse(s) == (KIND_CANARY, PAIR, 5785633)


def test_the_two_namespaces_do_not_overlap() -> None:
    """[hatm.v1.encoding.ELEMENT] -- a craft is declared only under `d`, and the
    canary exists only under `k`; the two must never collide by shape."""
    assert element(CELL, 0, 0) != f"{KIND_CANARY}:{PAIR}:0"


def test_the_h3_index_must_be_exactly_fifteen_hex_characters() -> None:
    assert element(CELL, 0, 0)                      # 15 chars: accepted
    with pytest.raises(ValueError, match="15 lowercase hexadecimal"):
        element("0" + CELL, 0, 0)                    # 16-char zero-padded
    with pytest.raises(ValueError, match="15 lowercase hexadecimal"):
        element(CELL[:-1], 0, 0)                      # 14 chars
    with pytest.raises(ValueError, match="15 lowercase hexadecimal"):
        element(CELL.upper(), 0, 0)                   # uppercase


def test_band_index_is_floor_of_height_over_width() -> None:
    assert band_index(20_000.0, P) == 20
    assert band_index(19_999.0, P) == 19             # one side of the band-20 edge
    assert band_index(19_500.0, P) == 19             # exactly half a band: floor, not round
    assert band_index(0.0, P) == 0


def test_a_negative_band_is_refused_rather_than_rendered() -> None:
    """§3.1 gives the band field no sign, and ellipsoidal height goes negative
    across much of the ocean -- reachable arithmetic, not a hypothetical."""
    with pytest.raises(ValueError, match="cannot express"):
        band_index(-106.0, P)


def test_bucket_of_is_floor_of_time_over_width() -> None:
    assert bucket_of(1_735_689_900, P) == 1_735_689_900 // 3600
    assert bucket_of(0, P) == 0
    with pytest.raises(ValueError, match="non-negative"):
        bucket_of(-1, P)


def test_buckets_for_window_the_suites_own_cycle() -> None:
    """§1.7's worked example: cycle 5,785,633 at the default 300 s interval."""
    assert buckets_for_window(5_785_633, 300, 3600, 3600) == [482_136, 482_137]


def test_buckets_for_window_starting_on_a_bucket_boundary_is_one_bucket() -> None:
    cycle = 1_735_689_600 // 300               # cycle_start is a multiple of 3600
    assert buckets_for_window(cycle, 300, 3600, 3600) == [482_136]


def test_buckets_for_window_a_longer_horizon_is_three_buckets() -> None:
    assert buckets_for_window(5_785_633, 300, 7200, 3600) == [482_136, 482_137, 482_138]


def test_the_parser_refuses_what_the_renderer_never_emits() -> None:
    """A permissive parser is how one side accepts what the other never sends."""
    for bad in (
        f"{CELL}:16:0",                 # no kind
        f"x:{CELL}:16:0",               # unknown kind
        f"d:{CELL.upper()}:16:0",       # uppercase hex
        f"d:0{CELL}:16:0",              # 16-char zero-padded index
        f"d:{CELL[:-1]}:16:0",          # 14-char index
        f"d:{CELL}:016:0",              # leading zero on band
        f"d:{CELL}:-1:0",               # signed band
        f"d:{CELL}:16",                 # no bucket
        f"d:{CELL}:16:0:0",             # too many fields
        f"k:{PAIR}",                    # canary missing the cycle
        f"k:{PAIR}:01",                 # canary with a leading-zero cycle
        f"k:alpha:5785633",             # canary pair missing the tilde
        "",
    ):
        with pytest.raises(ValueError):
            parse(bad)


def test_the_parser_does_not_police_pair_sort_order() -> None:
    """`parse` is a grammar-level destructurer keyed on shape alone; whether the
    two operator ids are sorted is `canary.canary_string`'s concern (§6.2), not
    `element.py`'s -- an unsorted pair is a well-formed string this parser must
    still round-trip, or a caller cannot even inspect what it received."""
    assert parse(f"k:bravo~alpha:5785633") == (KIND_CANARY, "bravo~alpha", 5_785_633)


def test_parse_refuses_a_non_string() -> None:
    with pytest.raises(ValueError, match="not an element string"):
        parse(None)                     # type: ignore[arg-type]
