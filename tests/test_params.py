"""§3.2.1 — the digest input is byte-exact or it is nothing."""
from __future__ import annotations

import dataclasses
import hashlib

import pytest

from psi_discovery.params import FIELD_ORDER, SharedParameters, digest16


def test_the_field_list_is_closed_and_ordered() -> None:
    keys = [line.split("=", 1)[0] for line in SharedParameters().lines()]
    assert keys == list(FIELD_ORDER) == [
        "wire_version", "h3_resolution", "band_width_m", "band_datum",
        "alt_uncertainty_floor_m", "horizon_s", "bucket_width_s",
    ]
    # The dataclass carries exactly these seven fields -- nothing extra hiding
    # in a default that `lines()` happens not to render.
    assert [f.name for f in dataclasses.fields(SharedParameters)] == list(FIELD_ORDER)


def test_the_rendering_is_exact() -> None:
    """§3.2.1's worked example, reproduced from the specification verbatim."""
    assert SharedParameters().rendered() == (
        b"wire_version=1.0\n"
        b"h3_resolution=3\n"
        b"band_width_m=1000\n"
        b"band_datum=wgs84_ellipsoidal\n"
        b"alt_uncertainty_floor_m=150\n"
        b"horizon_s=3600\n"
        b"bucket_width_s=3600"
    )


def test_no_trailing_newline() -> None:
    """A trailing newline is the classic silent divergence in a line-joined digest."""
    assert not SharedParameters().rendered().endswith(b"\n")


def test_digest_is_sixteen_lowercase_hex_of_the_first_eight_bytes() -> None:
    p = SharedParameters()
    assert p.params_digest() == hashlib.sha256(p.rendered()).digest()[:8].hex()
    assert len(p.params_digest()) == 16


def test_the_default_digest_matches_the_specification() -> None:
    """§1.7 and §3.2.1's worked example: this is the number every element hash
    in Appendix A depends on."""
    assert SharedParameters().params_digest() == "31bad0235353d93c"


def test_the_dst_is_the_prefix_and_the_digest() -> None:
    p = SharedParameters()
    assert p.dst() == b"HATM-PSI-v1.0:" + p.params_digest().encode()
    assert p.dst() == b"HATM-PSI-v1.0:31bad0235353d93c"


def test_any_field_change_changes_the_digest() -> None:
    """The consequence §3.2.1 calls load-bearing: mismatched parties never match."""
    base = SharedParameters().params_digest()
    for kw in (
        {"wire_version": "1.1"},
        {"h3_resolution": 4},
        {"band_width_m": 2000},
        {"alt_uncertainty_floor_m": 151},
        {"horizon_s": 7200},                          # still a multiple of 3600
        {"horizon_s": 1800, "bucket_width_s": 1800},
        {"bucket_width_s": 1800},                      # 3600 / 1800 still divides
    ):
        assert SharedParameters(**kw).params_digest() != base, kw


def test_float_band_width_m_is_refused() -> None:
    """[hatm.v1.encoding.NOT_REPRESENTABLE] -- a value that cannot be rendered
    *exactly* by its row's encoding must be refused, not rounded. `1000.0`
    rendered as `1000` would give two parties the same `params_digest` while
    one of them silently bands on a different width."""
    with pytest.raises(ValueError, match="must be an int"):
        SharedParameters(band_width_m=1000.0)


def test_a_bool_is_not_an_int_either() -> None:
    """`isinstance(True, int)` is true in Python; the renderer must not be fooled."""
    with pytest.raises(ValueError, match="must be an int"):
        SharedParameters(h3_resolution=True)


def test_bucket_width_s_not_dividing_horizon_s_is_refused() -> None:
    with pytest.raises(ValueError, match="positive multiple"):
        SharedParameters(horizon_s=3600, bucket_width_s=7000)
    assert SharedParameters(horizon_s=3600, bucket_width_s=1800).bucket_width_s == 1800


def test_the_datum_is_not_a_choice() -> None:
    with pytest.raises(ValueError, match="wgs84_ellipsoidal"):
        SharedParameters(band_datum="msl")


def test_negative_and_zero_values_are_refused() -> None:
    with pytest.raises(ValueError):
        SharedParameters(band_width_m=-1)
    with pytest.raises(ValueError):
        SharedParameters(band_width_m=0)
    with pytest.raises(ValueError):
        SharedParameters(horizon_s=0)
    with pytest.raises(ValueError):
        SharedParameters(bucket_width_s=0)
