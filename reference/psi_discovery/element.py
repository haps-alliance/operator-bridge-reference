"""§3.1 — element strings, §4's band index, and the buckets a window covers.

An element identifies one cell of airspace for one hour of time. It is the only
thing that ever reaches the wire in hashed form, so every rule here is
byte-exact by necessity: two implementations that render the same airspace
differently produce disjoint element spaces and match nothing, while reporting
a perfectly healthy exchange.
"""
from __future__ import annotations

import math
import re

from .params import SharedParameters

#: §3.1 — one character of namespace. `d` is a declared airspace element, `k`
#: the canary. [hatm.v1.encoding.ELEMENT] forbids the two overlapping; they
#: cannot even collide by shape, since the canary carries a pair id and a cycle
#: where a declared element carries a cell, a band and a bucket.
KIND_DECLARED = "d"
KIND_CANARY = "k"

_DECIMAL = r"(0|[1-9][0-9]*)"
#: An H3 resolution-3 index is always 15 lowercase hexadecimal characters in
#: h3's canonical rendering. Anchored, so a 16-character zero-padded spelling,
#: a mixed-case or a `0x`-prefixed index is refused here rather than hashing
#: into a space nobody else occupies.
_H3 = r"[0-9a-f]{15}"
_OPERATOR = r"[a-z0-9](?:[a-z0-9-]{1,30}[a-z0-9])"

_H3_RE = re.compile(rf"\A{_H3}\Z")
DECLARED_RE = re.compile(rf"\A{KIND_DECLARED}:{_H3}:{_DECIMAL}:{_DECIMAL}\Z")
CANARY_RE = re.compile(rf"\A{KIND_CANARY}:{_OPERATOR}~{_OPERATOR}:{_DECIMAL}\Z")


def _natural(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field} must be a non-negative int, got {value!r}")
    return value


def band_index(height_m: float, params: SharedParameters) -> int:
    """§4 — `band_index = floor(height_m / band_width_m)`, on WGS84 ellipsoidal height.

    Refuses a negative result rather than rendering one. §3.1 gives the band
    field **no sign**, so a negative band is not expressible in the grammar at
    all — and it is reachable arithmetically, since ellipsoidal height is
    negative across much of the ocean. A craft producing one is either below
    the §4 altitude floor and out of scope, or the height came from the wrong
    datum; both are faults to raise, not values to encode.
    """
    if not math.isfinite(height_m):
        raise ValueError(f"height_m must be finite, got {height_m!r}")
    index = math.floor(height_m / params.band_width_m)
    if index < 0:
        raise ValueError(
            f"height_m={height_m!r} gives band {index}, which §3.1 cannot express. "
            f"Either the craft is below the §4 altitude floor and out of scope, or "
            f"the height is not WGS84 ellipsoidal [hatm.v1.spatial.HEIGHT_DATUM]."
        )
    return index


def bucket_of(unix_time: float, params: SharedParameters) -> int:
    """§3.1 [hatm.v1.encoding.TIME_BUCKET] — `floor(t / bucket_width_s)`, POSIX seconds."""
    if unix_time < 0:
        raise ValueError(f"unix_time must be non-negative, got {unix_time!r}")
    return int(unix_time // params.bucket_width_s)


def buckets_for_window(cycle: int, interval_s: int, horizon_s: int,
                       bucket_width_s: int) -> list[int]:
    """§4.1 [hatm.v1.spatial.COVERAGE] — every bucket whose hour intersects the
    window `[cycle × interval_s, cycle × interval_s + horizon_s)`.

    Anchored at the interval start rather than the send moment, so a
    declaration prepared before the boundary stays exact, and so both parties of
    a pair compute the identical bucket list for a shared cycle — which is what
    removes the straddle case from the detection guarantee.
    """
    for name, value in (("cycle", cycle), ("interval_s", interval_s),
                        ("horizon_s", horizon_s), ("bucket_width_s", bucket_width_s)):
        _natural(value, name)
    if not (interval_s and horizon_s and bucket_width_s):
        raise ValueError("interval_s, horizon_s and bucket_width_s must be positive")
    start = cycle * interval_s
    end = start + horizon_s                       # exclusive
    first = start // bucket_width_s
    last = (end - 1) // bucket_width_s
    return list(range(first, last + 1))


def element(h3_index: str, band: int, bucket: int,
            params: SharedParameters | None = None) -> str:
    """Render one declared element string, `d:<cell>:<band>:<bucket>`.

    Every argument is validated: see the module docstring. `params` is
    accepted for symmetry with the callers that hold one; nothing about the
    rendering depends on it now that buckets are absolute.
    """
    if not isinstance(h3_index, str) or not _H3_RE.match(h3_index):
        raise ValueError(
            f"h3_index must be exactly 15 lowercase hexadecimal characters, got "
            f"{h3_index!r}"
        )
    return (f"{KIND_DECLARED}:{h3_index}:{_natural(band, 'band')}:"
            f"{_natural(bucket, 'bucket')}")


def parse(element_string: str) -> tuple:
    """Inverse of `element` / `canary.canary_string`, refusing anything the
    grammar does not generate.

    Returns `("d", cell, band, bucket)` or `("k", pair_id, cycle)`. Strict on
    round-trip because a permissive parser is how one implementation starts
    accepting elements another would never emit — leading zeros, uppercase hex,
    a signed band — and the divergence then shows up as a missing match rather
    than as an error.
    """
    if not isinstance(element_string, str):
        raise ValueError(f"not an element string: {element_string!r}")
    if DECLARED_RE.match(element_string):
        kind, cell, band, bucket = element_string.split(":")
        return kind, cell, int(band), int(bucket)
    if CANARY_RE.match(element_string):
        kind, pair, cycle = element_string.split(":")
        return kind, pair, int(cycle)
    raise ValueError(f"not a well-formed element string: {element_string!r}")
