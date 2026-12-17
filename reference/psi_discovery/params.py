"""§3.2 — domain separation and parameter binding.

`params_digest` is computed over an **explicitly enumerated, ordered field list**
[hatm.v1.encoding.PARAMS_DIGEST], never over "the parameter block" as a
document. The list is closed: adding a field is a wire change, and changing a
value requires an agreed effective cycle [hatm.v1.meta.PARAM_CHANGE].

The digest feeds the hash domain-separation tag, so two parties whose parameters
differ hash into disjoint element spaces and every comparison between them
fails. That is the intended behaviour — a loud first-cycle failure rather than a
silent, plausible-looking empty intersection — and it is why the rendering below
is byte-exact rather than merely conventional.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

#: §3.2 — every digest in this document is the first 8 bytes of a SHA-256,
#: rendered as 16 lowercase hexadecimal characters.
DIGEST_BYTES = 8

#: §2 — the domain separation tag is this prefix concatenated with params_digest.
DST_PREFIX = "HATM-PSI-v1.0:"

#: §2 — the RFC 9380 suite. Named separately from the DST by the spec's own table.
HASH_TO_GROUP_SUITE = "ristretto255_XMD:SHA-512_R255MAP_RO_"

BAND_DATUM = "wgs84_ellipsoidal"
WIRE_VERSION = "1.0"

#: §3.2.1 — the closed, ordered field list. Tests hold `lines()` to exactly this.
FIELD_ORDER = ("wire_version", "h3_resolution", "band_width_m", "band_datum",
               "alt_uncertainty_floor_m", "horizon_s", "bucket_width_s")


def digest16(data: bytes) -> str:
    """`hex( SHA-256(data)[0..8] )` — the one digest construction in the spec."""
    return hashlib.sha256(data).digest()[:DIGEST_BYTES].hex()


def _int(value: object, field: str) -> str:
    """Decimal integer, no leading zeros, no sign.

    [hatm.v1.encoding.NOT_REPRESENTABLE]: a value that is not an integer cannot
    be rendered *exactly* by this row's encoding, so it is refused here rather
    than rounded. `1219.2` rendered as `1219` would give two parties the same
    `params_digest` and different bands — the one failure the digest exists to
    make impossible.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"{field}: must be an int, got {value!r} ({type(value).__name__}); "
            f"§3.2.1 renders this row as a decimal integer and "
            f"[hatm.v1.encoding.NOT_REPRESENTABLE] forbids rounding to fit"
        )
    if value < 0:
        raise ValueError(f"{field}: must not be negative, got {value}")
    return str(value)


@dataclass(frozen=True)
class SharedParameters:
    """The shared-parameter block of Appendix B, in §3.2.1's order.

    Frozen because a mid-run change would silently move the party into a
    different element space; a parameter change is an agreed effective cycle
    [hatm.v1.meta.PARAM_CHANGE], not a mutation.
    """

    wire_version: str = WIRE_VERSION
    h3_resolution: int = 3
    band_width_m: int = 1000
    band_datum: str = BAND_DATUM
    alt_uncertainty_floor_m: int = 150
    horizon_s: int = 3600
    bucket_width_s: int = 3600

    def __post_init__(self) -> None:
        if self.band_datum != BAND_DATUM:
            raise ValueError(
                f"band_datum must be {BAND_DATUM!r} — v1.0 declares WGS84 "
                f"ellipsoidal height [hatm.v1.spatial.HEIGHT_DATUM]"
            )
        # Render every integer row once here, so a party with an unrenderable
        # value refuses to *construct* its parameters rather than failing later.
        for field in ("h3_resolution", "band_width_m", "alt_uncertainty_floor_m",
                      "horizon_s", "bucket_width_s"):
            _int(getattr(self, field), field)
        if self.band_width_m <= 0:
            raise ValueError("band_width_m must be positive")
        if self.bucket_width_s <= 0 or self.horizon_s <= 0:
            raise ValueError("horizon_s and bucket_width_s must be positive")
        if self.horizon_s % self.bucket_width_s:
            raise ValueError(
                f"horizon_s ({self.horizon_s}) must be a positive multiple of "
                f"bucket_width_s ({self.bucket_width_s}) — §3.2.1"
            )

    # -- §3.2.1 --------------------------------------------------------------

    def lines(self) -> list[str]:
        """The rendered `key=value` lines, in the order the field list fixes."""
        return [
            f"wire_version={self.wire_version}",
            f"h3_resolution={_int(self.h3_resolution, 'h3_resolution')}",
            f"band_width_m={_int(self.band_width_m, 'band_width_m')}",
            f"band_datum={self.band_datum}",
            f"alt_uncertainty_floor_m="
            f"{_int(self.alt_uncertainty_floor_m, 'alt_uncertainty_floor_m')}",
            f"horizon_s={_int(self.horizon_s, 'horizon_s')}",
            f"bucket_width_s={_int(self.bucket_width_s, 'bucket_width_s')}",
        ]

    def rendered(self) -> bytes:
        """The digest input: lines joined by a single \\n, no trailing newline, UTF-8."""
        return "\n".join(self.lines()).encode("utf-8")

    def params_digest(self) -> str:
        return digest16(self.rendered())

    def dst(self) -> bytes:
        """§2 — the hash-to-group domain separation tag."""
        return (DST_PREFIX + self.params_digest()).encode("utf-8")
