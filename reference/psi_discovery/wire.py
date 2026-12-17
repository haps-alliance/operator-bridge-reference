"""Wire-format helpers shared by the exchange and the HTTP adapter.

Appendix D is normative for message *structure*, and this is where the reference
meets it. `timestamp` and `server_time` are RFC 3339 date-times on the wire even
though every internal computation uses a Unix integer — a divergence that costs
nothing to get right and is invisible until a counterparty's schema validator
rejects a message that otherwise verifies.
"""
from __future__ import annotations

import datetime as _dt
import re

_RFC3339 = re.compile(
    r"\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})\Z")


def to_rfc3339(unix_seconds: int) -> str:
    """UTC, second precision, `Z` suffix — one rendering, so digests over a message
    body do not depend on which of several legal spellings a party chose."""
    return _dt.datetime.fromtimestamp(unix_seconds, _dt.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def from_rfc3339(text: str) -> int:
    """Parse, refusing anything the grammar does not generate.

    Offsets other than `Z` are accepted on input because Appendix D's
    `format: date-time` permits them and a receiver that refused one would be
    rejecting a conforming peer — but this implementation only ever emits `Z`.
    """
    if not isinstance(text, str) or not _RFC3339.match(text):
        raise ValueError(f"not an RFC 3339 date-time: {text!r}")
    return int(_dt.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


# -- element encoding (Appendix D) ------------------------------------------
#
# Appendix D pins the double-encrypted and group-element fields as unpadded
# base64url: 43 characters for a 32-byte ristretto255 encoding, 22 for a 16-byte
# digest. Hex is not an accepted spelling of either, so a party that emits it
# fails round 1 against every conforming peer in both directions -- and, because
# `bytes.fromhex` throws on `-` and `_`, answers a conforming *sender* with
# `500 INTERNAL_ERROR (retryable)` rather than a code naming the disagreement.
#
# Decoding re-encodes and compares rather than trusting the decoder. Python's
# base64 silently accepts non-canonical trailing bits -- a 43-character string
# whose final character carries a non-zero remainder decodes to the same 32 bytes
# as its canonical spelling. Two spellings of one value is one value too many
# where a digest is the comparison.

import base64 as _base64

#: 64 is not a wire field: it is the §8 signature encoding, which §8.1's
#: introductions carry in an index rather than in a header. Same decoder, because
#: the non-canonical spelling it refuses is the same defect either way.
B64U_LEN = {32: 43, 16: 22, 64: 86}


def b64u(raw: bytes) -> str:
    """Unpadded base64url, the only spelling this implementation emits."""
    return _base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unb64u(text: object, *, expect: int | None = None) -> bytes:
    """Parse unpadded base64url, refusing every non-canonical spelling.

    Raises `ValueError`; callers at a protocol boundary map that to
    `MALFORMED_REQUEST` -- §7.6 stage 2, "bad base64". An *encoding* that parses
    but is not a group element is a different failure at a different stage
    (`ELEMENT_INVALID`, stage 9), and the two must not collapse into one code.
    """
    if not isinstance(text, str):
        raise ValueError(f"expected a base64url string, got {type(text).__name__}")
    if expect is not None and len(text) != B64U_LEN[expect]:
        raise ValueError(
            f"expected {B64U_LEN[expect]} base64url characters for {expect} bytes, "
            f"got {len(text)}")
    try:
        raw = _base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception:
        raise ValueError(f"not base64url: {text!r}") from None
    if b64u(raw) != text:
        raise ValueError(
            f"non-canonical base64url: {text!r} carries trailing bits that "
            f"re-encode as {b64u(raw)!r}")
    if expect is not None and len(raw) != expect:
        raise ValueError(f"expected {expect} bytes, decoded {len(raw)}")
    return raw
