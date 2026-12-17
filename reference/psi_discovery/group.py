"""§2 — the group, the hash into it, and the per-session scalar.

ristretto255 (RFC 9496) is a prime-order group built over edwards25519. The
cofactor matters here more than in most protocols: this exchange reduces to
"do these two encoded points compare equal?", so a group in which one logical
point has several valid encodings would let two parties hold the same element and
compare unequal — a wrong empty intersection that looks like a healthy exchange.
Ristretto quotients that away: one element, one 32-byte encoding, equality is
byte equality. That is why [hatm.v1.crypto.GROUP] forbids raw X25519 and makes
the group non-negotiable.

Nothing in this module is original. The group is RFC 9496, the hash-to-group is
RFC 9380's `ristretto255_XMD:SHA-512_R255MAP_RO_`. What is ours — and therefore
what needs pinning — is the domain separation tag, which binds the parameter
digest (§3.2).
"""
from __future__ import annotations

import hashlib

from rbcl import (
    crypto_core_ristretto255_from_hash,
    crypto_core_ristretto255_is_valid_point,
    crypto_core_ristretto255_scalar_random,
    crypto_core_ristretto255_scalar_reduce,
    crypto_scalarmult_ristretto255,
)

from .params import SharedParameters

ELEMENT_BYTES = 32          # canonical ristretto255 encoding
SCALAR_BYTES = 32
UNIFORM_BYTES = 64          # RFC 9380 hash-to-group and scalar reduction input
DOUBLE_ENCRYPTED_BYTES = 16  # §2 — first 16 bytes of SHA-256 of the encoding

#: The all-zero encoding is the group identity. [hatm.v1.flow.VALIDATE]
#: requires refusing it explicitly, because a common library validation routine
#: accepts it — and an identity element sent by a peer reveals whether any of our
#: elements equals it under every scalar, since k·identity = identity.
IDENTITY = bytes(ELEMENT_BYTES)


def expand_message_xmd(msg: bytes, dst: bytes, length: int) -> bytes:
    """RFC 9380 §5.3.1 with SHA-512 (b_in_bytes=64, s_in_bytes=128).

    Written out rather than imported because no maintained Python library exposes
    it standalone, and because it is one of the few places where an off-by-one in
    the counter or a missing I2OSP would produce plausible-looking bytes that no
    other implementation reproduces.
    """
    b_in_bytes, s_in_bytes = 64, 128
    if len(dst) > 255:
        raise ValueError("DST longer than 255 bytes; RFC 9380 requires hashing it")
    ell = (length + b_in_bytes - 1) // b_in_bytes
    if ell > 255 or length > 65535:
        raise ValueError("expand_message_xmd: length out of range")

    dst_prime = dst + len(dst).to_bytes(1, "big")
    z_pad = bytes(s_in_bytes)
    l_i_b_str = length.to_bytes(2, "big")

    b_0 = hashlib.sha512(z_pad + msg + l_i_b_str + b"\x00" + dst_prime).digest()
    b_1 = hashlib.sha512(b_0 + b"\x01" + dst_prime).digest()

    out = bytearray(b_1)
    prev = b_1
    for i in range(2, ell + 1):
        strxor = bytes(a ^ b for a, b in zip(b_0, prev))
        prev = hashlib.sha512(strxor + bytes([i]) + dst_prime).digest()
        out += prev
    return bytes(out[:length])


def hash_to_group(element_string: str, params: SharedParameters) -> bytes:
    """§3.1 [hatm.v1.encoding.ELEMENT] — H(element_string) under the §3.2 DST.

    The DST carries `params_digest`, so a party operating with different shared
    parameters hashes the same airspace into a different group element and matches
    nothing. That is the intended, load-bearing consequence of §3.2.
    """
    uniform = expand_message_xmd(
        element_string.encode("utf-8"), params.dst(), UNIFORM_BYTES
    )
    return crypto_core_ristretto255_from_hash(uniform)


def random_scalar() -> bytes:
    """§2 [hatm.v1.crypto.SCALAR_PER_SESSION] — a fresh scalar for one session.

    Drawn from libsodium's CSPRNG, already reduced mod L. Used for both of a
    party's rounds in the session and for nothing else, and destroyed when the
    session closes: no key exists afterwards that could unblind a recorded
    declaration, and no two peers ever see one party's elements under the same
    blinding.
    """
    return crypto_core_ristretto255_scalar_random()


def scalar_from_uniform(uniform: bytes) -> bytes:
    """The other construction §2 permits: 64 uniform bytes, wide-reduced mod L.

    Kept for the vector generator, whose worked exchange must be reproducible
    and therefore states the 64 bytes it reduced. Reducing a 32-byte value
    instead would bias the scalar; the wide reduction is what RFC 9496 §4
    expects.
    """
    if len(uniform) != UNIFORM_BYTES:
        raise ValueError(f"expected {UNIFORM_BYTES} uniform bytes, got {len(uniform)}")
    return crypto_core_ristretto255_scalar_reduce(uniform)


def validate_point(point: bytes) -> None:
    """§6.5 [hatm.v1.flow.VALIDATE] — a canonical encoding that is not the identity.

    Separate from `encrypt` so a receiver can run it at evaluation stage 9,
    before deciding whether it can serve a declaration at all (stage 10).
    """
    if len(point) != ELEMENT_BYTES:
        raise ValueError(f"point must be {ELEMENT_BYTES} bytes, got {len(point)}")
    if point == IDENTITY:
        raise ValueError("refusing the identity element [hatm.v1.flow.VALIDATE]")
    if not crypto_core_ristretto255_is_valid_point(point):
        raise ValueError("not a canonical ristretto255 encoding (ELEMENT_INVALID)")


def encrypt(point: bytes, scalar: bytes) -> bytes:
    """`E_k(x) = k · H(x)` — scalar multiplication, which commutes.

    Commutativity is the whole construction: E_a(E_b(x)) == E_b(E_a(x)), so both
    parties reach the same double-encrypted value for a shared element without
    either learning the other's scalar.
    """
    validate_point(point)
    return crypto_scalarmult_ristretto255(scalar, point)


def double_encrypted(point: bytes) -> bytes:
    """§2 — the wire form of a twice-encrypted element: SHA-256 truncated to 16 bytes.

    Truncation is safe here because the value is only ever compared for equality
    against a set bounded by the declaration cap; it is not a commitment and
    nothing is recovered from it.
    """
    if len(point) != ELEMENT_BYTES:
        raise ValueError(f"point must be {ELEMENT_BYTES} bytes, got {len(point)}")
    return hashlib.sha256(point).digest()[:DOUBLE_ENCRYPTED_BYTES]
