"""§2 — the group, the hash into it, and the per-session scalar.

These tests cover the protocol's own properties: commutativity, domain
separation, and identity/non-canonical rejection. The standard behaviour
underneath -- `expand_message_xmd` and the ristretto255 one-way map -- is
pinned against published vectors in `test_rfc_vectors.py`.
"""
from __future__ import annotations

import pytest

from psi_discovery.group import (
    ELEMENT_BYTES, IDENTITY, SCALAR_BYTES, UNIFORM_BYTES, double_encrypted, encrypt,
    expand_message_xmd, hash_to_group, random_scalar, scalar_from_uniform,
)
from psi_discovery.params import SharedParameters

P = SharedParameters()
EL = "d:832a10fffffffff:16:0"


def test_encryption_commutes() -> None:
    """The whole construction: both parties reach the same value from either order."""
    a, b = random_scalar(), random_scalar()
    x = hash_to_group(EL, P)
    assert encrypt(encrypt(x, a), b) == encrypt(encrypt(x, b), a)


def test_random_scalar_is_thirty_two_bytes_and_not_constant() -> None:
    a, b = random_scalar(), random_scalar()
    assert len(a) == len(b) == SCALAR_BYTES
    assert a != b


def test_scalar_from_uniform_is_deterministic() -> None:
    """§2 permits a scalar drawn as 64 uniform bytes, wide-reduced mod L -- kept
    so the vector generator's worked exchange is reproducible. Reducing the same
    64 bytes twice must give the same scalar."""
    uniform = bytes(range(64))
    assert scalar_from_uniform(uniform) == scalar_from_uniform(uniform)
    assert len(scalar_from_uniform(uniform)) == SCALAR_BYTES


def test_scalar_from_uniform_differs_for_different_input() -> None:
    assert scalar_from_uniform(bytes(range(64))) != scalar_from_uniform(
        bytes(range(64, 128)))


def test_scalar_from_uniform_refuses_the_wrong_length() -> None:
    with pytest.raises(ValueError, match=f"{UNIFORM_BYTES}"):
        scalar_from_uniform(b"too-short")


def test_the_dst_separates_parameter_sets() -> None:
    """§3.2's load-bearing consequence, exercised rather than asserted.

    Two parties differing in any shared parameter hash the same airspace to
    different points, so every comparison fails -- the loud first-cycle failure
    the design prefers to a plausible-looking empty intersection.
    """
    other = SharedParameters(alt_uncertainty_floor_m=151)
    assert P.params_digest() != other.params_digest()
    assert hash_to_group(EL, P) != hash_to_group(EL, other)


def test_distinct_elements_hash_distinctly() -> None:
    assert hash_to_group("d:832a10fffffffff:16:0", P) != hash_to_group(
        "k:alpha~bravo:16", P)


def test_the_identity_element_is_refused() -> None:
    """[hatm.v1.flow.VALIDATE] -- k times the identity is the identity, so a
    peer sending it learns whether any of our elements matches it under every
    scalar. A common library validation routine accepts it."""
    with pytest.raises(ValueError, match="identity"):
        encrypt(IDENTITY, random_scalar())


def test_a_non_canonical_encoding_is_refused() -> None:
    with pytest.raises(ValueError, match="canonical|ELEMENT_INVALID"):
        encrypt(b"\xff" * ELEMENT_BYTES, random_scalar())


def test_encrypt_refuses_the_wrong_length() -> None:
    with pytest.raises(ValueError, match=f"{ELEMENT_BYTES}"):
        encrypt(b"\x01" * (ELEMENT_BYTES - 1), random_scalar())


def test_double_encrypted_is_sixteen_bytes() -> None:
    x = hash_to_group(EL, P)
    assert len(double_encrypted(x)) == 16


def test_double_encrypted_refuses_the_wrong_length() -> None:
    with pytest.raises(ValueError, match=f"{ELEMENT_BYTES}"):
        double_encrypted(b"\x01" * 16)


def test_expand_message_xmd_is_deterministic_and_sized() -> None:
    for n in (32, 64, 128):
        assert len(expand_message_xmd(b"msg", b"DST", n)) == n
    assert expand_message_xmd(b"m", b"D", 64) == expand_message_xmd(b"m", b"D", 64)
    assert expand_message_xmd(b"m", b"D", 64) != expand_message_xmd(b"m", b"E", 64)


def test_expand_message_xmd_refuses_an_overlong_dst() -> None:
    with pytest.raises(ValueError, match="255"):
        expand_message_xmd(b"m", b"D" * 256, 64)


# Published vectors for both primitives live in `test_rfc_vectors.py`:
# RFC 9380 Appendix K.3 for `expand_message_xmd`, RFC 9496 Appendix A for the
# group and its one-way map. The tests above establish the protocol's own
# properties -- commutativity, domain separation -- which no RFC covers,
# because the construction they belong to is ours.
