"""§5 of the authorization extension — the mutual set, its encoding, and the
digest that fires before elements."""
from __future__ import annotations

import hashlib

import pytest

from psi_discovery.scope import (
    INTL, ScopeBinding, mutual_set, scope_digest, set_encoding, validate_codes,
)

MV = "a" * 16


def test_the_mutual_set_is_the_intersection_plus_intl() -> None:
    assert mutual_set(["DE", "FR", "US"], ["FR", "US", "JP"]) == {"FR", "US", INTL}


def test_intl_is_present_even_with_no_overlap() -> None:
    """§5 — unconditionally. It is why a canary over open ocean always matches."""
    assert mutual_set(["DE"], ["JP"]) == {INTL}


def test_adding_intl_before_or_after_intersecting_is_the_same_set() -> None:
    """The phrasing invites the question; two implementations should not have to
    discover the answer against each other. (A ∪ {I}) ∩ (B ∪ {I}) == (A ∩ B) ∪ {I}."""
    a, b = {"DE", "FR"}, {"FR", "JP"}
    assert (a | {INTL}) & (b | {INTL}) == (a & b) | {INTL} == mutual_set(a, b)


def test_the_encoding_is_exactly_pinned() -> None:
    assert set_encoding({"US", "DE", INTL, "FR"}) == "DE,FR,INTL,US"


def test_sorting_is_by_code_point_which_puts_intl_between_in_and_iq() -> None:
    """Correct, and it looks wrong. Documented so nobody 'fixes' it."""
    assert set_encoding({"IQ", "IN", INTL}) == "IN,INTL,IQ"


def test_no_spaces_and_no_trailing_separator() -> None:
    e = set_encoding({"DE", "FR", INTL})
    assert " " not in e and not e.endswith(",")


def test_the_digest_is_the_encoding_the_pipe_and_the_mapping_version() -> None:
    m = {"FR", INTL}
    expected = hashlib.sha256(b"FR,INTL" + b"|" + MV.encode()).digest()[:8].hex()
    assert scope_digest(m, MV) == expected


def test_the_digest_moves_with_either_input() -> None:
    """Both halves matter: a jurisdiction change and a map change must both show."""
    base = scope_digest({"FR", INTL}, MV)
    assert scope_digest({"DE", INTL}, MV) != base
    assert scope_digest({"FR", INTL}, "b" * 16) != base


def test_an_annex_string_cannot_be_passed_as_the_mapping_version() -> None:
    """[hatm.v1.authz.MAPPING_PIN] — the computed value, never the expected one."""
    for bad in ("v3", "", "A" * 16, "a" * 15):
        with pytest.raises(ValueError, match="MAPPING_PIN|16 lowercase hex"):
            scope_digest({INTL}, bad)


def test_the_alphabet_is_enforced() -> None:
    for bad in (["de"], ["DEU"], ["D"], ["intl"], ["D1"], [""]):
        with pytest.raises(ValueError, match="CODE_ALPHABET"):
            validate_codes(bad)
    validate_codes(["DE", "FR", INTL])


def test_duplicates_are_refused() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        validate_codes(["FR", "FR"])


def test_a_wellformed_but_unassigned_code_is_caught_when_a_list_is_supplied() -> None:
    """The silent case: a cell whose only code no authority issues is undeclarable
    by every party, symmetrically, with both digests agreeing."""
    assigned = frozenset({"DE", "FR"})
    validate_codes(["FR", INTL], assigned=assigned)
    with pytest.raises(ValueError, match="not an assigned code"):
        validate_codes(["ZZ"], assigned=assigned)


class TestFilterBinding:
    """[hatm.v1.authz.FILTER_BINDING] — the one silent failure in this profile."""

    def test_a_binding_digests_the_m_it_holds(self) -> None:
        b = ScopeBinding(mutual=frozenset({"FR", INTL}), mapping_version=MV)
        assert b.digest() == scope_digest({"FR", INTL}, MV)

    def test_a_widened_jur_invalidates_a_prepared_declaration(self) -> None:
        """Prepared under M_old, offered in a cycle whose M is larger: the
        elements were filtered too tightly, so a craft's cell is silently
        withheld."""
        b = ScopeBinding(mutual=frozenset({"FR", INTL}), mapping_version=MV)
        assert not b.still_current({"FR", "DE", INTL}, MV)

    def test_a_narrowed_jur_invalidates_it_too(self) -> None:
        """The other direction: cells the authority has just de-authorized keep
        being declared while the digest attests compliance."""
        b = ScopeBinding(mutual=frozenset({"FR", "DE", INTL}), mapping_version=MV)
        assert not b.still_current({"FR", INTL}, MV)

    def test_a_new_map_invalidates_it_even_with_the_same_jurisdictions(self) -> None:
        b = ScopeBinding(mutual=frozenset({"FR", INTL}), mapping_version=MV)
        assert not b.still_current({"FR", INTL}, "b" * 16)

    def test_an_unchanged_binding_is_still_current(self) -> None:
        b = ScopeBinding(mutual=frozenset({"FR", INTL}), mapping_version=MV)
        assert b.still_current({"FR", INTL}, MV)
