"""§6 of the authorization extension — the artifact loader, the pin, and the
border rule."""
from __future__ import annotations

import hashlib
import pathlib

import pytest

from psi_discovery.jurisdiction import (
    ArtifactInvalid, H3_RES3_CELL_COUNT, MappingIncomplete,
    OUT_OF_SCOPE_JURISDICTION, load,
)

# tests/authz/test_authz_jurisdiction.py -> authz -> tests -> v1 -> fixtures
FIXTURE = pathlib.Path(__file__).resolve().parent.parent.parent / "fixtures" / \
    "jurisdiction-fragment.txt"
RAW = FIXTURE.read_bytes()

INTL_ONLY = "830000fffffffff"
CA_INTL = "830001fffffffff"
DE_FR_INTL = "830002fffffffff"
FR_ONLY = "830003fffffffff"
DE_ONLY = "830004fffffffff"
JP_ONLY = "830005fffffffff"


def art():
    return load(RAW, allow_fragment=True)


def mutate(old: bytes, a: str, b: str) -> bytes:
    return old.replace(a.encode(), b.encode())


def test_the_res3_cell_count_matches_the_library_not_just_the_formula() -> None:
    """A wrong constant would make the totality check vacuous."""
    import h3
    cells = set()
    for res0 in h3.get_res0_cells():
        cells |= set(h3.cell_to_children(res0, 3))
    assert len(cells) == H3_RES3_CELL_COUNT == 2 + 120 * 7 ** 3


def test_the_digest_is_over_the_published_bytes() -> None:
    assert art().digest == hashlib.sha256(RAW).digest()[:8].hex()


def test_the_pin_refuses_a_mismatch() -> None:
    """[hatm.v1.authz.MAPPING_PIN] — the URI locates, the digest authenticates."""
    with pytest.raises(ArtifactInvalid, match="Refusing to prepare"):
        load(RAW, expected_digest="0" * 16, allow_fragment=True)
    load(RAW, expected_digest=art().digest, allow_fragment=True)


class TestBorderRule:
    """[hatm.v1.authz.BORDER_RULE] — declarable iff J∩M ≠ ∅ and J∩S ⊆ M."""

    def test_the_permissive_default_needs_only_one_authorized_jurisdiction(self) -> None:
        assert art().declarable(CA_INTL, {"INTL"})
        assert art().declarable(DE_ONLY, {"DE", "INTL"})

    def test_a_cell_touching_nothing_authorized_is_pruned(self) -> None:
        assert not art().declarable(JP_ONLY, {"DE", "INTL"})

    def test_intl_only_cells_are_always_declarable(self) -> None:
        """Why the canary sits over open ocean: INTL is in every M (§5)."""
        assert art().declarable(INTL_ONLY, {"INTL"})

    def test_the_spec_worked_example(self) -> None:
        """J = {DE,FR,INTL}, S = {FR}, M = {DE,INTL} → not declarable."""
        assert not art().declarable(DE_FR_INTL, {"DE", "INTL"})

    def test_the_same_cell_is_declarable_once_the_strict_state_is_in_m(self) -> None:
        assert art().declarable(DE_FR_INTL, {"DE", "FR", "INTL"})

    def test_an_override_binds_even_when_its_own_state_is_absent_from_m(self) -> None:
        """That is the point of it: a state preventing disclosure of presence in
        its territory to a pair it has not authorized."""
        a = art()
        assert "FR" in a.strict
        assert not a.declarable(FR_ONLY, {"INTL"})

    def test_without_the_override_the_same_shape_is_declarable(self) -> None:
        plain = load(mutate(RAW, "overrides=1", "overrides=0").replace(b"FR,strict\n", b""),
                     allow_fragment=True)
        assert plain.declarable(DE_FR_INTL, {"DE", "INTL"})


class TestFilterIsElementScoped:
    """[hatm.v1.authz.FILTER] — never craft-scoped."""

    def test_a_straddling_craft_keeps_its_declarable_cells(self) -> None:
        elements = [(CA_INTL, "d:a:16:0"), (JP_ONLY, "d:b:16:0"), (INTL_ONLY, "d:c:16:0")]
        kept, withheld = art().partition(elements, {"CA", "INTL"})
        assert kept == ["d:a:16:0", "d:c:16:0"]
        assert withheld == [("d:b:16:0", OUT_OF_SCOPE_JURISDICTION)]

    def test_every_withheld_element_carries_the_reason(self) -> None:
        _, withheld = art().partition([(JP_ONLY, "d:b:16:0")], {"INTL"})
        assert all(r == OUT_OF_SCOPE_JURISDICTION for _, r in withheld)


def test_a_lookup_miss_raises_rather_than_choosing_a_side() -> None:
    """§6.1 — a miss MUST NOT be resolved by declaring or by pruning. Returning a
    bool would let two implementations pick opposite sides under identical digests."""
    with pytest.raises(MappingIncomplete, match="Abort the cycle"):
        art().declarable("830099fffffffff", {"INTL"})


class TestValidation:
    def test_totality_is_enforced_for_a_real_artifact(self) -> None:
        with pytest.raises(ArtifactInvalid, match="total over the resolution-3"):
            load(RAW)

    def test_the_record_count_must_agree_with_the_section(self) -> None:
        with pytest.raises(ArtifactInvalid, match="header states 8 records"):
            load(mutate(RAW, "records=7", "records=8"), allow_fragment=True)

    def test_records_must_be_sorted(self) -> None:
        swapped = RAW.replace(b"830001fffffffff,CA;INTL\n830002fffffffff,DE;FR;INTL\n",
                              b"830002fffffffff,DE;FR;INTL\n830001fffffffff,CA;INTL\n")
        with pytest.raises(ArtifactInvalid, match="sorted ascending"):
            load(swapped, allow_fragment=True)

    def test_codes_within_a_record_must_be_sorted(self) -> None:
        with pytest.raises(ArtifactInvalid, match="not sorted"):
            load(mutate(RAW, "DE;FR;INTL", "FR;DE;INTL"), allow_fragment=True)

    def test_an_empty_image_is_refused(self) -> None:
        with pytest.raises(ArtifactInvalid):
            load(mutate(RAW, "830005fffffffff,JP", "830005fffffffff,"), allow_fragment=True)

    def test_a_code_outside_the_alphabet_is_refused(self) -> None:
        with pytest.raises(ValueError, match="CODE_ALPHABET"):
            load(mutate(RAW, ",JP", ",JPN"), allow_fragment=True)

    def test_a_lowercase_code_is_refused(self) -> None:
        with pytest.raises(ValueError, match="CODE_ALPHABET"):
            load(mutate(RAW, ",JP", ",jp"), allow_fragment=True)

    def test_intl_may_not_carry_an_override(self) -> None:
        with pytest.raises(ArtifactInvalid, match="MUST NOT carry"):
            load(mutate(RAW, "FR,strict", "INTL,strict"), allow_fragment=True)

    def test_strict_is_the_only_override(self) -> None:
        with pytest.raises(ArtifactInvalid, match="only override"):
            load(mutate(RAW, "FR,strict", "FR,lenient"), allow_fragment=True)

    def test_the_magic_line_is_required(self) -> None:
        with pytest.raises(ArtifactInvalid, match="first line"):
            load(mutate(RAW, "hatm-jurisdiction-artifact/1", "something-else/1"),
                 allow_fragment=True)

    def test_exactly_one_trailing_newline(self) -> None:
        with pytest.raises(ArtifactInvalid, match="exactly one newline"):
            load(RAW + b"\n", allow_fragment=True)

    def test_the_codes_property_is_the_deployments_assigned_set(self) -> None:
        """§5's validate_codes takes this as its `assigned` argument."""
        assert art().codes == {"CA", "DE", "FR", "INTL", "JP"}
