"""authz.py — the whole `authz-v1` profile as one object a `Party` holds or
does not.

`party.py`'s own tests (`test_loopback.py`, `test_mock.py`) exercise this
through a live exchange; these are the profile's own unit tests, isolated
from the wire.
"""
from __future__ import annotations

import pathlib

import pytest

from psi_discovery import jurisdiction
from psi_discovery.assertion import Claims, Registry
from psi_discovery.authz import AuthorizationProfile
from psi_discovery.params import SharedParameters
from psi_discovery.party import Party
from psi_discovery.scope import ScopeBinding, scope_digest

# tests/authz/test_authz_profile.py -> authz -> tests -> v1 -> fixtures
FIXTURE = pathlib.Path(__file__).resolve().parent.parent.parent / "fixtures" / \
    "jurisdiction-fragment.txt"


def _artifact() -> jurisdiction.JurisdictionArtifact:
    return jurisdiction.load(FIXTURE.read_bytes(), allow_fragment=True)


def _claims(sub: str, jur: tuple[str, ...], *, nbf: int = 0, exp: int = 10**12) -> Claims:
    return Claims(iss="test-authority", sub=sub, jur=frozenset(jur),
                 scope="hatm-psi-exchange", nbf=nbf, exp=exp)


def _profile(jur=("FR", "INTL")) -> AuthorizationProfile:
    return AuthorizationProfile(artifact=_artifact(), registry=Registry(roots=()),
                                own_assertion="not-exercised-in-these-tests",
                                own_jur=frozenset(jur))


class TestConstruction:
    def test_own_jur_is_validated_at_construction(self) -> None:
        """A malformed `own_jur` is a configuration error, caught before the
        first cycle rather than surfacing as an inexplicable filter result."""
        with pytest.raises(ValueError, match="CODE_ALPHABET"):
            _profile(jur=("fr",))
        with pytest.raises(ValueError, match="CODE_ALPHABET"):
            _profile(jur=("FRA",))

    def test_own_jur_is_coerced_to_a_frozenset(self) -> None:
        profile = AuthorizationProfile(
            artifact=_artifact(), registry=Registry(roots=()),
            own_assertion="x", own_jur=["FR", "INTL"])         # a plain list in
        assert profile.own_jur == frozenset({"FR", "INTL"})
        assert isinstance(profile.own_jur, frozenset)

    def test_a_duplicate_in_own_jur_is_refused_not_silently_deduplicated(self) -> None:
        """Validation runs on the iterable as given, before the frozenset
        coercion -- so a duplicate is a configuration error caught at
        construction, the same way `scope.validate_codes` refuses one anywhere
        else it appears."""
        with pytest.raises(ValueError, match="duplicate"):
            AuthorizationProfile(artifact=_artifact(), registry=Registry(roots=()),
                                 own_assertion="x", own_jur=["FR", "FR"])

    def test_mapping_version_is_the_artifacts_computed_digest(self) -> None:
        """[hatm.v1.authz.MAPPING_PIN] — never an annex string, always the
        digest of the bytes actually loaded."""
        profile = _profile()
        assert profile.mapping_version == profile.artifact.digest


class TestMutualSetAndFilter:
    def test_mutual_set_needs_a_retained_peer_assertion_first(self) -> None:
        from psi_discovery.assertion import AuthorizationMissing
        profile = _profile()
        with pytest.raises(AuthorizationMissing):
            profile.mutual_set("bravo", 0)

    def test_mutual_set_is_this_partys_jur_intersected_with_the_peers(self) -> None:
        profile = _profile(jur=("FR", "DE"))
        profile.peers.record("bravo", _claims("bravo", ("FR", "JP")))
        assert profile.mutual_set("bravo", 0) == frozenset({"FR", "INTL"})

    def test_filter_returns_kept_withheld_and_a_self_consistent_binding(self) -> None:
        profile = _profile(jur=("FR",))
        profile.peers.record("bravo", _claims("bravo", ("FR",)))
        de_only = "830004fffffffff"     # fixture: J = {DE}
        fr_only = "830003fffffffff"     # fixture: J = {FR}
        elements = [(de_only, "d:de:9:0"), (fr_only, "d:fr:9:0")]

        kept, withheld, binding = profile.filter(elements, "bravo", 0)

        assert isinstance(binding, ScopeBinding)
        assert binding.mutual == profile.mutual_set("bravo", 0) == frozenset({"FR", "INTL"})
        assert binding.mapping_version == profile.mapping_version
        assert binding.digest() == scope_digest(binding.mutual, binding.mapping_version)

        # The FR element is declarable under M={FR,INTL}; the DE-only one is not,
        # and the filter is element-scoped: dropping it must not touch the other.
        assert kept == ["d:fr:9:0"]
        assert withheld == [("d:de:9:0", jurisdiction.OUT_OF_SCOPE_JURISDICTION)]

    def test_filter_over_an_empty_set_of_elements_still_returns_a_binding(self) -> None:
        """A party with nothing to declare (this cycle's craft aside) still
        needs the binding to append the canary under (`canary.CANARY_AFTER_FILTER`
        appends after this call returns, never before it)."""
        profile = _profile(jur=("FR",))
        profile.peers.record("bravo", _claims("bravo", ("FR",)))
        kept, withheld, binding = profile.filter([], "bravo", 0)
        assert kept == [] and withheld == []
        assert binding.mutual == frozenset({"FR", "INTL"})


def test_party_authorize_raises_runtimeerror_when_the_profile_is_off() -> None:
    """`Party._profile()`'s guard: every branch that belongs to the extension
    -- stage 3, the mutual set, the filter -- runs only when `self.authorization`
    is set, so the core profile has no dormant authorization code path to call
    by accident."""
    party = Party("alpha", params=SharedParameters())
    assert not party.profile_active
    with pytest.raises(RuntimeError, match="not active"):
        party.authorize("bravo", "some-jws", 0, key_identity="bravo")
