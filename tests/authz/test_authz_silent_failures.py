"""The authorization extension's own failures that look like success.

The core's silent-failure class lives in `tests/test_silent_failures.py` and
needs no extension in sight. These are specific to `authz-v1`: the digest
that must be computed, never echoed or reused stale; a retained assertion
that must stop being trusted once it expires; and the filter's element-scoped
promise under a real fleet.
"""
from __future__ import annotations

import pathlib

import pytest

from psi_discovery import jurisdiction, pairs, scope
from psi_discovery.assertion import AuthorizationExpired
from psi_discovery.authz_vectors import CYCLE, NOW, WEEK_S, _issue_for
from psi_discovery.authz_vectors import _pair as authz_pair
from psi_discovery.params import SharedParameters

JUR = (pathlib.Path(__file__).resolve().parent.parent.parent
      / "spec" / "discovery" / "artifacts" / "jurisdiction-e88af834c70f9d2f.txt")
pytestmark = pytest.mark.skipif(not JUR.exists(), reason="published jurisdiction artifact not present")


@pytest.fixture(scope="module")
def artifact() -> jurisdiction.JurisdictionArtifact:
    return jurisdiction.load(JUR.read_bytes())


def _pair(art):
    return authz_pair(SharedParameters(), art)


def _fr_and_de_cells(art):
    fr_cell = next(c for c in sorted(art.mapping) if art.mapping[c] == frozenset({"FR"}))
    de_cell = next(c for c in sorted(art.mapping) if art.mapping[c] == frozenset({"DE"}))
    return fr_cell, de_cell


def test_declaration_recomputes_m_fresh_every_call_so_a_binding_never_goes_stale(artifact) -> None:
    """[hatm.v1.authz.FILTER_BINDING]: the one silent failure in this profile
    is reusing an array filtered under an old M while sending the digest of a
    new one. This reference has no cache to make that mistake in --
    `Party.declaration()` computes `M` fresh on every call, so a change to
    the peer's retained jurisdictions is visible on the very next call, in
    lock-step between the kept elements and the digest that attests them."""
    fr_cell, de_cell = _fr_and_de_cells(artifact)
    a, b = _pair(artifact)
    a.craft = [(fr_cell, 20_500.0), (de_cell, 20_500.0)]

    declared1, binding1, withheld1 = a.declaration("bravo", CYCLE, NOW)
    assert any(fr_cell in e for e in declared1)
    assert not any(de_cell in e for e in declared1)

    # bravo's authority reissues it a narrower assertion -- DE drops out of M.
    narrower = _issue_for("bravo", jur=("INTL",))
    a.authorize("bravo", narrower, NOW, key_identity="bravo")

    declared2, binding2, withheld2 = a.declaration("bravo", CYCLE, NOW)
    assert binding1.mutual != binding2.mutual
    assert binding1.digest() != binding2.digest()
    # FR was only ever authorized because bravo's old, wider assertion said so;
    # once that is superseded, alpha's own jur alone no longer includes it.
    assert declared1 != declared2


def test_the_responder_computes_its_own_digest_rather_than_echoing(monkeypatch, artifact) -> None:
    """[hatm.v1.authz.DIGEST]: 'Each party MUST compute the digest from its own
    M and its own mapping_version and MUST NOT echo a value received from the
    peer.' On the honest path an echo and a real computation are wire-
    identical, so this watches what the responder actually hashes rather than
    only comparing the two wire values -- a responder that simply copied
    `request["scope_digest"]` into its response would pass every test that
    checks wire equality alone.
    """
    fr_cell, _de_cell = _fr_and_de_cells(artifact)
    a, b = _pair(artifact)
    a.craft = b.craft = [(fr_cell, 20_500.0)]

    calls: list[tuple[frozenset, str]] = []
    real = scope.scope_digest

    def spy(mutual, mapping_version):
        calls.append((frozenset(mutual), mapping_version))
        return real(mutual, mapping_version)

    # `ScopeBinding.digest()` looks up `scope_digest` in this module's globals
    # at call time, so patching the module attribute is visible from inside
    # `authz.py`'s `filter()`, which is where the responder builds its binding.
    monkeypatch.setattr(scope, "scope_digest", spy)

    # CYCLE is odd: bravo is the designated initiator (§6.2 parity).
    initiator, responder = b, a
    r1 = initiator.initiate(responder.operator_id, CYCLE, NOW)
    assert calls, "the initiator must compute a digest for round 1"
    claims = responder.authorize(initiator.operator_id, r1["authorization"], NOW,
                                 key_identity=initiator.operator_id)
    calls.clear()

    r2 = responder.respond(r1, NOW, claims=claims)
    # `binding.digest()` is called more than once inside `respond()` (once to
    # check round 1's digest, again to fill in round 2's) -- every call must
    # still be over the responder's own M, never the initiator's.
    assert calls, "the responder must compute its own digest for round 2, not copy round 1's"
    expected_m = responder.authorization.mutual_set(initiator.operator_id, NOW)
    for m, mapping_version in calls:
        assert m == expected_m
        assert mapping_version == responder.authorization.mapping_version
    assert r2["scope_digest"] == real(expected_m, responder.authorization.mapping_version)


def test_declaring_off_an_expired_retained_assertion_is_refused_not_silent(artifact) -> None:
    """[hatm.v1.authz.PEER_RETAIN]: 'A party MUST NOT compute M from an
    expired assertion.' Revocation here is short validity plus non-reissue
    (§4.2) -- if a party kept using a peer's last-known jurisdictions past
    that assertion's `exp`, the whole revocation mechanism would have no
    effect until someone thought to check."""
    a, b = _pair(artifact)
    # bravo's retained assertion for alpha (issued inside `_pair`) has a
    # 7-day window from `NOW`; long after `exp` it must stop being usable.
    with pytest.raises(AuthorizationExpired):
        b.authorization.mutual_set("alpha", NOW + WEEK_S + 24 * 3600)


def test_out_of_scope_cells_are_withheld_without_losing_the_rest_of_the_fleet(artifact) -> None:
    """[hatm.v1.authz.FILTER] operates on elements, never on craft. This
    reference gives each craft a single fixed cell, so the party-level
    analogue of "one craft straddling declarable and non-declarable
    territory" is one declarable and one non-declarable craft in the same
    fleet: the non-declarable one's elements must be logged and withheld
    without also costing the fleet its declarable craft."""
    fr_cell, de_cell = _fr_and_de_cells(artifact)
    a, b = _pair(artifact)
    a.craft = [(fr_cell, 20_500.0), (de_cell, 20_500.0)]

    declared, binding, withheld = a.declaration("bravo", CYCLE, NOW)
    assert any(fr_cell in e for e in declared)
    assert not any(de_cell in e for e in declared)
    assert withheld and all(reason == jurisdiction.OUT_OF_SCOPE_JURISDICTION
                            for _, reason in withheld)
    assert any(de_cell in e for e, _ in withheld)
    # The canary is exempt from the filter and appended regardless (§6.4).
    assert a.canary_for("bravo", CYCLE) in declared
