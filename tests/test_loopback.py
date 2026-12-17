"""A full three-message exchange between two parties, in process.

CLAUDE.md's second testing gate, and the only test that exercises the protocol
rather than its pieces: two Party instances complete a real exchange and both
derive identical matches.
"""
from __future__ import annotations

import pathlib

import pytest

from psi_discovery import errors, pairs
from psi_discovery.params import SharedParameters
from psi_discovery.party import Party

NOW = 1_735_689_600
CYCLE = pairs.cycle_of(NOW)                    # even: "alpha" initiates
PARAMS = SharedParameters()
SHARED_CELL = "830800fffffffff"


def pair_up(params: SharedParameters = PARAMS) -> tuple[Party, Party]:
    a, b = Party("alpha", params=params), Party("bravo", params=params)
    # Each side records the other's published cap, as a deployment would from
    # the annex -- never `fallback_to_own_cap`.
    a.peer_caps["bravo"] = b.cap
    b.peer_caps["alpha"] = a.cap
    return a, b


def run(a: Party, b: Party):
    """All four steps. `conclude` is not optional garnish on the third message:
    it is where the initiator runs its half of `flow.CROSS_CHECK`, verifies the
    canary and closes its record."""
    r1 = a.initiate("bravo", CYCLE, NOW)
    r2 = b.respond(r1, NOW)
    r3, a_matches = a.complete("bravo", r2, NOW)
    r4 = b.finish(r3, NOW, sender="alpha")
    a.conclude(r4, NOW)
    return r1, r2, r3, r4, a_matches


def test_a_disjoint_pair_matches_only_the_canary() -> None:
    """Two fleets in different cells: the intersection is exactly the canary,
    which is what proves the exchange ran rather than that nothing was there.

    Asserting `set(matches) == {canary}` is the check that would catch the
    canary never being wired into the exchange at all -- a looser assertion
    such as "every match starts with 'd:' or 'k:'" is true of every string the
    grammar can produce and would catch nothing.
    """
    a, b = pair_up()
    a.craft = [(SHARED_CELL, 20_000.0)]
    b.craft = [("831000fffffffff", 20_000.0)]
    _, _, r3, r4, matches = run(a, b)
    assert r3["intersections_found"] == r4["intersections_found"] == len(matches)
    assert set(matches) == {a.canary_for("bravo", CYCLE)}

    key = (pairs.pair_id("alpha", "bravo"), CYCLE)
    for who, rec in (("alpha", a.records[key]), ("bravo", b.records[key])):
        assert rec.outcome == "OK", who
        assert rec.canary_ok is True, who
        # canary.NOT_A_MATCH: seen by verify, then absent from the record.
        assert rec.matched == (), who


def test_a_planted_match_is_found_by_both_sides() -> None:
    """CLAUDE.md's third gate: a craft in a known shared cell produces exactly
    the expected intersection, and both sides agree on the count."""
    a, b = pair_up()
    a.craft = [(SHARED_CELL, 20_000.0)]
    b.craft = [(SHARED_CELL, 20_000.0), ("831000fffffffff", 20_000.0)]
    _, _, r3, r4, matches = run(a, b)
    assert r3["intersections_found"] == r4["intersections_found"]

    key = (pairs.pair_id("alpha", "bravo"), CYCLE)
    assert a.records[key].own_declaration
    assert a.records[key].outcome == b.records[key].outcome == "OK"
    assert a.records[key].counts == (r3["intersections_found"], r4["intersections_found"])
    canary = a.canary_for("bravo", CYCLE)
    assert set(a.records[key].matched) == set(b.records[key].matched)
    assert canary not in a.records[key].matched          # canary.NOT_A_MATCH
    real = [m for m in matches if m.startswith("d:") and SHARED_CELL in m]
    assert len(real) == 1, "the planted cell should match exactly once"


def test_both_sides_derive_the_same_matches() -> None:
    a, b = pair_up()
    a.craft = b.craft = [(SHARED_CELL, 20_000.0)]
    _, _, r3, r4, a_matches = run(a, b)
    assert len(a_matches) == r4["intersections_found"]


def test_a_count_mismatch_discards_both_results() -> None:
    """§6.6 -- five lines, and the likeliest defect between two independent
    implementations is exactly the ordering bug it catches."""
    a, b = pair_up()
    a.craft = b.craft = [(SHARED_CELL, 20_000.0)]
    r1 = a.initiate("bravo", CYCLE, NOW)
    r2 = b.respond(r1, NOW)
    r3, _ = a.complete("bravo", r2, NOW)
    r3["intersections_found"] += 1

    # §6.6: the responder *answers* with its own count rather than refusing, so
    # the initiator can tell a disagreement from a rejection. A refusal here
    # reaches the initiator as FAILED, and FAILED does not send anyone looking
    # for the ordering bug that FAILED_INCONSISTENT exists to point at.
    r4 = b.finish(r3, NOW, sender="alpha")
    key = (pairs.pair_id("alpha", "bravo"), CYCLE)
    assert b.records[key].outcome == "FAILED_INCONSISTENT"
    assert b.records[key].matched == ()

    # The initiator's half is a *separate* check against the count that comes
    # back, not a replay of the responder's. Corrupting the third message is
    # invisible to the sender of that message -- it compares what it computed
    # to what it is told, and both are still N. Each side can only catch a
    # disagreement it can see, which is why §6.6 requires both to look.
    a.conclude(dict(r4, intersections_found=r4["intersections_found"] + 1), NOW)
    assert a.records[key].outcome == "FAILED_INCONSISTENT"
    assert a.records[key].matched == ()
    assert a.records[key].counts == (r4["intersections_found"],
                                     r4["intersections_found"] + 1)


def test_a_recorded_inconsistency_cannot_be_overwritten() -> None:
    """The §6.6 verdict is terminal for the session.

    Without this the evidence deletes itself: a second `/psi/complete` carrying
    an agreeing count is accepted, `_close` overwrites unconditionally, and the
    record reads OK -- so the one output of the cross-check is erased by the
    retry §6.7 tells the peer to make.
    """
    a, b = pair_up()
    a.craft = b.craft = [(SHARED_CELL, 20_000.0)]
    r1 = a.initiate("bravo", CYCLE, NOW)
    r2 = b.respond(r1, NOW)
    r3, _ = a.complete("bravo", r2, NOW)
    b.finish(dict(r3, intersections_found=r3["intersections_found"] + 1), NOW,
             sender="alpha")

    with pytest.raises(errors.ProtocolError) as e:
        b.finish(r3, NOW, sender="alpha")                     # the honest count, arriving second
    assert e.value.code.name == "SESSION_STATE_INVALID"
    key = (pairs.pair_id("alpha", "bravo"), CYCLE)
    assert b.records[key].outcome == "FAILED_INCONSISTENT"


def test_a_missing_canary_is_recorded_as_canary_failed() -> None:
    """canary.VERIFY -- the alarm that separates "no overlap" from "nothing
    worked". Stranding each session's *expected* canary makes verify look for
    a string the crypto layer never actually produced, so the check fails even
    though the exchange completed structurally -- the case a real divergence in
    canary derivation would produce."""
    a, b = pair_up()
    a.craft = b.craft = []
    r1 = a.initiate("bravo", CYCLE, NOW)
    r2 = b.respond(r1, NOW)
    r3, _ = a.complete("bravo", r2, NOW)
    for p in (a, b):
        for s in p.sessions.values():
            s.canary = "k:alpha~bravo:999999"
    r4 = b.finish(r3, NOW, sender="alpha")
    a.conclude(r4, NOW)
    key = (pairs.pair_id("alpha", "bravo"), CYCLE)
    for who, rec in (("alpha", a.records[key]), ("bravo", b.records[key])):
        assert rec.outcome == "CANARY_FAILED", who
        assert rec.canary_ok is False, who
        # §10: the computed matches stay on the record, marked untrustworthy by the
        # outcome; the stranded canary string itself is never among them.
        assert "k:830800fffffffff:16:0" not in rec.matched, who


def test_a_bucket_width_mismatch_fails_the_canary() -> None:
    """Two parties disagreeing on any shared parameter hash into disjoint
    element spaces (§3.2): even the canary, correctly declared by both under
    the same string, never matches once its group element differs."""
    params_a = SharedParameters(bucket_width_s=3600, horizon_s=3600)
    params_b = SharedParameters(bucket_width_s=1800, horizon_s=3600)
    assert params_a.params_digest() != params_b.params_digest()
    a, b = Party("alpha", params=params_a), Party("bravo", params=params_b)
    a.peer_caps["bravo"] = b.cap
    b.peer_caps["alpha"] = a.cap
    a.craft = b.craft = [(SHARED_CELL, 20_000.0)]
    _, _, r3, r4, _ = run(a, b)
    assert r3["intersections_found"] == r4["intersections_found"] == 0
    key = (pairs.pair_id("alpha", "bravo"), CYCLE)
    assert a.records[key].outcome == "CANARY_FAILED"
    assert b.records[key].outcome == "CANARY_FAILED"


class TestScalarLifecycle:
    """[hatm.v1.crypto.SCALAR_PER_SESSION] -- the scalar must be destroyed when
    the session closes, whatever the outcome, and never reused across sessions."""

    def test_the_scalar_is_none_after_the_ok_path(self) -> None:
        a, b = pair_up()
        a.craft = b.craft = [(SHARED_CELL, 20_000.0)]
        r1, r2, r3, r4, _ = run(a, b)
        assert a.sessions[r1["session_id"]].scalar is None
        assert b.sessions[r2["session_id"]].scalar is None
        assert a.records[(pairs.pair_id("alpha", "bravo"), CYCLE)].outcome == "OK"

    def test_the_scalar_is_none_after_the_count_mismatch_path(self) -> None:
        a, b = pair_up()
        a.craft = b.craft = [(SHARED_CELL, 20_000.0)]
        r1 = a.initiate("bravo", CYCLE, NOW)
        r2 = b.respond(r1, NOW)
        r3, _ = a.complete("bravo", r2, NOW)
        r3["intersections_found"] += 1
        r4 = b.finish(r3, NOW, sender="alpha")
        a.conclude(r4, NOW)
        assert a.sessions[r1["session_id"]].scalar is None
        assert b.sessions[r2["session_id"]].scalar is None

    def test_the_scalar_is_none_after_the_canary_failed_path(self) -> None:
        a, b = pair_up()
        a.craft = b.craft = []
        r1 = a.initiate("bravo", CYCLE, NOW)
        r2 = b.respond(r1, NOW)
        r3, _ = a.complete("bravo", r2, NOW)
        for p in (a, b):
            for s in p.sessions.values():
                s.canary = "k:alpha~bravo:999999"
        r4 = b.finish(r3, NOW, sender="alpha")
        a.conclude(r4, NOW)
        assert a.sessions[r1["session_id"]].scalar is None
        assert b.sessions[r2["session_id"]].scalar is None

    def test_two_sessions_of_one_party_use_different_scalars(self) -> None:
        """Without `scalar_override` a session draws a fresh CSPRNG scalar
        every time; two sessions -- even for the same peer -- must not reuse
        one."""
        a, b = pair_up()
        a.craft = b.craft = [(SHARED_CELL, 20_000.0)]
        r1 = a.initiate("bravo", CYCLE, NOW)
        r2 = b.respond(r1, NOW)
        scalar1 = b.sessions[r2["session_id"]].scalar
        assert scalar1 is not None

        r1b = a.initiate("bravo", CYCLE + 2, NOW)     # next even cycle: alpha again
        r2b = b.respond(r1b, NOW)
        scalar2 = b.sessions[r2b["session_id"]].scalar
        assert scalar2 is not None
        assert scalar2 != scalar1


def test_the_audit_record_opens_as_unknown() -> None:
    """fail.UNKNOWN_FLOOR -- before anything is attempted, so a process killed
    mid-exchange has already left the honest answer behind."""
    a, _ = pair_up()
    rec = a.open_record("bravo", CYCLE)
    assert rec.outcome == "UNKNOWN" and rec.matched == ()


def test_the_wrong_party_initiating_is_refused() -> None:
    """§6.2 -- role parity, derivable from the clock and the annex alone."""
    a, b = pair_up()
    with pytest.raises(errors.ProtocolError) as e:
        b.initiate("alpha", CYCLE, NOW)          # even cycle: alpha initiates
    assert e.value.code.name == "ROLE_CONFLICT"


def test_one_session_per_pair_per_cycle() -> None:
    a, b = pair_up()
    a.craft = b.craft = [(SHARED_CELL, 20_000.0)]
    r1 = a.initiate("bravo", CYCLE, NOW)
    b.respond(r1, NOW)
    again = dict(r1, session_id="00000000-0000-4000-8000-000000000001")
    with pytest.raises(errors.ProtocolError) as e:
        b.respond(again, NOW)
    assert e.value.code.name == "SESSION_DUPLICATE_CYCLE"


def test_a_repeated_complete_returns_the_original_result() -> None:
    """flow.IDEMPOTENT_COMPLETE, matched by fingerprint with the envelope
    excluded -- a retry must carry a fresh timestamp and signature, so
    fingerprinting the whole body would make every legal retry look like a
    different request."""
    from psi_discovery.wire import to_rfc3339

    a, b = pair_up()
    a.craft = b.craft = [(SHARED_CELL, 20_000.0)]
    _, _, r3, first, _ = run(a, b)
    replay = dict(r3, timestamp=to_rfc3339(NOW + 90))     # fresh envelope
    assert b.finish(replay, NOW + 90, sender="alpha") == first

    altered = dict(r3, responder_elements_double_encrypted=[])
    with pytest.raises(errors.ProtocolError) as e:
        b.finish(altered, NOW, sender="alpha")
    assert e.value.code.name == "SESSION_STATE_INVALID"


def test_health_publishes_what_a_counterparty_needs() -> None:
    a, _ = pair_up()
    h = a.health(NOW)
    assert h["params_digest"] == PARAMS.params_digest()
    assert h["supported_wire_versions"] == ["1.0"]
    assert "authorization" not in h            # core profile: nothing to publish


def test_the_shuffle_is_not_the_identity_permutation() -> None:
    """`flow.SHUFFLE` -- H3 indices are hierarchical, so transmitting in
    natural order correlates array position with location.

    Nothing pinned that the deterministic shuffle actually *permutes*. A
    `_shuffle` that returned its input unchanged would satisfy every other
    test in this file: the exchange completes, counts agree, the canary
    lands, matches attribute correctly. It would also leak the ordering the
    requirement exists to destroy, identically on both sides, so no
    cross-check could see it.
    """
    a, _ = pair_up()
    a.craft = [(c, 20_000.0) for c in (
        "830800fffffffff", "831000fffffffff", "831800fffffffff",
        "832800fffffffff", "833000fffffffff")]
    declared, _, _ = a.declaration("bravo", CYCLE, NOW)
    shuffled = Party._shuffle(declared, CYCLE)

    assert sorted(shuffled) == sorted(declared), "a shuffle must not lose elements"
    assert shuffled != list(declared), "the shuffle returned its input unchanged"
    assert shuffled != sorted(declared), "sorted order is the correlation to destroy"
    # Deterministic, so the mock is reproducible -- a deployment uses a real shuffle.
    assert Party._shuffle(declared, CYCLE) == shuffled
    assert Party._shuffle(declared, CYCLE + 1) != shuffled


# ---------------------------------------------------------------------------
# The same planted-match exchange, with the `authz-v1` profile active on both
# sides -- built against the real, published jurisdiction artifact so this is
# also an integration check of `authz.py` end to end.
# ---------------------------------------------------------------------------

class TestWithTheAuthorizationProfile:
    @pytest.fixture(scope="class")
    @classmethod
    def world(cls):
        jur_path = (pathlib.Path(__file__).resolve().parent.parent
                    / "spec" / "discovery" / "artifacts" / "jurisdiction-e88af834c70f9d2f.txt")
        if not jur_path.exists():
            pytest.skip("published jurisdiction artifact not present")
        from psi_discovery import jurisdiction
        art = jurisdiction.load(jur_path.read_bytes())
        return art, SharedParameters()

    @staticmethod
    def _pair(world):
        from psi_discovery.authz_vectors import _pair as authz_pair
        from psi_discovery.authz_vectors import CYCLE as PROFILE_CYCLE, NOW as PROFILE_NOW
        art, params = world
        a, b = authz_pair(params, art)          # "alpha", "bravo"; both jur ("FR","INTL")
        return a, b, PROFILE_NOW, PROFILE_CYCLE

    @staticmethod
    def _ordered(a: Party, b: Party, cycle: int) -> tuple[Party, Party]:
        first = pairs.designated_initiator(a.operator_id, b.operator_id, cycle)
        return (a, b) if first == a.operator_id else (b, a)

    def test_authorization_and_scope_digest_are_on_the_wire(self, world) -> None:
        a, b, now, cycle = self._pair(world)
        initiator, responder = self._ordered(a, b, cycle)
        initiator.craft = responder.craft = [(SHARED_CELL, 20_500.0)]
        r1 = initiator.initiate(responder.operator_id, cycle, now)
        assert "authorization" in r1 and "scope_digest" in r1
        claims = responder.authorize(initiator.operator_id, r1["authorization"], now,
                                     key_identity=initiator.operator_id)
        r2 = responder.respond(r1, now, claims=claims)
        assert "authorization" in r2 and "scope_digest" in r2
        assert r1["scope_digest"] == r2["scope_digest"]

    def test_a_tampered_scope_digest_is_refused(self, world) -> None:
        a, b, now, cycle = self._pair(world)
        initiator, responder = self._ordered(a, b, cycle)
        initiator.craft = responder.craft = [(SHARED_CELL, 20_500.0)]
        r1 = initiator.initiate(responder.operator_id, cycle, now)
        r1["scope_digest"] = "0" * 16
        claims = responder.authorize(initiator.operator_id, r1["authorization"], now,
                                     key_identity=initiator.operator_id)
        with pytest.raises(errors.ProtocolError) as e:
            responder.respond(r1, now, claims=claims)
        assert e.value.code.name == "SCOPE_MISMATCH"

    def test_respond_without_claims_raises_under_the_profile(self, world) -> None:
        """`Party.respond`'s signature makes the stage-3-before-stage-8
        ordering a contract the caller cannot satisfy backwards: under the
        profile, `claims` is not optional."""
        a, b, now, cycle = self._pair(world)
        initiator, responder = self._ordered(a, b, cycle)
        initiator.craft = responder.craft = [(SHARED_CELL, 20_500.0)]
        r1 = initiator.initiate(responder.operator_id, cycle, now)
        with pytest.raises(TypeError, match="Claims"):
            responder.respond(r1, now)
