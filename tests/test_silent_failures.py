"""The failures that look like success, pinned so they cannot come back.

The organising rule, from CLAUDE.md: a wrong *empty intersection* outranks an
ambiguity that fails loudly, because its output is indistinguishable from a
correct "no overlap" and a demonstration that reports one for a week proves
nothing -- and one that reports it for the wrong reason is worse, because it
reads as evidence the method does not work.

Authorization-, scope- and jurisdiction-specific cases live in
`tests/authz/test_authz_silent_failures.py`; everything here holds with no
extension in sight.
"""
from __future__ import annotations

import json

import pytest

from psi_discovery import canary as canary_mod
from psi_discovery import errors, group, pairs, signing
from psi_discovery.mock import BASE, MockPeer
from psi_discovery.params import SharedParameters
from psi_discovery.party import Party, PendingParamChange
from psi_discovery.wire import b64u, to_rfc3339


def test_the_cap_is_the_published_number() -> None:
    """§5 `size.CAP_PUBLISHED`: the cap is what the party published, not a
    formula over other rows. `Party` takes it as given and refuses a value with
    no room for the canary; the arithmetic that once derived it is guidance
    now (`psi_discovery.sizing`), pinned by its own test."""
    a = Party("alpha", params=SharedParameters(), cap=150)
    assert a.cap == 150
    for bad in (0, -1, 1.5, True, "150"):
        with pytest.raises(ValueError):
            Party("alpha", params=SharedParameters(), cap=bad)

NOW = 1_787_100_000
CYCLE = NOW // 300
AUTH = {"alpha": "alpha.example:443", "bravo": "bravo.example:443"}


def pair(params_a: SharedParameters | None = None,
        params_b: SharedParameters | None = None) -> tuple[Party, Party]:
    base = SharedParameters()
    a = Party("alpha", params=params_a or base)
    b = Party("bravo", params=params_b or base)
    # Each side records the other's published cap, as a deployment would from
    # the annex -- never `fallback_to_own_cap`, which the cap tests below set
    # explicitly where they mean to exercise it.
    a.peer_caps["bravo"] = b.cap
    b.peer_caps["alpha"] = a.cap
    return a, b


def exchange(a: Party, b: Party):
    """All four steps, returning both audit records."""
    r1 = a.initiate("bravo", CYCLE, NOW)
    r2 = b.respond(r1, NOW)
    r3, _ = a.complete("bravo", r2, NOW)
    r4 = b.finish(r3, NOW, sender="alpha")
    a.conclude(r4, NOW)
    key = (pairs.pair_id("alpha", "bravo"), CYCLE)
    return a.records[key], b.records[key]


# -- the silent class ---------------------------------------------------------

def test_a_parameter_mismatch_is_loud_and_not_an_empty_intersection() -> None:
    """§3.2 calls a parameter mismatch "a loud first-cycle failure". It must be.

    Two parties on different `alt_uncertainty_floor_m` derive different DSTs,
    hash into disjoint element spaces, and match nothing -- including the
    canary. Before `canary.VERIFY` is wired into the exchange this would
    complete 0 == 0 and record OK, with a real planted overlap sitting under
    it: the exact wrong-empty result the whole canary mechanism exists to
    make impossible.
    """
    base = SharedParameters()
    other = SharedParameters(alt_uncertainty_floor_m=151)
    assert base.params_digest() != other.params_digest()
    a, b = pair(params_b=other)
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]      # a real overlap

    rec_a, rec_b = exchange(a, b)
    for who, rec in (("alpha", rec_a), ("bravo", rec_b)):
        assert rec.outcome == "CANARY_FAILED", f"{who} recorded {rec.outcome}"
        assert rec.canary_ok is False, who
        assert rec.matched == (), who


def test_a_wrong_hash_to_group_suite_is_loud_and_not_an_empty_intersection(monkeypatch) -> None:
    """The canary's whole purpose stated a different way: even with an
    *identical* `params_digest`, a party whose hash-to-group implementation
    diverges (a different map to the curve) hashes every string -- including
    the canary -- to a point the other side never produces.
    `params_digest` alone cannot see this: it is a hash of the seven declared
    parameters, not of the code that consumes them. Only *one* side is
    patched here (bravo, and only while it builds its own declaration): both
    sides sharing one wrong-but-consistent map would agree with each other
    and prove nothing, which is why `hash_to_group` is a plain module-level
    function shared by every `Party` -- patching it for the whole test would
    make alpha wrong too.
    """
    import hashlib

    from psi_discovery import group as group_mod

    def wrong_map(element_string: str, params) -> bytes:
        """A plausible-looking but different construction: route the string
        through the real one-way map (so the output is still a valid
        ristretto255 point) but under a distinct, home-grown tag instead of
        the DST -- different points from the same interface, exactly what a
        divergent hash-to-group implementation would produce under an
        *agreeing* `params_digest`."""
        from psi_discovery.group import UNIFORM_BYTES, expand_message_xmd
        from rbcl import crypto_core_ristretto255_from_hash
        uniform = expand_message_xmd(element_string.encode("utf-8"),
                                     b"NOT-THE-REAL-TAG:" + hashlib.sha256(
                                         params.dst()).digest(), UNIFORM_BYTES)
        return crypto_core_ristretto255_from_hash(uniform)

    a, b = pair()
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]

    r1 = a.initiate("bravo", CYCLE, NOW)                # alpha: the real hash-to-group
    with monkeypatch.context() as m:
        m.setattr(group_mod, "hash_to_group", wrong_map)
        r2 = b.respond(r1, NOW)                          # bravo: a different one
    r3, _ = a.complete("bravo", r2, NOW)                 # no hashing on round 3 either side
    r4 = b.finish(r3, NOW, sender="alpha")
    a.conclude(r4, NOW)

    key = (pairs.pair_id("alpha", "bravo"), CYCLE)
    for who, rec in (("alpha", a.records[key]), ("bravo", b.records[key])):
        assert rec.outcome == "CANARY_FAILED", f"{who} recorded {rec.outcome}"
        assert rec.canary_ok is False, who
        assert rec.matched == (), who


def test_the_initiator_closes_its_own_record() -> None:
    """`conclude` is the initiator's half of the exchange, and without it a
    fully successful cycle leaves `UNKNOWN` / `None` / `()` behind on one side
    while the responder records OK -- half of every deployment's audit trail
    resting in the state that means "the exchange never finished"."""
    a, b = pair()
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]
    rec_a, rec_b = exchange(a, b)
    assert rec_a.outcome == rec_b.outcome == "OK"
    assert rec_a.canary_ok is rec_b.canary_ok is True
    assert rec_a.counts is not None and rec_a.counts[0] == rec_a.counts[1]
    assert rec_a.matched == rec_b.matched != ()


def test_canaries_never_reach_an_audit_record() -> None:
    """`canary.NOT_A_MATCH` -- a synthetic match indistinguishable from a real
    one in the audit record is worse than no canary at all."""
    a, b = pair()
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]
    rec_a, rec_b = exchange(a, b)
    canary = a.canary_for("bravo", CYCLE)
    for rec in (rec_a, rec_b):
        assert canary not in rec.matched
        assert all(m.startswith("d:") for m in rec.matched)


def test_an_empty_declaration_is_refused_on_receive() -> None:
    """[hatm.v1.api.ERROR_TABLE] `DECLARATION_EMPTY`. Checked on send by
    construction (the canary is always appended) and must also be checked on
    receive, or a peer whose fleet ingest collapsed completes clean OK
    exchanges with an empty intersection for every pair, every cycle."""
    a, b = pair()
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]
    r1 = a.initiate("bravo", CYCLE, NOW)
    with pytest.raises(errors.ProtocolError) as e:
        b.respond(dict(r1, elements=[]), NOW)
    assert e.value.code.name == "DECLARATION_EMPTY"


def test_duplicate_elements_cannot_desynchronise_the_cross_check() -> None:
    """A declaration is a set.

    Two craft whose coverings share a (cell, band, bucket) is ordinary under
    120 km cells. Undeduplicated, the two sides count the same overlap
    differently and record `FAILED_INCONSISTENT` on precisely the cycles
    where a real overlap exists -- recurring while the geometry holds, with
    §6.6's own text sending the operator to look for an ordering bug that is
    not there.
    """
    a, b = pair()
    a.craft = [("830800fffffffff", 20_000.0), ("830800fffffffff", 20_000.3)]
    b.craft = [("830800fffffffff", 20_000.0)]
    declared, _, _ = a.declaration("bravo", CYCLE, NOW)
    assert len(declared) == len(set(declared))

    rec_a, rec_b = exchange(a, b)
    assert rec_a.outcome == rec_b.outcome == "OK"
    assert rec_a.counts[0] == rec_a.counts[1]


def test_verify_runs_before_stripping_not_after() -> None:
    """[hatm.v1.canary.NOT_A_MATCH]: verification must happen before stripping.
    Composed the other way around, `strip` deletes the only entry `verify`
    could ever find, so a `_close` with the order reversed can no longer tell
    a healthy exchange from a broken one -- it reports CANARY_FAILED either
    way. `Party.complete()`'s own return value gives the real, pre-verify,
    pre-strip `matched` list, so this is checked against genuine exchange
    data rather than a hand-built list.
    """
    a, b = pair()
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]
    r1 = a.initiate("bravo", CYCLE, NOW)
    r2 = b.respond(r1, NOW)
    _r3, matched = a.complete("bravo", r2, NOW)     # pre-verify, pre-strip

    canary = a.sessions[r1["session_id"]].canary
    assert canary in matched, "the real crypto layer found the canary"

    # The correct order: verify sees it, then strip removes it.
    canary_mod.verify(matched, canary)                       # does not raise
    reported = canary_mod.strip(matched, canary)
    assert canary not in reported

    # The wrong order: stripping first destroys the only evidence verify needs,
    # on a *genuinely healthy* exchange.
    stripped_first = canary_mod.strip(matched, canary)
    with pytest.raises(canary_mod.CanaryFailed):
        canary_mod.verify(stripped_first, canary)


# -- the loud-but-wrong class ---------------------------------------------------

def build_peers() -> dict[str, MockPeer]:
    keys = {"alpha": signing.generate_key(), "bravo": signing.generate_key()}
    params = SharedParameters()
    peers = {
        name: MockPeer(party=Party(name, params=params), signing_key=keys[name],
                       authority=AUTH[name], clock=lambda: NOW)
        for name in ("alpha", "bravo")
    }
    pinned = {p.keyid: p.signing_key.public_key() for p in peers.values()}
    owners = {p.keyid: name for name, p in peers.items()}
    for p in peers.values():
        p.pinned, p.key_owner = pinned, owners
    peers["alpha"].party.peer_caps["bravo"] = peers["bravo"].party.cap
    peers["bravo"].party.peer_caps["alpha"] = peers["alpha"].party.cap
    return peers


def post(peers, frm, to, path, payload):
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    msg = signing.Message("POST", peers[to].authority, path, body)
    si, sig = signing.sign(msg, peers[frm].signing_key, created=NOW, keyid=peers[frm].keyid)
    status, _, out = peers[to].handle(
        "POST", path, {"Signature-Input": si, "Signature": sig}, body)
    return status, json.loads(out)


def base_body(peers, frm, **over):
    payload = {"wire_version": "1.0", "session_id": "8fd0d1d4-6b53-4d3e-9c8e-0d2f5a1b7c11",
              "cycle": CYCLE, "sender": frm, "timestamp": to_rfc3339(NOW), "elements": []}
    payload.update(over)
    return payload


@pytest.mark.parametrize("case,expect,status", [
    ("identity_element", "ELEMENT_INVALID", 400),
    ("unknown_session", "SESSION_UNKNOWN", 404),
    ("bad_base64", "MALFORMED_REQUEST", 400),
])
def test_error_families_are_reachable_and_not_internal_error(case, expect, status) -> None:
    """Whole families must not surface as `500 INTERNAL_ERROR`, *retryable*.

    If the §7 validators raised plain assertion exceptions, `group.encrypt`
    raised bare `ValueError` (including the `flow.VALIDATE` identity check),
    or a missing session raised a bare `KeyError`, and `mock.handle` mapped
    everything that is not a `ProtocolError` to 500, a peer sending an
    identity element would be told to retry, and `flow.VALIDATE` would
    reproduce the exact misattribution the rule exists to prevent.
    """
    peers = build_peers()
    peers["alpha"].party.craft = [("830800fffffffff", 20_000.0)]
    peers["bravo"].party.craft = [("830800fffffffff", 20_000.0)]

    if case == "identity_element":
        r1 = peers["alpha"].party.initiate("bravo", CYCLE, NOW)
        r1["elements"] = [b64u(group.IDENTITY)]
        got, body = post(peers, "alpha", "bravo", f"{BASE}/psi/initiate", r1)
    elif case == "bad_base64":
        r1 = peers["alpha"].party.initiate("bravo", CYCLE, NOW)
        r1["elements"] = ["not-base64url!!"]
        got, body = post(peers, "alpha", "bravo", f"{BASE}/psi/initiate", r1)
    else:
        got, body = post(peers, "alpha", "bravo", f"{BASE}/psi/complete",
                         base_body(peers, "alpha",
                                   responder_elements_double_encrypted=[b64u(b"\x01" * 16)],
                                   intersections_found=0))
    assert body["error"]["code"] == expect, body
    assert got == status
    assert body["error"]["retryable"] is errors.BY_NAME[expect].retryable
    assert body["error"]["retryable"] is False      # none of these is worth retrying


def test_a_missing_session_id_is_malformed_request() -> None:
    """`session_id` is a mandatory common field (§7.1); a request omitting it
    entirely is exactly `MALFORMED_REQUEST`'s "missing field" case (§7.6),
    decided at stage 2. An earlier revision of the reference read the field
    by direct indexing three stages later, and the resulting bare `KeyError`
    was answered `500 INTERNAL_ERROR`, *retryable*, for a request that could
    never succeed. `Party.validate_body` now runs at stage 2, in the adapter
    and in `respond()` itself.
    """
    peers = build_peers()
    peers["alpha"].party.craft = [("830800fffffffff", 20_000.0)]
    peers["bravo"].party.craft = [("830800fffffffff", 20_000.0)]
    r1 = peers["alpha"].party.initiate("bravo", CYCLE, NOW)
    del r1["session_id"]
    got, body = post(peers, "alpha", "bravo", f"{BASE}/psi/initiate", r1)
    assert body["error"]["code"] == "MALFORMED_REQUEST", body
    assert got == 400


def test_a_missing_sender_is_malformed_request() -> None:
    """The same rule, on `sender`: missing is malformed, at stage 2."""
    peers = build_peers()
    peers["alpha"].party.craft = [("830800fffffffff", 20_000.0)]
    peers["bravo"].party.craft = [("830800fffffffff", 20_000.0)]
    r1 = peers["alpha"].party.initiate("bravo", CYCLE, NOW)
    del r1["sender"]
    got, body = post(peers, "alpha", "bravo", f"{BASE}/psi/initiate", r1)
    assert body["error"]["code"] == "MALFORMED_REQUEST", body
    assert got == 400


def test_an_expired_session_is_410_not_a_late_success() -> None:
    """`session.STATE`. With no stored deadline there is nothing to compare, so
    a `/psi/complete` an hour late would be accepted -- and 410
    `SESSION_EXPIRED` would be unreachable, collapsing §7.6's deliberate
    distinction from 404 `SESSION_UNKNOWN`."""
    a, b = pair()
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]
    r1 = a.initiate("bravo", CYCLE, NOW)
    r2 = b.respond(r1, NOW)
    r3, _ = a.complete("bravo", r2, NOW)

    with pytest.raises(errors.ProtocolError) as e:
        b.finish(r3, NOW + 3600, sender="alpha")
    assert e.value.code.name == "SESSION_EXPIRED"
    assert e.value.code.status == 410


def test_an_over_cap_declaration_is_refused_not_absorbed() -> None:
    """`size.NO_TRUNCATION`. A vastly over-cap array must not be accepted and
    fully double-encrypted just because the cap machinery is absent."""
    a, b = pair()
    b.peer_caps["alpha"] = 4
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]
    r1 = a.initiate("bravo", CYCLE, NOW)
    r1["elements"] = r1["elements"] * 5
    with pytest.raises(errors.ProtocolError) as e:
        b.respond(r1, NOW)
    assert e.value.code.name == "DECLARATION_TOO_LARGE"


def _distinct_points(params: SharedParameters, n: int, tag: str) -> list[str]:
    """`n` distinct, valid base64url ristretto255 points, for a declaration
    that needs more (real, non-canary) elements than a bare `Party` with no
    craft produces. Never a repeat -- a repeated element would trip
    `ELEMENT_INVALID`'s duplicate check rather than exercise the cap."""
    return [b64u(group.hash_to_group(f"{tag}-{i}", params)) for i in range(n)]


def test_a_sender_with_no_recorded_cap_is_refused_not_measured_against_mine() -> None:
    """§5 `size.CAP_PUBLISHED` says a receiver refuses an array longer than the
    *sender's* published cap -- which presupposes the receiver holds that row.
    Measuring the array against the receiver's own cap instead accepts, whenever
    that cap is the larger, arrays the sender's cap forbids (issue #29). The
    refusal must be retryable and must
    leave the (pair, cycle) unclaimed, so a receiver that has since recorded the
    row can still serve the retry -- in the same cycle, on the same session.

    *Mutation:* restore `self.peer_caps.get(sender, self.cap)` (drop the
    presence check entirely).
    """
    a, b = pair()
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]
    r1 = a.initiate("bravo", CYCLE, NOW)
    del b.peer_caps["alpha"]          # bravo holds no recorded cap for alpha

    with pytest.raises(errors.ProtocolError) as e:
        b.respond(r1, NOW)
    assert e.value.code.name == "DECLARATION_UNAVAILABLE"
    assert e.value.code.status == 503
    assert e.value.code.retryable is True

    key = (pairs.pair_id("alpha", "bravo"), CYCLE)
    assert key not in b._claimed, "an unresolved cap must not claim the cycle"

    # A correctly configured retry in the same cycle, same session, succeeds.
    b.peer_caps["alpha"] = a.cap
    r2 = b.respond(r1, NOW)
    assert "elements" in r2 and "initiator_elements_double_encrypted" in r2


def test_the_senders_cap_binds_when_the_receivers_own_is_larger() -> None:
    """The limit is the sender's recorded row, not the receiver's own cap, even
    when the receiver's own happens to be bigger: `bravo` must refuse `alpha`'s
    four elements at `alpha`'s recorded 3, not wave them through against its
    own 7.

    *Mutation:* use `self.cap` as the limit (ignore the recorded row).
    """
    base = SharedParameters()
    a = Party("alpha", params=base)
    b = Party("bravo", params=base, cap=7, peer_caps={"alpha": 3})
    # No craft: alpha's own declaration is the canary alone, so the array's
    # size is exactly under our control by padding it below.
    r1 = a.initiate("bravo", CYCLE, NOW)
    assert len(r1["elements"]) == 1
    padded = r1["elements"] + _distinct_points(base, 3, "larger-own-cap")
    assert len(padded) == 4

    with pytest.raises(errors.ProtocolError) as e:
        b.respond(dict(r1, elements=padded), NOW)
    assert e.value.code.name == "DECLARATION_TOO_LARGE"


def test_the_senders_cap_binds_when_the_receivers_own_is_smaller() -> None:
    """The same rule the other way: the sender's recorded row governs even when
    it is *larger* than the receiver's own cap. `min(self.cap, recorded)` would
    refuse a legitimately-sized array from a peer whose published cap is simply
    bigger than the receiver's -- a bug in the opposite direction from the one
    this change closes.

    *Mutation:* `min(self.cap, recorded)` as the limit.
    """
    base = SharedParameters()
    a = Party("alpha", params=base)
    b = Party("bravo", params=base, cap=3, peer_caps={"alpha": 7})
    r1 = a.initiate("bravo", CYCLE, NOW)      # no craft: the canary alone
    assert len(r1["elements"]) == 1
    padded = r1["elements"] + _distinct_points(base, 3, "smaller-own-cap")
    assert len(padded) == len(set(padded)) == 4

    r2 = b.respond(dict(r1, elements=padded), NOW)
    assert "elements" in r2 and "initiator_elements_double_encrypted" in r2


def test_the_own_cap_fallback_is_explicit() -> None:
    """`fallback_to_own_cap` is a two-party-test convenience, reachable only by
    a caller that asks for it by name -- with it set and no recorded cap for
    the sender, the receiver's own cap becomes the limit, exactly today's
    retired default, but only because this test asked for it.

    *Mutation:* ignore the switch (never fall back, even when it is set).
    """
    base = SharedParameters()
    a = Party("alpha", params=base)
    b = Party("bravo", params=base, cap=3, fallback_to_own_cap=True)
    assert "alpha" not in b.peer_caps
    r1 = a.initiate("bravo", CYCLE, NOW)      # no craft: the canary alone
    assert len(r1["elements"]) == 1

    over = r1["elements"] + _distinct_points(base, 3, "fallback-over")
    assert len(over) == 4
    with pytest.raises(errors.ProtocolError) as e:
        b.respond(dict(r1, elements=over), NOW)
    assert e.value.code.name == "DECLARATION_TOO_LARGE"

    at_cap = r1["elements"] + _distinct_points(base, 2, "fallback-at-cap")
    assert len(at_cap) == 3
    r2 = b.respond(dict(r1, elements=at_cap), NOW)
    assert "elements" in r2 and "initiator_elements_double_encrypted" in r2


def test_an_initiator_holding_no_cap_for_the_responder_refuses_its_round_2() -> None:
    """`Party.complete()` runs the same `_check_declaration` on the responder's
    array in round 2 (`respond()`'s response) that `respond()` runs on the
    initiator's in round 1 -- the rule holds in both directions, and an
    initiator holding no recorded cap for its responder must refuse there too,
    recording the exchange FAILED rather than accepting.

    *Mutation:* fall back to `self.cap` only inside `complete()`'s call.
    """
    a, b = pair()
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]
    r1 = a.initiate("bravo", CYCLE, NOW)
    r2 = b.respond(r1, NOW)
    del a.peer_caps["bravo"]          # alpha holds no recorded cap for bravo

    with pytest.raises(errors.ProtocolError) as e:
        a.complete("bravo", r2, NOW)
    assert e.value.code.name == "DECLARATION_UNAVAILABLE"

    key = (pairs.pair_id("alpha", "bravo"), CYCLE)
    assert a.records[key].outcome == "FAILED"
    assert "DECLARATION_UNAVAILABLE" in a.records[key].local_cause


def test_the_wire_is_base64url_and_not_hex() -> None:
    """Appendix D pins 43 and 22 unpadded base64url characters. Hex would fail
    round 1 against a conforming peer in both directions -- and a conforming
    *sender* would get 500 back, because `bytes.fromhex` throws on the
    base64url alphabet."""
    import re

    a, b = pair()
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]
    r1 = a.initiate("bravo", CYCLE, NOW)
    r2 = b.respond(r1, NOW)
    r3, _ = a.complete("bravo", r2, NOW)

    single = re.compile(r"\A[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]\Z")
    double = re.compile(r"\A[A-Za-z0-9_-]{21}[AQgw]\Z")
    assert all(single.match(e) for e in r1["elements"])
    assert all(single.match(e) for e in r2["elements"])
    assert all(double.match(d) for d in r2["initiator_elements_double_encrypted"])
    assert all(double.match(d) for d in r3["responder_elements_double_encrypted"])


def test_health_declaration_ready_is_a_real_answer() -> None:
    """The outage runbook treats this field as decisive; it must not be
    `bool(self.craft) or True`, which is `True` unconditionally -- the field
    lying in the one direction that costs a counterparty a diagnosis.

    It reports the *ingest attestation*, not whether any craft are flying: an
    empty sky is ready, and completes a perfectly good exchange on its
    canary.
    """
    a, _ = pair()
    assert a.health(NOW)["declaration_ready"] is True      # empty sky, still ready
    a.fleet_ingest_ok = False
    assert a.health(NOW)["declaration_ready"] is False


def test_a_receiver_that_cannot_declare_answers_503_and_not_an_empty_set() -> None:
    """`api.EVAL_ORDER` stage 10 must be reachable: a party whose ingest has
    collapsed needs a way to say so, or it would declare its canary alone -- a
    clean OK exchange with an empty intersection, for every pair, every
    cycle."""
    a, b = pair()
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]
    b.fleet_ingest_ok = False
    r1 = a.initiate("bravo", CYCLE, NOW)
    with pytest.raises(errors.ProtocolError) as e:
        b.respond(r1, NOW)
    assert e.value.code.name == "DECLARATION_UNAVAILABLE"
    assert e.value.code.status == 503 and e.value.code.retryable is True


def test_a_canaries_only_declaration_is_recorded_as_such() -> None:
    """The canary deletes the only wire-visible symptom of a silently
    collapsed declaration pipeline. A party that flies and declares nothing
    but the canary is wire-identical to an empty sky and passes every alarm,
    so the check cannot be the receiver's -- it is recorded by the sender."""
    a, b = pair()
    a.craft = []                                   # ingest returned nothing
    b.craft = [("830800fffffffff", 20_000.0)]
    rec_a, rec_b = exchange(a, b)
    assert rec_a.outcome == "OK" and rec_a.canaries_only is True
    assert rec_b.canaries_only is False
    assert set(rec_a.own_declaration) == {a.canary_for("bravo", CYCLE)}


def test_health_publishes_per_peer_canary_state() -> None:
    """`canary.HEALTH` -- `peers` must not be hardcoded `{}`, or
    `last_canary_ok` never appears and the readback a counterparty is told to
    use says nothing."""
    a, b = pair()
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]
    exchange(a, b)
    peers = a.health(NOW)["peers"]
    assert peers and all(v["last_canary_ok"] is True for v in peers.values())


def test_a_third_operator_cannot_complete_someone_elses_session() -> None:
    """`api.COMPLETE_SENDER`. §7.3's request carries no assertion in either
    profile, so the verified transport key is round 3's only identity -- and
    it must be checked.

    Without it, any operator holding a pinned key could complete a session
    between two other parties, deciding their recorded outcome;
    `flow.IDEMPOTENT_COMPLETE` would then make that first answer the lasting
    one, so the real initiator's own `/psi/complete` returns the intruder's
    result rather than an error.
    """
    a, b = pair()
    a.craft = b.craft = [("830800fffffffff", 20_000.0)]
    r1 = a.initiate("bravo", CYCLE, NOW)
    r2 = b.respond(r1, NOW)
    r3, _ = a.complete("bravo", r2, NOW)

    # A body naming alpha but signed by charlie is refused at stage 2 already
    # (`api.SENDER_BOUND`); the case this test is about is charlie sending as
    # itself, which passes stage 2 and is refused at stage 8 by `api.COMPLETE_SENDER`.
    with pytest.raises(errors.ProtocolError) as forged:
        b.finish(r3, NOW, sender="charlie")
    assert forged.value.code.name == "MALFORMED_REQUEST"
    with pytest.raises(errors.ProtocolError) as e:
        b.finish(dict(r3, sender="charlie"), NOW, sender="charlie")
    assert e.value.code.name == "SESSION_STATE_INVALID"
    assert "not a party to session" in e.value.message
    # The legitimate initiator is unaffected: the refusal did not consume the session.
    assert b.finish(r3, NOW, sender="alpha")["intersections_found"] >= 0


class TestTheTransitionIsCheckableBeforeItHappens:
    """`meta.PARAM_CHANGE` and `api.HEALTH`.

    A parameter change has no overlap window (§3.2.1): a party mid-transition
    hashes into a disjoint element space, so it is a coordinated switch at one
    agreed cycle rather than a migration. The only thing that verifies both
    sides actually made the switch is the canary -- which fires *at* the
    effective cycle, reports `CANARY_FAILED` with no cause attached, and by
    then the pair has lost the cycle.
    """

    def test_no_scheduled_change_publishes_null(self) -> None:
        a, _ = pair()
        assert a.health(NOW)["pending_params_change"] is None

    def test_a_scheduled_change_publishes_both_halves(self) -> None:
        a, _ = pair()
        a.schedule_param_change("0123456789abcdef", CYCLE + 288)
        pending = a.health(NOW)["pending_params_change"]
        assert pending == {"params_digest": "0123456789abcdef",
                           "effective_cycle": CYCLE + 288}
        a.clear_param_change()
        assert a.health(NOW)["pending_params_change"] is None

    def test_half_a_scheduled_change_cannot_be_expressed(self) -> None:
        """One object rather than two nullable fields. "I know what we are
        changing to but not when" is not checkable by a peer, and a field
        that can be filled in halfway eventually is."""
        with pytest.raises(TypeError):
            PendingParamChange(params_digest="0123456789abcdef")   # no cycle
        with pytest.raises(ValueError, match="16 lowercase hex"):
            PendingParamChange(params_digest="soon", effective_cycle=1)
        with pytest.raises(ValueError, match="non-negative"):
            PendingParamChange(params_digest="0123456789abcdef", effective_cycle=-1)

    def test_a_pair_can_verify_the_flag_day_in_advance(self) -> None:
        """The property the whole clause exists for: before the effective
        cycle, each side can confirm the other computed the same target for
        the same cycle -- while a divergence is still cheap to fix."""
        a, b = pair()
        target, when = "0123456789abcdef", CYCLE + 288
        a.schedule_param_change(target, when)
        b.schedule_param_change(target, when)
        assert a.health(NOW)["pending_params_change"] == \
            b.health(NOW)["pending_params_change"]

        b.schedule_param_change(target, when + 1)      # one side mistimed it
        assert a.health(NOW)["pending_params_change"] != \
            b.health(NOW)["pending_params_change"]
