"""§3.2 of the authorization extension — evaluation stage 3, over the mock's
HTTP-shaped entry point.

The core's own evaluation-order cases (transport auth, parse, version, rate,
freshness, cycle) live in `tests/test_mock.py` and need no assertion in
sight. What only exists once the profile is active is stage 3 itself, and the
cases where it changes the answer the core alone would have given.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from psi_discovery import group, element, jurisdiction, pairs, signing
from psi_discovery.authz_vectors import CYCLE, NOW, WEEK_S, _issue_for
from psi_discovery.authz_vectors import _pair as authz_pair
from psi_discovery.mock import BASE, MockPeer
from psi_discovery.params import SharedParameters
from psi_discovery.wire import b64u, to_rfc3339

JUR = (pathlib.Path(__file__).resolve().parent.parent.parent
      / "spec" / "discovery" / "artifacts" / "jurisdiction-e88af834c70f9d2f.txt")
pytestmark = pytest.mark.skipif(not JUR.exists(), reason="published jurisdiction artifact not present")

AUTH = {"alpha": "alpha.example:443", "bravo": "bravo.example:443"}


def build() -> dict[str, MockPeer]:
    art = jurisdiction.load(JUR.read_bytes())
    a_party, b_party = authz_pair(SharedParameters(), art)   # profile on; jur=("FR","INTL")
    parties = {"alpha": a_party, "bravo": b_party}
    keys = {"alpha": signing.generate_key(), "bravo": signing.generate_key()}
    peers = {
        name: MockPeer(party=parties[name], signing_key=keys[name],
                       authority=AUTH[name], clock=lambda: NOW)
        for name in ("alpha", "bravo")
    }
    pinned = {p.keyid: p.signing_key.public_key() for p in peers.values()}
    owners = {p.keyid: name for name, p in peers.items()}
    for p in peers.values():
        p.pinned, p.key_owner = pinned, owners
    return peers


def signed_post(sender: MockPeer, target: MockPeer, path: str, payload: dict):
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    msg = signing.Message("POST", target.authority, path, body)
    si, sig = signing.sign(msg, sender.signing_key, created=NOW, keyid=sender.keyid)
    return target.handle("POST", path, {"Signature-Input": si, "Signature": sig}, body)


def envelope(_from: MockPeer, **overrides) -> dict:
    """A body that passes every stage except the one a test breaks.

    An order test that omits `authorization` is not testing the stage it
    names -- it is testing stage 3, which now (correctly) fires first. Every
    case below therefore starts from a complete, valid envelope and breaks
    exactly one thing.
    """
    payload = {
        "wire_version": "1.0", "timestamp": to_rfc3339(NOW),
        "sender": _from.party.operator_id, "cycle": CYCLE,
        "authorization": _from.party.authorization.own_assertion,
        # Stage 2 requires every §7.1 field, so a body must be complete to reach
        # the stage a test means to break.
        "session_id": "11111111-1111-4111-8111-000000000001",
        "elements": [b64u(group.hash_to_group(
            element.element("832a10fffffffff", 20, 482_136), SharedParameters()))],
    }
    payload.update(overrides)
    return {k: v for k, v in payload.items() if v is not None}


def test_authorization_precedes_version() -> None:
    """Stage 3 above stage 4, and the case that shows the order is real.

    A peer with no assertion speaking an unsupported version satisfies two
    conditions at once; only one order is interoperable.
    """
    peers = build()
    body = envelope(peers["alpha"], wire_version="2.0", authorization=None)
    status, _, out = signed_post(peers["alpha"], peers["bravo"], f"{BASE}/psi/initiate", body)
    assert status == 403
    assert json.loads(out)["error"]["code"] == "AUTHORIZATION_MISSING"


def test_authorization_precedes_the_role_check() -> None:
    """Stage 3 above stage 8. A cold peer with no assertion but also on the
    wrong side of role parity must get AUTHORIZATION_MISSING, not
    ROLE_CONFLICT for a message whose real defect is that it presented
    nothing at all."""
    peers = build()
    wrong_way = "alpha" if pairs.designated_initiator("alpha", "bravo", CYCLE) != "alpha" else "bravo"
    other = "bravo" if wrong_way == "alpha" else "alpha"
    body = envelope(peers[wrong_way], authorization=None)
    status, _, out = signed_post(peers[wrong_way], peers[other], f"{BASE}/psi/initiate", body)
    assert status == 403
    assert json.loads(out)["error"]["code"] == "AUTHORIZATION_MISSING"


def test_an_expired_assertion_beats_a_stale_timestamp() -> None:
    """Stage 3 above stage 6 -- and a *retryability inversion* when it is not.

    `TIMESTAMP_INVALID` is non-retryable and `AUTHORIZATION_EXPIRED` is
    retryable, so getting this order wrong does not merely return a different
    code: it tells a peer holding a fresh assertion to give up on a cycle it
    could have completed.
    """
    peers = build()
    stale = _issue_for("alpha", nbf=NOW - WEEK_S, exp=NOW - 60)
    body = envelope(peers["alpha"], authorization=stale, timestamp=to_rfc3339(NOW - 3600))
    status, _, out = signed_post(peers["alpha"], peers["bravo"], f"{BASE}/psi/initiate", body)
    err = json.loads(out)["error"]
    assert status == 403 and err["code"] == "AUTHORIZATION_EXPIRED"
    assert err["retryable"] is True


def test_a_sender_the_signature_does_not_support_is_refused() -> None:
    """`authz.SUBJECT_BINDING`'s second leg, exercised on its own: the body's
    claimed `sender` matches the presented assertion's `sub` (the first leg
    passes), but the message is actually signed by a *different* operator's
    key. An earlier revision passed the body's claimed sender for both the
    subject comparison and the key-owner comparison, which made the second
    leg a restatement of the first and left this path open; the independent,
    cryptographically verified key owner is what catches it.
    """
    peers = build()
    forged = envelope(peers["alpha"], sender="alpha")     # alpha's own, genuine assertion
    # bravo signs it with its OWN key -- impersonating alpha in the body only.
    status, _, out = signed_post(peers["bravo"], peers["alpha"],
                                 f"{BASE}/psi/initiate", forged)
    # Since rc.1 the CORE refuses this at stage 2 (`api.SENDER_BOUND`: the body's
    # sender must be the signing key's operator), before stage 3 is reached; the
    # extension's second leg is now defence in depth. The point of the test is
    # unchanged -- the forgery must not pass -- and it must be refused
    # non-retryably.
    assert status == 400
    assert json.loads(out)["error"]["code"] == "MALFORMED_REQUEST"
    assert json.loads(out)["error"]["retryable"] is False
    return
    assert json.loads(out)["error"]["code"] == "AUTHORIZATION_INVALID"


def test_the_composed_order_agrees_with_the_model_with_stage_3_populated() -> None:
    """`errors.first_failing` is the pure model; the composition of `mock` and
    `party` under the profile is what a counterparty actually meets."""
    from psi_discovery import errors as E
    peers = build()
    cases = [
        (["AUTHORIZATION_MISSING", "UNSUPPORTED_VERSION"],
         envelope(peers["alpha"], wire_version="2.0", authorization=None)),
        (["AUTHORIZATION_MISSING", "TIMESTAMP_INVALID"],
         envelope(peers["alpha"], authorization=None, timestamp=to_rfc3339(NOW - 3600))),
        (["AUTHORIZATION_MISSING", "CYCLE_INVALID"],
         envelope(peers["alpha"], authorization=None, cycle=CYCLE + 5)),
    ]
    for conditions, body in cases:
        want = E.first_failing(conditions).name
        status, _, out = signed_post(peers["alpha"], peers["bravo"],
                                     f"{BASE}/psi/initiate", body)
        got = json.loads(out)["error"]
        assert got["code"] == want, f"{conditions}: model {want}, pipeline {got}"
        assert status == E.BY_NAME[want].status


def test_scope_mismatch_precedes_declaration_unavailable() -> None:
    """Stage 8 before stage 10, in the composed receiver.

    A responder whose own fleet ingest has collapsed (`DECLARATION_UNAVAILABLE`,
    stage 10) that also receives a wrong `scope_digest` (`SCOPE_MISMATCH`, stage
    8) MUST answer the scope code: the extension puts the digest comparison
    before any element is processed, and `errors.first_failing` -- the pure
    model of [hatm.v1.api.EVAL_ORDER] -- agrees. An earlier revision built its
    own declaration before comparing digests and answered the 503; this pins
    the composed reference to the model.
    """
    from psi_discovery import errors as E
    peers = build()
    # CYCLE is odd: bravo is the designated initiator. Sending the other way
    # would be refused ROLE_CONFLICT before ever reaching the code in question.
    # `session_id` must be present -- party.respond() reads it by direct
    # indexing before either of the two conditions under test is reached; see
    # `test_a_missing_required_field_crashes_instead_of_malformed_request` for
    # what happens when it (or `sender`) is absent instead.
    body = envelope(peers["bravo"], scope_digest="0" * 16,
                    session_id="11111111-1111-4111-8111-000000000001")
    peers["alpha"].party.fleet_ingest_ok = False
    status, _, out = signed_post(peers["bravo"], peers["alpha"], f"{BASE}/psi/initiate", body)
    got = json.loads(out)["error"]["code"]
    want = E.first_failing(["SCOPE_MISMATCH", "DECLARATION_UNAVAILABLE"]).name
    assert got == want, (
        f"model says {want} (stage 8 precedes stage 10); the composed reference "
        f"answered {got!r} instead -- Party.respond() calls self.declaration() "
        f"(raising DECLARATION_UNAVAILABLE for the responder's own ingest state) "
        f"before comparing scope_digest against the request")


def test_authorization_is_published_on_health() -> None:
    """[hatm.v1.authz.PUBLISH] -- `/health` MAY carry the assertion, and it is
    RECOMMENDED because the endpoint needs no trust: the assertion is a JWS
    that authenticates itself against the annex roots."""
    peers = build()
    status, _, body = peers["alpha"].handle("GET", f"{BASE}/health", {}, b"")
    assert status == 200
    payload = json.loads(body)
    assert payload["authorization"] == peers["alpha"].party.authorization.own_assertion
