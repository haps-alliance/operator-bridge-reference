"""§13.2 — the reference mock, over its pure entry point.

`handle()` is a function, so these run without a socket. `serve()` is the thin
wrapper around it and is exercised once, over a real port, at the end.

The core profile needs no jurisdiction artifact, no authority key and no
assertion: every peer here runs the bare wire contract. Stage-3 cases (the
`authz-v1` conditions and their place ahead of version, freshness, cycle and
role) live in `tests/authz/test_authz_mock.py`, built with the profile on.
"""
from __future__ import annotations

import json

from psi_discovery import group, element, pairs, signing
from psi_discovery.mock import BASE, MockPeer
from psi_discovery.params import SharedParameters
from psi_discovery.party import Party
from psi_discovery.wire import b64u, to_rfc3339

NOW = 1_787_100_000
CYCLE = pairs.cycle_of(NOW)
AUTH_A, AUTH_B = "alpha.example:443", "bravo.example:443"


def build() -> dict[str, MockPeer]:
    params = SharedParameters()
    keys = {"alpha": signing.generate_key(), "bravo": signing.generate_key()}
    peers = {
        name: MockPeer(party=Party(name, params=params), signing_key=keys[name],
                       authority=authority, clock=lambda: NOW)
        for name, authority in (("alpha", AUTH_A), ("bravo", AUTH_B))
    }
    pinned = {p.keyid: p.signing_key.public_key() for p in peers.values()}
    owners = {p.keyid: name for name, p in peers.items()}
    for p in peers.values():
        p.pinned, p.key_owner = pinned, owners
    peers["alpha"].party.peer_caps["bravo"] = peers["bravo"].party.cap
    peers["bravo"].party.peer_caps["alpha"] = peers["alpha"].party.cap
    return peers


def signed_post(sender: MockPeer, target: MockPeer, path: str, payload: dict):
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    msg = signing.Message("POST", target.authority, path, body)
    si, sig = signing.sign(msg, sender.signing_key, created=NOW, keyid=sender.keyid)
    return target.handle("POST", path, {"Signature-Input": si, "Signature": sig}, body)


def envelope(_from: MockPeer, **overrides) -> dict:
    payload = {"wire_version": "1.0", "timestamp": to_rfc3339(NOW),
               "sender": _from.party.operator_id, "cycle": CYCLE,
               # Stage 2 requires every §7.1 field, so a body must be complete to
               # reach the stage a test means to break.
               "session_id": "11111111-1111-4111-8111-000000000001",
               "elements": [b64u(group.hash_to_group(
                   element.element("832a10fffffffff", 20, 482_136), SharedParameters()))]}
    payload.update(overrides)
    return {k: v for k, v in payload.items() if v is not None}


def test_health_is_unauthenticated() -> None:
    """§7.4 -- the surface a party reaches for precisely when signing is what is
    broken. Requiring a signature to diagnose signing is a closed loop."""
    peers = build()
    status, headers, body = peers["alpha"].handle("GET", f"{BASE}/health", {}, b"")
    assert status == 200
    payload = json.loads(body)
    assert payload["params_digest"] == SharedParameters().params_digest()
    assert payload["supported_wire_versions"] == ["1.0"]
    assert "authorization" not in payload           # core profile: nothing to publish
    assert "signature" not in {k.lower() for k in headers}


def test_an_unsigned_request_is_refused() -> None:
    peers = build()
    status, _, body = peers["bravo"].handle("POST", f"{BASE}/psi/initiate", {}, b"{}")
    assert status == 401
    assert json.loads(body)["error"]["code"] == "SIGNATURE_INVALID"


def test_an_unknown_key_gets_its_own_code() -> None:
    peers = build()
    stranger = signing.generate_key()
    body = b"{}"
    msg = signing.Message("POST", AUTH_B, f"{BASE}/psi/initiate", body)
    si, sig = signing.sign(msg, stranger, created=NOW, keyid="nobody-k1")
    status, _, out = peers["bravo"].handle(
        "POST", f"{BASE}/psi/initiate", {"Signature-Input": si, "Signature": sig}, body)
    assert status == 401 and json.loads(out)["error"]["code"] == "KEY_UNKNOWN"


class TestEvaluationOrderOverHttp:
    """The core's stages only: 1, 2, 4, 5, 6, 7. Stage 3 (`authz-v1`) and its
    interaction with these has no core-profile analogue, since the core
    profile has no condition there at all."""

    def test_transport_auth_precedes_parsing(self) -> None:
        """An unparseable body with no signature is 401, not 400."""
        peers = build()
        status, _, out = peers["bravo"].handle(
            "POST", f"{BASE}/psi/initiate", {}, b"not json")
        assert status == 401 and json.loads(out)["error"]["code"] == "SIGNATURE_INVALID"

    def test_parsing_precedes_version(self) -> None:
        peers = build()
        body = b"not json"
        msg = signing.Message("POST", AUTH_B, f"{BASE}/psi/initiate", body)
        si, sig = signing.sign(msg, peers["alpha"].signing_key, created=NOW,
                               keyid=peers["alpha"].keyid)
        status, _, out = peers["bravo"].handle(
            "POST", f"{BASE}/psi/initiate", {"Signature-Input": si, "Signature": sig}, body)
        assert status == 400 and json.loads(out)["error"]["code"] == "MALFORMED_REQUEST"

    def test_an_unsupported_version_is_426(self) -> None:
        peers = build()
        status, _, out = signed_post(peers["alpha"], peers["bravo"],
                                     f"{BASE}/psi/initiate",
                                     envelope(peers["alpha"], wire_version="2.0"))
        assert status == 426
        assert json.loads(out)["error"]["code"] == "UNSUPPORTED_VERSION"

    def test_a_stale_timestamp_is_refused(self) -> None:
        peers = build()
        status, _, out = signed_post(
            peers["alpha"], peers["bravo"], f"{BASE}/psi/initiate",
            envelope(peers["alpha"], timestamp=to_rfc3339(NOW - 3600)))
        assert status == 400
        assert json.loads(out)["error"]["code"] == "TIMESTAMP_INVALID"

    def test_a_cycle_outside_the_window_is_refused(self) -> None:
        peers = build()
        status, _, out = signed_post(
            peers["alpha"], peers["bravo"], f"{BASE}/psi/initiate",
            envelope(peers["alpha"], cycle=CYCLE + 5))
        assert status == 400 and json.loads(out)["error"]["code"] == "CYCLE_INVALID"

    def test_the_composed_order_agrees_with_the_model_for_the_core_pairs(self) -> None:
        """`errors.first_failing` is the pure model of `api.EVAL_ORDER`; the
        composition of `mock` and `party` is what a counterparty actually
        meets. A suite that pins the model and the pipeline separately
        certifies two different orders and notices nothing."""
        from psi_discovery import errors as E
        peers = build()
        cases = [
            (["UNSUPPORTED_VERSION", "TIMESTAMP_INVALID"],
             envelope(peers["alpha"], wire_version="2.0",
                      timestamp=to_rfc3339(NOW - 3600))),
            (["TIMESTAMP_INVALID", "CYCLE_INVALID"],
             envelope(peers["alpha"], timestamp=to_rfc3339(NOW - 3600),
                      cycle=CYCLE + 5)),
            (["UNSUPPORTED_VERSION", "CYCLE_INVALID"],
             envelope(peers["alpha"], wire_version="2.0", cycle=CYCLE + 5)),
        ]
        for conditions, body in cases:
            want = E.first_failing(conditions).name
            status, _, out = signed_post(peers["alpha"], peers["bravo"],
                                         f"{BASE}/psi/initiate", body)
            got = json.loads(out)["error"]
            assert got["code"] == want, f"{conditions}: model {want}, pipeline {got}"
            assert status == E.BY_NAME[want].status
            assert got["retryable"] == E.BY_NAME[want].retryable


def test_responses_are_signed_and_errors_too() -> None:
    """§8 opens "Every request and response is signed" -- including refusals,
    or a peer cannot tell a genuine rejection from an injected one."""
    peers = build()
    status, headers, body = signed_post(
        peers["alpha"], peers["bravo"], f"{BASE}/psi/initiate",
        envelope(peers["alpha"], wire_version="2.0"))
    assert status == 426
    msg = signing.Message("POST", AUTH_B, f"{BASE}/psi/initiate", body, status=426)
    assert signing.verify(msg, headers["signature-input"], headers["signature"],
                          now=NOW, pinned={peers["bravo"].keyid:
                                          peers["bravo"].signing_key.public_key()})


def test_an_internal_fault_never_leaks_a_stack_trace() -> None:
    peers = build()
    peers["bravo"].party = None                      # force an unexpected failure
    status, _, out = signed_post(
        peers["alpha"], peers["bravo"], f"{BASE}/psi/initiate",
        {"wire_version": "1.0", "timestamp": to_rfc3339(NOW),
         "sender": "alpha", "cycle": CYCLE})
    payload = json.loads(out)
    assert status == 500 and payload["error"]["code"] == "INTERNAL_ERROR"
    assert payload["error"]["retryable"] is True
    assert "Traceback" not in payload["error"]["message"]


def test_a_full_exchange_over_the_adapter() -> None:
    """Both rounds through `handle()`, with real signatures on every message."""
    peers = build()
    initiator = "alpha" if CYCLE % 2 == 0 else "bravo"
    responder = "bravo" if initiator == "alpha" else "alpha"
    peers[initiator].inject([("830800fffffffff", 20_000.0)])
    peers[responder].inject([("830800fffffffff", 20_000.0)])

    r1 = peers[initiator].party.initiate(responder, CYCLE, NOW)
    status, _, body = signed_post(peers[initiator], peers[responder],
                                  f"{BASE}/psi/initiate", r1)
    assert status == 200, body
    r2 = json.loads(body)

    r3, matches = peers[initiator].party.complete(responder, r2, NOW)
    status, _, body = signed_post(peers[initiator], peers[responder],
                                  f"{BASE}/psi/complete", r3)
    assert status == 200, body
    assert json.loads(body)["intersections_found"] == len(matches)
    assert any("830800" in m for m in matches), "the planted cell should match"


def test_the_server_runs_on_a_real_port() -> None:
    """`serve()` is a thin wrapper, exercised once so it cannot rot unnoticed."""
    import threading
    import urllib.request

    from psi_discovery.mock import serve

    peers = build()
    httpd = serve(peers["alpha"], port=0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        port = httpd.server_address[1]
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}{BASE}/health", timeout=5) as r:
            assert r.status == 200
            assert json.loads(r.read())["wire_version"] == "1.0"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_the_jwks_is_served_where_the_index_points_a_peer() -> None:
    """`jwks()` built the document and nothing routed to it.

    §8.1 tells a party to fetch its peer's keys from the `jwks_url` in the index, and
    every entry there uses this well-known path — so a mock that answers
    MALFORMED_REQUEST for it cannot be pinned by anyone, and the defect is invisible to
    any test that calls `jwks()` directly rather than going through `handle()`.
    """
    from psi_discovery.mock import JWKS_PATH

    peer = build()["alpha"]
    status, headers, body = peer.handle("GET", JWKS_PATH, {}, b"")
    assert status == 200, body
    assert headers["content-type"] == "application/json"

    served = json.loads(body)
    assert served == peer.jwks(), "the route does not serve what jwks() builds"
    entry = served["keys"][0]
    assert entry["kid"] == peer.keyid and entry["alg"] == "ES256"
    assert "d" not in entry, "the private half must never appear in a JWKS"

    # Unsigned, like /health: a party fetching keys has nothing to verify a signature
    # with yet, which is the entire reason it is fetching them.
    assert "signature" not in {k.lower() for k in headers}


def test_serve_can_bind_an_interface_a_container_can_reach() -> None:
    """The default is loopback, which is right on a developer's machine and fatal in a
    container: a process bound to 127.0.0.1 inside one never receives an outside
    request, and the symptom is a health check that times out with an empty log.
    """
    from psi_discovery.mock import serve

    peer = build()["alpha"]
    httpd = serve(peer, port=0)
    try:
        assert httpd.server_address[0] == "127.0.0.1", "the safe default has moved"
    finally:
        httpd.server_close()

    httpd = serve(peer, port=0, host="0.0.0.0")
    try:
        assert httpd.server_address[0] == "0.0.0.0"
    finally:
        httpd.server_close()
