"""`testkit/hosted/mock_index.py`: registration from the participant index.

Fixtures build a minimal, valid `Directory` by hand: the published example
index's keys are Appendix A's test keys and its rows name no `test_endpoint`.
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time

from cryptography.hazmat.primitives.asymmetric import ec
from psi_discovery import pairs, signing
from psi_discovery.directory import Directory
from psi_discovery.mock import MockPeer
from psi_discovery.params import SharedParameters
from psi_discovery.party import Party

import mock_server
from testkit import mock_gate1
from testkit.hosted import mock_client, mock_index, serve_mock

NOW = 1_735_689_600
SINCE = "2026-09-01"
PARAMS_DIGEST = SharedParameters().params_digest()
INDEX_URL = "https://index.example/participants.json"
#: Obviously fake: never a value that could be mistaken for a real secret.
FAKE_TOKEN = "test-fixture-index-token-not-real"          # noqa: S105


class FakeClock:
    def __init__(self, now: int) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now += seconds


class FakeFetch:
    """A `Fetch` answering from a `{url: (status, body)}` table, recording every
    `(url, headers)` it was asked for. `headers` is an optional `{url: {name: value}}`
    table of response headers, default none for every url."""

    def __init__(self, responses: dict[str, tuple[int, bytes]],
                headers: dict[str, dict[str, str]] | None = None) -> None:
        self.responses = responses
        self.headers = headers or {}
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url, headers, timeout_s, max_bytes):
        self.calls.append((url, dict(headers)))
        if url not in self.responses:
            return 404, b"not found", {}
        status, body = self.responses[url]
        return status, body, self.headers.get(url, {})


class _RaisingFetch:
    """A `Fetch` that always raises -- a transport fault, never an HTTP answer."""

    def __init__(self, exc: Exception) -> None:
        self._exc = exc
        self.calls: list[tuple] = []

    def __call__(self, url, headers, timeout_s, max_bytes):
        self.calls.append((url, dict(headers)))
        raise self._exc


def _keypair() -> tuple[ec.EllipticCurvePrivateKey, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    return key, signing.jwk_thumbprint(key.public_key())


def _jwks_body(*keys: ec.EllipticCurvePrivateKey) -> bytes:
    return json.dumps({"keys": [signing.jwks_entry(k.public_key()) for k in keys]}).encode()


def _operator(operator_id: str, *, status: str = "live", test_endpoint: str | None = None,
             cap: int = 200, client_timeout_s: int = 20) -> dict:
    row = {
        "operator_id": operator_id, "status": status, "since": SINCE,
        "authority": f"{operator_id}.example:443",
        "base_url": f"https://{operator_id}.example/hatm/v1/",
        "jwks_url": f"https://{operator_id}.example/.well-known/hatm-jwks.json",
        "cap": cap, "rate_limit_rpm": 4, "staleness_warn_s": 180, "staleness_max_s": 1800,
        "client_timeout_s": client_timeout_s,
        "contacts": {"technical": "eng@example.test", "operations": "ops@example.test"},
    }
    if test_endpoint is not None:
        row["test_endpoint"] = test_endpoint
    return row


def _index_doc(operators: list[dict]) -> dict:
    return {"index_version": SINCE, "params_digest": PARAMS_DIGEST,
           "defaults": {"interval_s": 300, "retention_days": 183, "profiles": [],
                       "wire_version": "1.0"},
           "operators": operators, "pairs": []}


def _index_text(operators: list[dict]) -> bytes:
    return json.dumps(_index_doc(operators)).encode()


def _directory(operators: list[dict]) -> Directory:
    return Directory.from_json(_index_text(operators).decode())


def _peer(operator_id: str = "refmock", *, clock) -> MockPeer:
    key = ec.generate_private_key(ec.SECP256R1())
    party = Party(operator_id, params=SharedParameters())
    return MockPeer(party=party, signing_key=key, authority=f"{operator_id}.test:443",
                    clock=clock)


def _no_log(*_args, **_kwargs) -> None:
    pass


# -- keys_from_jwks: pure ------------------------------------------------------------

def test_a_key_whose_kid_is_not_its_thumbprint_or_not_p256_is_not_registered() -> None:
    included_key, included_kid = _keypair()
    mismatched_key, _ = _keypair()
    _, unrelated_kid = _keypair()
    p384 = ec.generate_private_key(ec.SECP384R1())
    numbers = p384.public_key().public_numbers()

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    doc = {"keys": [
        signing.jwks_entry(included_key.public_key()),
        {**signing.jwk(mismatched_key.public_key()), "kid": unrelated_kid},
        {"kty": "EC", "crv": "P-384", "kid": "not-even-checked",
         "x": b64u(numbers.x.to_bytes(48, "big")), "y": b64u(numbers.y.to_bytes(48, "big"))},
    ]}

    result = mock_index.keys_from_jwks(doc)

    assert set(result) == {included_kid}
    assert result[included_kid].public_numbers() == included_key.public_key().public_numbers()


# -- registrations: pure apart from `fetch` -------------------------------------------

def test_an_operator_with_a_test_endpoint_is_registered_from_its_test_deployments_jwks() -> None:
    key, kid = _keypair()
    endpoint = "http://127.0.0.1:7/hatm/v1/"
    jwks_url = mock_index.jwks_url_for(endpoint)
    fetch = FakeFetch({jwks_url: (200, _jwks_body(key))})
    directory = _directory([_operator("alpha", test_endpoint=endpoint, cap=150,
                                      client_timeout_s=9)])

    regs, _complete = mock_index.registrations(directory, mock_id="refmock", reserved=(),
                                    max_peer_cap=20_000, fetch=fetch, allow_loopback_http=True,
                                    log=_no_log)

    assert len(regs) == 1
    reg = regs[0]
    assert reg.operator_id == "alpha"
    assert reg.cap == 150
    assert set(reg.keys) == {kid}
    assert reg.keys[kid].public_numbers() == key.public_key().public_numbers()
    assert reg.joiner == mock_client.Joiner(operator_id="alpha", test_endpoint=endpoint,
                                            test_authority="127.0.0.1:7", rate_limit_rpm=4,
                                            client_timeout_s=9)
    assert fetch.calls == [(jwks_url, {"Accept": "application/json"})]


def test_a_withdrawn_operator_the_mocks_own_id_and_a_row_without_a_test_endpoint_are_skipped() -> None:
    ep_withdrawn = "http://127.0.0.1:10/hatm/v1/"
    ep_mock = "http://127.0.0.1:11/hatm/v1/"
    ep_alpha = "http://127.0.0.1:12/hatm/v1/"
    withdrawn_key, _ = _keypair()
    mock_key, _ = _keypair()
    alpha_key, _ = _keypair()
    fetch = FakeFetch({
        mock_index.jwks_url_for(ep_withdrawn): (200, _jwks_body(withdrawn_key)),
        mock_index.jwks_url_for(ep_mock): (200, _jwks_body(mock_key)),
        mock_index.jwks_url_for(ep_alpha): (200, _jwks_body(alpha_key)),
    })
    directory = _directory([
        _operator("bygone", status="withdrawn", test_endpoint=ep_withdrawn),
        _operator("refmock", test_endpoint=ep_mock),
        _operator("quiet", test_endpoint=None),
        _operator("alpha", test_endpoint=ep_alpha),
    ])

    regs, _complete = mock_index.registrations(directory, mock_id="refmock", reserved=(),
                                    max_peer_cap=20_000, fetch=fetch, allow_loopback_http=True,
                                    log=_no_log)

    assert {r.operator_id for r in regs} == {"alpha"}


def test_a_cap_above_the_clamp_is_clamped() -> None:
    key, _ = _keypair()
    endpoint = "http://127.0.0.1:13/hatm/v1/"
    fetch = FakeFetch({mock_index.jwks_url_for(endpoint): (200, _jwks_body(key))})
    directory = _directory([_operator("alpha", test_endpoint=endpoint, cap=50_000)])

    regs, _complete = mock_index.registrations(directory, mock_id="refmock", reserved=(),
                                    max_peer_cap=20_000, fetch=fetch, allow_loopback_http=True,
                                    log=_no_log)

    assert regs[0].cap == 20_000


def test_two_operators_cannot_own_one_key_and_the_later_row_loses() -> None:
    shared_key, _ = _keypair()
    ep_a = "http://127.0.0.1:14/hatm/v1/"
    ep_b = "http://127.0.0.1:15/hatm/v1/"
    fetch = FakeFetch({
        mock_index.jwks_url_for(ep_a): (200, _jwks_body(shared_key)),
        mock_index.jwks_url_for(ep_b): (200, _jwks_body(shared_key)),
    })
    directory = _directory([_operator("alpha", test_endpoint=ep_a),
                            _operator("bravo", test_endpoint=ep_b)])

    regs, _complete = mock_index.registrations(directory, mock_id="refmock", reserved=(),
                                    max_peer_cap=20_000, fetch=fetch, allow_loopback_http=True,
                                    log=_no_log)

    assert {r.operator_id for r in regs} == {"alpha"}


def test_a_refused_endpoint_is_never_fetched_even_on_a_worker(monkeypatch) -> None:
    import socket

    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                                         ("10.0.0.1", 443))])
    cases = ("http://alpha.example/hatm/v1/",          # plain http, not loopback
            "https://93.184.216.34/hatm/v1/",          # an IP literal
            "https://joiner.example/hatm/v1/")         # resolves to a non-global address
    for endpoint in cases:
        fetch = FakeFetch({})
        directory = _directory([_operator("alpha", test_endpoint=endpoint)])

        regs, _complete = mock_index.registrations(directory, mock_id="refmock", reserved=(),
                                        max_peer_cap=20_000, fetch=fetch,
                                        allow_loopback_http=False, log=_no_log)

        assert regs == [], endpoint
        assert fetch.calls == [], endpoint


# -- concurrent JWKS reads: `_read_all` ------------------------------------------------

def test_jwks_are_fetched_concurrently() -> None:
    barrier = threading.Barrier(2, timeout=3)
    key_a, kid_a = _keypair()
    key_b, kid_b = _keypair()
    ep_a, ep_b = "http://127.0.0.1:60/hatm/v1/", "http://127.0.0.1:61/hatm/v1/"

    def fetch(url, _headers, _timeout_s, _max_bytes):
        barrier.wait()          # only released once BOTH rows have reached it
        key = key_a if url == mock_index.jwks_url_for(ep_a) else key_b
        return 200, _jwks_body(key), {}

    directory = _directory([_operator("alpha", test_endpoint=ep_a),
                            _operator("bravo", test_endpoint=ep_b)])
    regs, _complete = mock_index.registrations(directory, mock_id="refmock", reserved=(),
                                    max_peer_cap=20_000, fetch=fetch, allow_loopback_http=True,
                                    log=_no_log)
    assert {r.operator_id for r in regs} == {"alpha", "bravo"}
    assert {kid_a, kid_b} <= {kid for r in regs for kid in r.keys}


def test_the_callers_key_ends_the_wait(monkeypatch) -> None:
    monkeypatch.setattr(mock_index, "JWKS_GRACE_S", 0.05)
    gate = threading.Event()
    key_a, _kid_a = _keypair()
    key_b, kid_b = _keypair()
    ep_a, ep_b = "http://127.0.0.1:62/hatm/v1/", "http://127.0.0.1:63/hatm/v1/"

    def fetch(url, _headers, _timeout_s, _max_bytes):
        if url == mock_index.jwks_url_for(ep_a):
            gate.wait(3)                        # never set within the test: A stays slow
            return 200, _jwks_body(key_a), {}
        return 200, _jwks_body(key_b), {}

    directory = _directory([_operator("alpha", test_endpoint=ep_a),
                            _operator("bravo", test_endpoint=ep_b)])
    logs: list[tuple] = []
    log = lambda severity, event, **fields: logs.append((severity, event, fields))   # noqa: E731
    start = time.monotonic()
    try:
        regs, _complete = mock_index.registrations(directory, mock_id="refmock", reserved=(),
                                        max_peer_cap=20_000, fetch=fetch,
                                        allow_loopback_http=True, log=log,
                                        wanted_keyid=kid_b, wait_s=30)
    finally:
        gate.set()
    assert time.monotonic() - start < 2
    assert {r.operator_id for r in regs} == {"bravo"}
    assert ("INFO", "operator_skipped", {"operator_id": "alpha", "reason": "not_waited_for"}) \
        in logs


def test_a_row_a_moment_slower_than_the_caller_is_still_registered() -> None:
    """Two joiners in the same minute on a fresh instance: the pass that finds the first
    one's key must not leave the second, read a moment later, to a minute of KEY_UNKNOWN."""
    bravo_answered = threading.Event()
    key_b, kid_b = _keypair()
    key_c, _kid_c = _keypair()
    ep_b, ep_c = "http://127.0.0.1:66/hatm/v1/", "http://127.0.0.1:67/hatm/v1/"

    def fetch(url, _headers, _timeout_s, _max_bytes):
        if url == mock_index.jwks_url_for(ep_b):
            bravo_answered.set()
            return 200, _jwks_body(key_b), {}
        bravo_answered.wait(3)                  # charlie always finishes AFTER bravo
        return 200, _jwks_body(key_c), {}

    directory = _directory([_operator("bravo", test_endpoint=ep_b),
                            _operator("charlie", test_endpoint=ep_c)])
    regs, _complete = mock_index.registrations(directory, mock_id="refmock", reserved=(),
                                    max_peer_cap=20_000, fetch=fetch,
                                    allow_loopback_http=True, log=_no_log,
                                    wanted_keyid=kid_b, wait_s=30)
    assert {r.operator_id for r in regs} == {"bravo", "charlie"}


def test_without_a_wanted_key_the_wait_is_the_callers_wait_s() -> None:
    gate = threading.Event()
    key_a, _kid_a = _keypair()
    key_b, _kid_b = _keypair()
    ep_a, ep_b = "http://127.0.0.1:64/hatm/v1/", "http://127.0.0.1:65/hatm/v1/"

    def fetch(url, _headers, _timeout_s, _max_bytes):
        if url == mock_index.jwks_url_for(ep_a):
            gate.wait(3)
            return 200, _jwks_body(key_a), {}
        return 200, _jwks_body(key_b), {}

    directory = _directory([_operator("alpha", test_endpoint=ep_a),
                            _operator("bravo", test_endpoint=ep_b)])
    start = time.monotonic()
    try:
        regs, _complete = mock_index.registrations(directory, mock_id="refmock", reserved=(),
                                        max_peer_cap=20_000, fetch=fetch,
                                        allow_loopback_http=True, log=_no_log,
                                        wanted_keyid=None, wait_s=0.2)
    finally:
        gate.set()
    assert time.monotonic() - start < 2
    assert {r.operator_id for r in regs} == {"bravo"}


# -- a row not read this time keeps what `prior` says it had -------------------------

def test_a_row_whose_jwks_was_not_read_keeps_its_registration() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    op_key, op_kid = _keypair()
    endpoint = "http://127.0.0.1:66/hatm/v1/"
    index_body = _index_text([_operator("alpha", test_endpoint=endpoint)])
    reads = {"n": 0}

    def fetch(url, _headers, _timeout_s, _max_bytes):
        if url == INDEX_URL:
            return 200, index_body, {}
        reads["n"] += 1
        if reads["n"] > 1:
            raise TimeoutError("cold start")
        return 200, _jwks_body(op_key), {}

    joiners: dict = {}
    logs: list[tuple] = []
    log = lambda severity, event, **fields: logs.append((severity, event, fields))   # noqa: E731
    registry = mock_index.IndexRegistry(peer, threading.Lock(), joiners, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=log)
    assert registry.refresh_if_due(reason="stale") is True
    assert op_kid in peer.key_owner

    clock.advance(mock_index.STALE_AFTER_S)
    logs.clear()
    assert registry.refresh_if_due(reason="stale") is True

    assert peer.key_owner[op_kid] == "alpha"
    assert peer.pinned[op_kid].public_numbers() == op_key.public_key().public_numbers()
    assert peer.party.peer_caps["alpha"] == 200
    assert joiners["alpha"].test_endpoint == endpoint
    success = [f for (_s, e, f) in logs if e == "index_refreshed"]
    assert success and success[-1]["kept"] == 1


def test_a_jwks_that_was_read_without_the_key_loses_it() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    old_key, old_kid = _keypair()
    new_key, new_kid = _keypair()
    endpoint = "http://127.0.0.1:67/hatm/v1/"
    index_body = _index_text([_operator("alpha", test_endpoint=endpoint)])
    current = [old_key]

    def fetch(url, _headers, _timeout_s, _max_bytes):
        if url == INDEX_URL:
            return 200, index_body, {}
        return 200, _jwks_body(current[0]), {}

    joiners: dict = {}
    registry = mock_index.IndexRegistry(peer, threading.Lock(), joiners, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)
    assert registry.refresh_if_due(reason="stale") is True
    assert old_kid in peer.key_owner

    current[0] = new_key
    clock.advance(mock_index.STALE_AFTER_S)
    assert registry.refresh_if_due(reason="stale") is True

    assert old_kid not in peer.key_owner and old_kid not in peer.pinned
    assert peer.key_owner[new_kid] == "alpha"


def test_a_kept_row_whose_test_endpoint_changed_is_not_kept() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    op_key, op_kid = _keypair()
    ep1, ep2 = "http://127.0.0.1:68/hatm/v1/", "http://127.0.0.1:69/hatm/v1/"
    bodies = {"index": _index_text([_operator("alpha", test_endpoint=ep1)])}

    def fetch(url, _headers, _timeout_s, _max_bytes):
        if url == INDEX_URL:
            return 200, bodies["index"], {}
        if url == mock_index.jwks_url_for(ep1):
            return 200, _jwks_body(op_key), {}
        raise TimeoutError("ep2 unreadable")

    joiners: dict = {}
    registry = mock_index.IndexRegistry(peer, threading.Lock(), joiners, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)
    assert registry.refresh_if_due(reason="stale") is True
    assert "alpha" in joiners

    bodies["index"] = _index_text([_operator("alpha", test_endpoint=ep2)])
    clock.advance(mock_index.STALE_AFTER_S)
    assert registry.refresh_if_due(reason="stale") is True

    assert "alpha" not in joiners
    assert op_kid not in peer.key_owner


def test_an_earlier_row_wins_a_key_over_a_kept_later_row() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    shared_key, shared_kid = _keypair()
    ep_alpha, ep_beta = "http://127.0.0.1:70/hatm/v1/", "http://127.0.0.1:71/hatm/v1/"
    index_body = _index_text([_operator("alpha", test_endpoint=ep_alpha),
                              _operator("beta", test_endpoint=ep_beta)])

    def fetch_pass1(url, _headers, _timeout_s, _max_bytes):
        if url == INDEX_URL:
            return 200, index_body, {}
        if url == mock_index.jwks_url_for(ep_alpha):
            raise TimeoutError("alpha not read in pass 1")
        return 200, _jwks_body(shared_key), {}             # beta publishes K

    joiners: dict = {}
    registry = mock_index.IndexRegistry(peer, threading.Lock(), joiners, index_url=INDEX_URL,
                                        token=None, fetch=fetch_pass1, allow_loopback_http=True,
                                        clock=clock, log=_no_log)
    assert registry.refresh_if_due(reason="stale") is True
    assert peer.key_owner.get(shared_kid) == "beta"

    def fetch_pass2(url, _headers, _timeout_s, _max_bytes):
        if url == INDEX_URL:
            return 200, index_body, {}
        if url == mock_index.jwks_url_for(ep_alpha):
            return 200, _jwks_body(shared_key), {}         # alpha now publishes K too
        raise TimeoutError("beta not read in pass 2")

    registry._fetch = fetch_pass2
    logs: list[tuple] = []
    registry._log = lambda severity, event, **fields: logs.append((severity, event, fields))
    clock.advance(mock_index.STALE_AFTER_S)
    assert registry.refresh_if_due(reason="stale") is True

    assert peer.key_owner[shared_kid] == "alpha"
    assert "beta" not in joiners
    skipped = [f for (_s, e, f) in logs
              if e == "operator_skipped" and f["operator_id"] == "beta"]
    assert skipped and skipped[-1]["reason"] == "key_claimed"


# -- IndexRegistry: state, the shared lock, the bootstrap file's priority ------------

def test_the_bootstrap_file_wins_over_the_index() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    bootstrap_key, bootstrap_kid = _keypair()
    joiners = {"alpha": mock_client.Joiner(operator_id="alpha",
                                          test_endpoint="http://127.0.0.1:20/hatm/v1/",
                                          test_authority="127.0.0.1:20")}
    peer.key_owner[bootstrap_kid] = "alpha"
    peer.pinned[bootstrap_kid] = bootstrap_key.public_key()
    peer.party.peer_caps["alpha"] = 111

    index_key, index_kid = _keypair()
    endpoint = "http://127.0.0.1:21/hatm/v1/"
    fetch = FakeFetch({
        INDEX_URL: (200, _index_text([_operator("alpha", test_endpoint=endpoint, cap=999)])),
        mock_index.jwks_url_for(endpoint): (200, _jwks_body(index_key)),
    })
    registry = mock_index.IndexRegistry(peer, threading.Lock(), joiners, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)

    assert registry.refresh_if_due(reason="stale") is True

    assert joiners["alpha"].test_endpoint == "http://127.0.0.1:20/hatm/v1/"
    assert peer.party.peer_caps["alpha"] == 111
    assert peer.key_owner[bootstrap_kid] == "alpha"
    assert index_kid not in peer.key_owner


def test_the_token_goes_to_the_index_url_and_nowhere_else() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    op_key, _ = _keypair()
    endpoint = "http://127.0.0.1:25/hatm/v1/"
    jwks_url = mock_index.jwks_url_for(endpoint)
    fetch = FakeFetch({
        INDEX_URL: (200, _index_text([_operator("alpha", test_endpoint=endpoint)])),
        jwks_url: (200, _jwks_body(op_key)),
    })
    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=FAKE_TOKEN, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)

    assert registry.refresh_if_due(reason="stale") is True

    calls = dict(fetch.calls)
    assert calls[INDEX_URL].get("Authorization") == f"Bearer {FAKE_TOKEN}"
    assert "Authorization" not in calls[jwks_url]


def _one_good_registration(clock: FakeClock):
    """A peer with "alpha" registered from a first, successful refresh."""
    peer = _peer(clock=clock)
    joiners: dict = {}
    op_key, op_kid = _keypair()
    endpoint = "http://127.0.0.1:26/hatm/v1/"
    jwks_url = mock_index.jwks_url_for(endpoint)
    fetch = FakeFetch({
        INDEX_URL: (200, _index_text([_operator("alpha", test_endpoint=endpoint)])),
        jwks_url: (200, _jwks_body(op_key)),
    })
    registry = mock_index.IndexRegistry(peer, threading.Lock(), joiners, index_url=INDEX_URL,
                                        token=FAKE_TOKEN, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)
    assert registry.refresh_if_due(reason="stale") is True
    assert "alpha" in joiners
    return peer, joiners, registry, op_kid


def test_a_failed_refresh_keeps_the_last_good_registry_and_says_so_once() -> None:
    cases = (
        (lambda: FakeFetch({INDEX_URL: (401, b"denied-body-marker")}), "status_401"),
        (lambda: _RaisingFetch(RuntimeError("network is down")), "RuntimeError"),
        (lambda: FakeFetch({INDEX_URL: (200, b"{not json")}), "DirectoryInvalid"),
        (lambda: FakeFetch({INDEX_URL: (200, json.dumps({"index_version": SINCE}).encode())}),
         "DirectoryInvalid"),
    )
    for build_fetch, expected_reason in cases:
        clock = FakeClock(NOW)
        peer, joiners, registry, op_kid = _one_good_registration(clock)
        good_caps, good_owner = dict(peer.party.peer_caps), dict(peer.key_owner)
        good_joiners, good_refreshed_at = dict(joiners), registry.refreshed_at

        logs: list[tuple] = []
        registry._log = lambda severity, event, **fields: logs.append((severity, event, fields))
        registry._fetch = build_fetch()
        clock.advance(mock_index.STALE_AFTER_S)

        assert registry.refresh_if_due(reason="stale") is True, expected_reason

        assert dict(peer.party.peer_caps) == good_caps, expected_reason
        assert dict(peer.key_owner) == good_owner, expected_reason
        assert dict(joiners) == good_joiners, expected_reason
        assert registry.refreshed_at == good_refreshed_at, expected_reason
        assert registry.failed_at == clock.now, expected_reason

        errors = [line for line in logs if line[0] == "ERROR"]
        assert len(errors) == 1, (expected_reason, logs)
        assert errors[0][1] == "index_refresh_failed"
        assert errors[0][2]["reason"] == expected_reason
        blob = json.dumps(errors[0][2])
        assert FAKE_TOKEN not in blob
        assert "denied-body-marker" not in blob


def test_an_operator_that_leaves_the_index_loses_its_registration_and_the_file_entry_does_not() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    bootstrap_key, bootstrap_kid = _keypair()
    joiners = {"bootstrap_peer": mock_client.Joiner(
        operator_id="bootstrap_peer", test_endpoint="http://127.0.0.1:2/hatm/v1/",
        test_authority="127.0.0.1:2")}
    peer.key_owner[bootstrap_kid] = "bootstrap_peer"
    peer.pinned[bootstrap_kid] = bootstrap_key.public_key()
    peer.party.peer_caps["bootstrap_peer"] = 111

    op_key, op_kid = _keypair()
    endpoint = "http://127.0.0.1:3/hatm/v1/"
    fetch = FakeFetch({
        INDEX_URL: (200, _index_text([_operator("alpha", test_endpoint=endpoint)])),
        mock_index.jwks_url_for(endpoint): (200, _jwks_body(op_key)),
    })
    registry = mock_index.IndexRegistry(peer, threading.Lock(), joiners, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)
    assert registry.refresh_if_due(reason="stale") is True
    assert set(joiners) == {"bootstrap_peer", "alpha"}

    clock.advance(mock_index.STALE_AFTER_S)
    fetch.responses[INDEX_URL] = (200, _index_text([]))          # alpha left the index
    assert registry.refresh_if_due(reason="stale") is True

    assert set(joiners) == {"bootstrap_peer"}
    assert "alpha" not in peer.party.peer_caps
    assert op_kid not in peer.key_owner and op_kid not in peer.pinned
    assert joiners["bootstrap_peer"].test_endpoint == "http://127.0.0.1:2/hatm/v1/"
    assert peer.party.peer_caps["bootstrap_peer"] == 111
    assert peer.key_owner[bootstrap_kid] == "bootstrap_peer"


def test_a_failed_attempt_still_counts_against_the_rate() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    fetch = FakeFetch({INDEX_URL: (500, b"boom")})
    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)

    assert registry.refresh_if_due(reason="stale") is True
    assert len(fetch.calls) == 1

    assert registry.refresh_if_due(reason="stale") is False
    assert len(fetch.calls) == 1, "a second attempt started inside the rate-limit window"


def test_a_page_view_does_not_spend_the_unknown_key_refresh() -> None:
    """`reason="stale"` (a page view) waits only `JWKS_QUIET_WAIT_S` and so does not
    register a cold deployment; if it also spent the `"unknown_keyid"` throttle, that
    joiner's own signed request moments later would find a refresh "not due" and read
    KEY_UNKNOWN for a full `UNKNOWN_KEY_EVERY_S`."""
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    fetch = FakeFetch({INDEX_URL: (200, _index_text([]))})
    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)

    assert registry.refresh_if_due(reason="stale") is True
    assert registry.refresh_if_due(reason="unknown_keyid", keyid="k") is True
    assert registry.refresh_if_due(reason="unknown_keyid", keyid="k") is False


def test_a_successful_unknown_key_refresh_resets_the_stale_timer() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    fetch = FakeFetch({INDEX_URL: (200, _index_text([]))})
    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)

    assert registry.refresh_if_due(reason="unknown_keyid", keyid="k") is True
    assert registry.refresh_if_due(reason="stale") is False

    clock.advance(mock_index.STALE_AFTER_S)
    assert registry.refresh_if_due(reason="stale") is True


def test_the_page_says_when_the_index_was_last_read_and_never_who_is_in_it() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    joiners: dict = {}
    op_key, _ = _keypair()
    endpoint = "http://127.0.0.1:27/hatm/v1/"
    fetch = FakeFetch({
        INDEX_URL: (200, _index_text([_operator("alpha", test_endpoint=endpoint)])),
        mock_index.jwks_url_for(endpoint): (200, _jwks_body(op_key)),
    })
    registry = mock_index.IndexRegistry(peer, threading.Lock(), joiners, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)

    before = serve_mock.render_page(peer, registry)
    assert "Index last read: never" in before
    assert "alpha" not in before

    assert registry.refresh_if_due(reason="stale") is True
    after = serve_mock.render_page(peer, registry)
    assert "Index last read: never" not in after
    assert "alpha" not in after


# -- nothing fetched at start, wired the way `main()` wires it -----------------------

def test_nothing_is_fetched_at_start(monkeypatch) -> None:
    monkeypatch.setenv("MOCK_AUTHORITY", "mock.test:443")
    monkeypatch.setenv("MOCK_SIGNING_KEY_PEM",
                       mock_server.pem(ec.generate_private_key(ec.SECP256R1())))
    monkeypatch.setenv("MOCK_INDEX_URL", INDEX_URL)
    monkeypatch.delenv("MOCK_PEERS_FILE", raising=False)
    fetch = FakeFetch({})

    peer = serve_mock.build_peer(os.environ)
    joiners = serve_mock.registry_from(serve_mock.load_peers(os.environ))
    lock = threading.RLock()
    registry = mock_index.IndexRegistry(peer, lock, joiners,
                                        index_url=os.environ.get("MOCK_INDEX_URL"), token=None,
                                        fetch=fetch, allow_loopback_http=True)
    server = serve_mock.make_server(peer, port=0, registry=joiners, lock=lock, index=registry)
    try:
        assert fetch.calls == []
    finally:
        server.server_close()


# -- the handler hooks: over a real socket -------------------------------------------

def test_an_unknown_key_refreshes_once_then_not_again_inside_the_throttle_window(tmp_path) -> None:
    """The throttle alone, so the one test deployment is still cold: a pass that could
    not read every JWKS is not a complete miss, and the negative cache stays out of it."""
    clock = FakeClock(NOW)
    peer, _reg = mock_server._peer_and_registry(tmp_path, joiners={}, clock=clock)
    joiners: dict = {}
    lock = threading.RLock()
    endpoint = "http://127.0.0.1:5/hatm/v1/"
    fetch = FakeFetch({
        INDEX_URL: (200, _index_text([_operator("alpha", test_endpoint=endpoint)])),
        mock_index.jwks_url_for(endpoint): (503, b"cold"),
    })
    registry = mock_index.IndexRegistry(peer, lock, joiners, index_url=INDEX_URL, token=None,
                                        fetch=fetch, allow_loopback_http=True, clock=clock,
                                        log=_no_log)
    stranger, _ = _keypair()

    with mock_server.serving(peer, registry=joiners, lock=lock, index=registry) as port:
        mock_url = f"http://127.0.0.1:{port}"

        def ping():
            return mock_gate1.call(mock_gate1.PemSigner(stranger), mock_url=mock_url,
                                   mock_authority=peer.authority, path="/hatm/v1/psi/initiate",
                                   body=b"{}", now=clock.now, allow_loopback_http=True)

        ping()
        first = len(fetch.calls)
        assert first > 0

        ping()
        assert len(fetch.calls) == first, "refreshed again inside the rate-limit window"

        clock.advance(mock_index.UNKNOWN_KEY_EVERY_S)
        ping()
        assert len(fetch.calls) > first, "did not refresh again once the window passed"


def test_the_unknown_key_pass_waits_for_the_key_and_the_stale_pass_does_not(monkeypatch) -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    calls: list[dict] = []

    def recorder(_directory, **kwargs):
        calls.append(kwargs)
        return [], True

    monkeypatch.setattr(mock_index, "registrations", recorder)
    fetch = FakeFetch({INDEX_URL: (200, _index_text([]))})
    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)

    assert registry.refresh_if_due(reason="unknown_keyid", keyid="k") is True
    assert (calls[-1]["wanted_keyid"], calls[-1]["wait_s"]) == ("k", mock_index.JWKS_TIMEOUT_S)

    clock.advance(mock_index.STALE_AFTER_S)
    assert registry.refresh_if_due(reason="stale") is True
    assert (calls[-1]["wanted_keyid"], calls[-1]["wait_s"]) == (None, mock_index.JWKS_QUIET_WAIT_S)


def test_a_newly_merged_candidate_is_registered_by_its_first_signed_request(tmp_path) -> None:
    clock = FakeClock(NOW)
    peer, _reg = mock_server._peer_and_registry(tmp_path, joiners={}, clock=clock)
    joiners: dict = {}
    lock = threading.RLock()
    candidate_key, candidate_kid = _keypair()
    endpoint = "http://127.0.0.1:6/hatm/v1/"
    fetch = FakeFetch({
        INDEX_URL: (200, _index_text([_operator("alpha", test_endpoint=endpoint)])),
        mock_index.jwks_url_for(endpoint): (200, _jwks_body(candidate_key)),
    })
    registry = mock_index.IndexRegistry(peer, lock, joiners, index_url=INDEX_URL, token=None,
                                        fetch=fetch, allow_loopback_http=True, clock=clock,
                                        log=_no_log)

    with mock_server.serving(peer, registry=joiners, lock=lock, index=registry) as port:
        mock_url = f"http://127.0.0.1:{port}"
        raw = mock_gate1.call(mock_gate1.PemSigner(candidate_key), mock_url=mock_url,
                              mock_authority=peer.authority, path=mock_client.ATTESTATION_PATH,
                              body=b"", now=clock.now, allow_loopback_http=True)

    assert raw.status == 200, raw.body
    assert candidate_kid in peer.key_owner


def test_a_failed_unknown_key_refresh_does_not_fetch_the_index_twice_in_one_request(
        tmp_path) -> None:
    """A failed attempt leaves "stale" due too. On a test route both triggers apply, and the
    caller would wait for a broken index twice."""
    clock = FakeClock(NOW)
    peer, _reg = mock_server._peer_and_registry(tmp_path, joiners={}, clock=clock)
    joiners: dict = {}
    lock = threading.RLock()
    fetch = FakeFetch({INDEX_URL: (500, b"upstream is down")})
    registry = mock_index.IndexRegistry(peer, lock, joiners, index_url=INDEX_URL, token=None,
                                        fetch=fetch, allow_loopback_http=True, clock=clock,
                                        log=_no_log)
    stranger, _ = _keypair()

    with mock_server.serving(peer, registry=joiners, lock=lock, index=registry) as port:
        raw = mock_gate1.call(mock_gate1.PemSigner(stranger),
                              mock_url=f"http://127.0.0.1:{port}",
                              mock_authority=peer.authority,
                              path=mock_client.ATTESTATION_PATH, body=b"", now=clock.now,
                              allow_loopback_http=True)
    assert raw.status == 401
    assert [url for url, _headers in fetch.calls] == [INDEX_URL]


def test_the_request_that_registers_a_joiner_does_not_also_run_the_exchange(tmp_path) -> None:
    """The request whose unknown key just triggered a refresh must not ALSO be the one
    that dials the newly registered joiner: the hosting layer cuts a request at 60 s,
    and a refresh plus a 45 s exchange do not share one budget."""
    clock = FakeClock(NOW)
    mock_peer, _reg = mock_server._peer_and_registry(tmp_path, joiners={}, clock=clock)
    joiners: dict = {}
    lock = threading.RLock()

    candidate_key, candidate_kid = _keypair()
    joiner_peer = MockPeer(party=Party("candidate", params=SharedParameters(), cap=400,
                                       peer_caps={"refmock": 400}),
                           signing_key=candidate_key, authority="", clock=clock)
    joiner_peer.pinned[mock_peer.keyid] = mock_peer.signing_key.public_key()
    joiner_peer.key_owner[mock_peer.keyid] = mock_peer.party.operator_id
    joiner_peer.party.craft = mock_peer.party.craft = [("830800fffffffff", 20_000.0)]

    with mock_server.serving(joiner_peer) as joiner_port:
        joiner_endpoint = f"http://127.0.0.1:{joiner_port}/hatm/v1/"
        index_body = _index_text([_operator("candidate", test_endpoint=joiner_endpoint)])

        def fetch(url, headers, timeout_s, max_bytes):
            if url == INDEX_URL:
                return 200, index_body, {}
            return mock_index.requests_fetch(url, headers, timeout_s, max_bytes)

        registry = mock_index.IndexRegistry(mock_peer, lock, joiners, index_url=INDEX_URL,
                                            token=None, fetch=fetch, allow_loopback_http=True,
                                            clock=clock, log=_no_log)

        with mock_server.serving(mock_peer, registry=joiners, lock=lock,
                                 index=registry) as mock_port:
            mock_url = f"http://127.0.0.1:{mock_port}"
            _cycle, send_at, _closes = mock_client.choose_cycle(
                clock.now, mock_peer.party.operator_id, "candidate", pairs.DEFAULT_INTERVAL_S)
            clock.now = send_at
            signer = mock_gate1.PemSigner(candidate_key)

            first = mock_gate1.call(signer, mock_url=mock_url, mock_authority=mock_peer.authority,
                                    path=mock_client.REQUEST_EXCHANGE_PATH, body=b"",
                                    now=clock.now, allow_loopback_http=True)
            assert first.status == 200, first.body
            assert json.loads(first.body)["status"] == "scheduled"
            assert candidate_kid in mock_peer.key_owner

            second = mock_gate1.call(signer, mock_url=mock_url, mock_authority=mock_peer.authority,
                                     path=mock_client.REQUEST_EXCHANGE_PATH, body=b"",
                                     now=clock.now, allow_loopback_http=True)

    assert second.status == 200, second.body
    assert json.loads(second.body)["status"] == "completed"


def test_a_registered_senders_request_never_triggers_a_refresh(tmp_path) -> None:
    clock = FakeClock(NOW)
    known_key = ec.generate_private_key(ec.SECP256R1())
    peer, _reg = mock_server._peer_and_registry(tmp_path, joiners={"known": known_key},
                                                clock=clock)
    joiners: dict = {}
    lock = threading.RLock()
    fetch = FakeFetch({})
    registry = mock_index.IndexRegistry(peer, lock, joiners, index_url=INDEX_URL, token=None,
                                        fetch=fetch, allow_loopback_http=True, clock=clock,
                                        log=_no_log)

    with mock_server.serving(peer, registry=joiners, lock=lock, index=registry) as port:
        mock_url = f"http://127.0.0.1:{port}"
        mock_gate1.call(mock_gate1.PemSigner(known_key), mock_url=mock_url,
                        mock_authority=peer.authority, path="/hatm/v1/psi/initiate",
                        body=b"{}", now=clock.now, allow_loopback_http=True)

    assert fetch.calls == []


def test_a_file_entry_without_a_test_endpoint_still_wins_over_the_index() -> None:
    """The file's ids are read off the peer, not off the joiners it has test endpoints
    for: an entry registered without one is still the file's, cap and key included."""
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    file_key, file_kid = _keypair()
    peer.key_owner[file_kid], peer.pinned[file_kid] = "alpha", file_key.public_key()
    peer.party.peer_caps["alpha"] = 111
    endpoint = "http://127.0.0.1:31/hatm/v1/"
    fetch = FakeFetch({
        INDEX_URL: (200, _index_text([_operator("alpha", test_endpoint=endpoint, cap=999)])),
        mock_index.jwks_url_for(endpoint): (200, _jwks_body(_keypair()[0])),
    })
    joiners: dict = {}
    registry = mock_index.IndexRegistry(peer, threading.Lock(), joiners, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)
    assert registry.refresh_if_due(reason="stale") is True
    assert (peer.party.peer_caps["alpha"], set(peer.key_owner), joiners) == (111, {file_kid}, {})


def test_an_index_row_cannot_claim_a_key_the_file_registered() -> None:
    """Another operator's JWKS repeating the file's key would take `key_owner` for it, and
    every request that key signs would resolve to the wrong operator. The row is skipped."""
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    file_key, file_kid = _keypair()
    peer.key_owner[file_kid], peer.pinned[file_kid] = "alpha", file_key.public_key()
    endpoint = "http://127.0.0.1:32/hatm/v1/"
    fetch = FakeFetch({
        INDEX_URL: (200, _index_text([_operator("mallory", test_endpoint=endpoint)])),
        mock_index.jwks_url_for(endpoint): (200, _jwks_body(file_key)),
    })
    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)
    assert registry.refresh_if_due(reason="stale") is True
    assert peer.key_owner == {file_kid: "alpha"}
    assert "mallory" not in peer.party.peer_caps


# -- the negative cache, and the row's terms ------------------------------------------

def _logs() -> tuple[list, object]:
    logs: list[tuple] = []
    return logs, lambda severity, event, **fields: logs.append((severity, event, fields))


def test_a_complete_miss_is_not_retried_for_an_hour() -> None:
    """A key no row's test deployment publishes -- usually a production deployment's --
    would otherwise cost every registered deployment a JWKS read once a minute."""
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    endpoint = "http://127.0.0.1:40/hatm/v1/"
    fetch = FakeFetch({INDEX_URL: (200, _index_text([_operator("alpha", test_endpoint=endpoint)])),
                       mock_index.jwks_url_for(endpoint): (200, _jwks_body(_keypair()[0]))})
    logs, log = _logs()
    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=log)
    _key, kid = _keypair()
    assert registry.refresh_if_due(reason="unknown_keyid", keyid=kid) is True
    reads = len(fetch.calls)
    for _ in range(3):
        clock.advance(mock_index.UNKNOWN_KEY_EVERY_S)
        assert registry.refresh_if_due(reason="unknown_keyid", keyid=kid) is False
    assert len(fetch.calls) == reads
    ignored = [fields for _severity, event, fields in logs if event == "unknown_key_ignored"]
    assert len(ignored) == 1 and ignored[0]["keyid_digest"] == mock_client.keyid_digest(kid)
    assert kid not in json.dumps(logs)
    assert serve_mock.status_document(peer, registry, now=clock.now)[1]["index"][
        "unknown_keys_seen"] == 1

    clock.advance(mock_index.UNKNOWN_KEYID_REMEMBER_S)
    assert registry.refresh_if_due(reason="unknown_keyid", keyid=kid) is True


def test_an_incomplete_pass_caches_nothing(monkeypatch) -> None:
    """One deployment still cold -- its JWKS pending when the pass ends -- and the key might
    be the one it publishes: "ask again after a minute" must still hold."""
    monkeypatch.setattr(mock_index, "JWKS_TIMEOUT_S", 0.05)
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    ep_a, ep_b = "http://127.0.0.1:41/hatm/v1/", "http://127.0.0.1:42/hatm/v1/"
    index_body = _index_text([_operator("alpha", test_endpoint=ep_a),
                              _operator("bravo", test_endpoint=ep_b)])
    gate = threading.Event()

    def fetch(url, _headers, _timeout_s, _max_bytes):
        if url == INDEX_URL:
            return 200, index_body, {}
        if url == mock_index.jwks_url_for(ep_b):
            gate.wait(3)                                  # still pending when the pass ends
        return 200, _jwks_body(_keypair()[0]), {}

    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)
    _key, kid = _keypair()
    try:
        assert registry.refresh_if_due(reason="unknown_keyid", keyid=kid) is True
        clock.advance(mock_index.UNKNOWN_KEY_EVERY_S)
        assert registry.refresh_if_due(reason="unknown_keyid", keyid=kid) is True
    finally:
        gate.set()
    assert registry.unknown_keys_seen() == 0


def test_a_key_that_becomes_known_leaves_the_cache() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    endpoint = "http://127.0.0.1:43/hatm/v1/"
    late_key, late_kid = _keypair()
    published = [_keypair()[0]]

    def fetch(url, _headers, _timeout_s, _max_bytes):
        if url == INDEX_URL:
            return 200, _index_text([_operator("alpha", test_endpoint=endpoint)]), {}
        return 200, _jwks_body(*published), {}

    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)
    assert registry.refresh_if_due(reason="unknown_keyid", keyid=late_kid) is True
    assert registry.unknown_keys_seen() == 1

    published.append(late_key)                           # alpha now publishes it too
    clock.advance(mock_index.UNKNOWN_KEY_EVERY_S)
    _other, other_kid = _keypair()
    assert registry.refresh_if_due(reason="unknown_keyid", keyid=other_kid) is True
    assert peer.key_owner[late_kid] == "alpha"
    assert registry.unknown_keys_seen() == 1, "the other key, and no longer the one now known"


def test_the_row_fields_reach_the_registration() -> None:
    """The joiner's own rate limit and client timeout, for pacing a run and sizing the
    mock's waits; and the smallest live timeout across the index, which is what a cold
    round 1 is measured against."""
    endpoint = "http://127.0.0.1:44/hatm/v1/"
    row = {**_operator("alpha", test_endpoint=endpoint, client_timeout_s=9), "rate_limit_rpm": 7}
    fetch = FakeFetch({mock_index.jwks_url_for(endpoint): (200, _jwks_body(_keypair()[0]))})
    [reg], complete = mock_index.registrations(
        _directory([row]), mock_id="refmock", reserved=(), max_peer_cap=20_000, fetch=fetch,
        allow_loopback_http=True, log=_no_log)
    assert complete is True
    assert (reg.rate_limit_rpm, reg.client_timeout_s) == (7, 9)
    assert (reg.joiner.rate_limit_rpm, reg.joiner.client_timeout_s) == (7, 9)

    clock = FakeClock(NOW)
    rows = [row, _operator("bravo", status="candidate", client_timeout_s=5),
            _operator("charlie", client_timeout_s=12)]
    fetch.responses[INDEX_URL] = (200, _index_text(rows))
    registry = mock_index.IndexRegistry(_peer(clock=clock), threading.Lock(), {},
                                        index_url=INDEX_URL, token=None, fetch=fetch,
                                        allow_loopback_http=True, clock=clock, log=_no_log)
    assert registry.smallest_client_timeout_s() is None
    assert registry.refresh_if_due(reason="stale") is True
    assert registry.smallest_client_timeout_s() == 9, "live rows only: a candidate's is not"
