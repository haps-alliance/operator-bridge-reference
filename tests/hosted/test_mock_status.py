"""`GET /hatm-mock/status`: the one route a once-a-day, status-only caller can act on.

Registration from the participant index lives entirely in memory (`testkit/hosted/mock_index.py`),
so a token that quietly expired, or an index read that started failing after the last
deploy, is otherwise invisible until a joiner complains. This file is organised around
the two ways that could stay silent: the route not causing the read it reports on, and
the body saying more -- an operator id, the token itself -- than a status check may see.

Sockets are used where the route's own wiring (`owner_of`, `MockHandler._do`, the index
refresh trigger) is the property under test; `status_document` and `parse_token_expiry`
are pure, so most cases drive them directly.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric import ec
from psi_discovery import signing
from psi_discovery.wire import to_rfc3339

import mock_server
from test_mock_index import (
    FakeClock, FakeFetch, INDEX_URL, NOW, _index_text, _jwks_body, _keypair, _no_log, _operator,
    _peer,
)
from testkit.hosted import mock_client, mock_index, serve_mock


# -- parse_token_expiry: pure ---------------------------------------------------------

def test_parse_token_expiry_reads_both_forms_and_nothing_else() -> None:
    utc = datetime(2026, 12, 19, 0, 0, 0, tzinfo=timezone.utc)
    offset = datetime(2026, 12, 19, 0, 0, 0, tzinfo=timezone(timedelta(hours=-8)))

    assert mock_index.parse_token_expiry("2026-12-19 00:00:00 UTC") == int(utc.timestamp())
    assert mock_index.parse_token_expiry("2026-12-19 00:00:00 -0800") == int(offset.timestamp())
    for bad in (None, "", "soon", "2026-13-45 00:00:00 UTC"):
        assert mock_index.parse_token_expiry(bad) is None


# -- the route: real sockets, so owner_of and the refresh trigger are exercised --------

def test_the_status_route_is_ok_once_the_index_has_been_read(tmp_path) -> None:
    clock = FakeClock(NOW)
    peer, _reg = mock_server._peer_and_registry(tmp_path, joiners={}, clock=clock)
    joiners: dict = {}
    lock = threading.RLock()
    fetch = FakeFetch({INDEX_URL: (200, _index_text([]))})
    registry = mock_index.IndexRegistry(peer, lock, joiners, index_url=INDEX_URL, token=None,
                                        fetch=fetch, allow_loopback_http=True, clock=clock,
                                        log=_no_log)

    with mock_server.serving(peer, registry=joiners, lock=lock, index=registry) as port:
        status, _headers, body = mock_server.unsigned(port, "GET", mock_client.STATUS_PATH)

    assert status == 200
    document = json.loads(body)
    assert (document["status"], document["reasons"]) == ("ok", [])
    assert document["index"]["configured"] is True
    assert document["index"]["last_read"] == to_rfc3339(clock.now)
    assert fetch.calls, "the route did not cause an index read"


def test_the_status_route_answers_503_when_the_latest_index_read_failed(tmp_path) -> None:
    clock = FakeClock(NOW)
    peer, _reg = mock_server._peer_and_registry(tmp_path, joiners={}, clock=clock)
    joiners: dict = {}
    lock = threading.RLock()
    fetch = FakeFetch({INDEX_URL: (500, b"boom")})
    registry = mock_index.IndexRegistry(peer, lock, joiners, index_url=INDEX_URL, token=None,
                                        fetch=fetch, allow_loopback_http=True, clock=clock,
                                        log=_no_log)

    with mock_server.serving(peer, registry=joiners, lock=lock, index=registry) as port:
        status, _headers, body = mock_server.unsigned(port, "GET", mock_client.STATUS_PATH)

    assert status == 503
    document = json.loads(body)
    assert document["reasons"] == ["index_read_failed"]
    assert document["index"]["last_attempt_failed_at"] == to_rfc3339(clock.now)


def test_a_later_successful_read_clears_the_failure(tmp_path) -> None:
    clock = FakeClock(NOW)
    peer, _reg = mock_server._peer_and_registry(tmp_path, joiners={}, clock=clock)
    joiners: dict = {}
    lock = threading.RLock()
    fetch = FakeFetch({INDEX_URL: (500, b"boom")})
    registry = mock_index.IndexRegistry(peer, lock, joiners, index_url=INDEX_URL, token=None,
                                        fetch=fetch, allow_loopback_http=True, clock=clock,
                                        log=_no_log)

    with mock_server.serving(peer, registry=joiners, lock=lock, index=registry) as port:
        first, _h, _b = mock_server.unsigned(port, "GET", mock_client.STATUS_PATH)
        assert first == 503

        clock.advance(mock_index.STALE_AFTER_S)
        fetch.responses[INDEX_URL] = (200, _index_text([]))
        status, _headers, body = mock_server.unsigned(port, "GET", mock_client.STATUS_PATH)

    assert status == 200
    assert json.loads(body)["index"]["last_attempt_failed_at"] is None

    # `_refresh` clears `failed_at` together with a success, so the property's own
    # comparison needs its own check: a failure timestamp that predates the last
    # success must not read as current, however the two fields came to hold it.
    registry.failed_at, registry.refreshed_at = NOW, NOW + 1
    assert registry.last_read_failed is False


def test_only_get_is_served_on_the_status_path(tmp_path) -> None:
    """Every other method falls through to the same signed 400 an unknown path in the
    test namespace gets, never the status document."""
    clock = FakeClock(NOW)
    peer, _reg = mock_server._peer_and_registry(tmp_path, joiners={}, clock=clock)

    with mock_server.serving(peer) as port:
        status, headers, body = mock_server.unsigned(port, "POST", mock_client.STATUS_PATH)

    assert status == 400
    error = json.loads(body)["error"]
    assert error["code"] == "MALFORMED_REQUEST"
    assert "POST" in error["message"] and mock_client.STATUS_PATH in error["message"]

    message = signing.Message("POST", peer.authority, mock_client.STATUS_PATH, body, status=400)
    keyid = signing.verify(message, headers["signature-input"], headers["signature"],
                          now=clock.now, pinned={peer.keyid: peer.signing_key.public_key()})
    assert keyid == peer.keyid


# -- the token's expiry: from the index answer, never a JWKS's ------------------------

def test_the_token_expiry_comes_from_the_index_answer_and_never_from_a_jwks() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    op_key, _ = _keypair()
    endpoint = "http://127.0.0.1:90/hatm/v1/"
    jwks_url = mock_index.jwks_url_for(endpoint)
    date_a, date_b = "2026-10-01 00:00:00 UTC", "2026-11-01 00:00:00 UTC"
    fetch = FakeFetch(
        {INDEX_URL: (200, _index_text([_operator("alpha", test_endpoint=endpoint)])),
        jwks_url: (200, _jwks_body(op_key))},
        headers={INDEX_URL: {"github-authentication-token-expiration": date_a},
                jwks_url: {"github-authentication-token-expiration": date_b}})
    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)

    assert registry.refresh_if_due(reason="stale") is True

    assert registry.token_expires_at == mock_index.parse_token_expiry(date_a)


def test_a_failed_index_read_keeps_the_last_known_expiry() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    good_date = "2026-10-01 00:00:00 UTC"
    fetch = FakeFetch({INDEX_URL: (200, _index_text([]))},
                      headers={INDEX_URL: {"github-authentication-token-expiration": good_date}})
    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=_no_log)
    assert registry.refresh_if_due(reason="stale") is True
    good_expiry = registry.token_expires_at
    assert good_expiry == mock_index.parse_token_expiry(good_date)

    fetch.responses[INDEX_URL] = (500, b"boom")
    clock.advance(mock_index.STALE_AFTER_S)
    assert registry.refresh_if_due(reason="stale") is True

    assert registry.token_expires_at == good_expiry


def test_an_unparseable_expiry_is_ignored_and_said_once() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    fetch = FakeFetch({INDEX_URL: (200, _index_text([]))},
                      headers={INDEX_URL: {"github-authentication-token-expiration": "soon"}})
    logs: list[tuple] = []
    log = lambda severity, event, **fields: logs.append((severity, event, fields))   # noqa: E731
    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=fetch, allow_loopback_http=True,
                                        clock=clock, log=log)

    assert registry.refresh_if_due(reason="stale") is True

    assert registry.token_expires_at is None
    assert registry.refreshed_at == NOW and registry.failed_at is None
    status, document = serve_mock.status_document(peer, registry, now=NOW)
    assert (status, document["status"]) == (200, "ok")

    warnings = [fields for (_sev, event, fields) in logs if event == "index_token_expiry_unparsed"]
    assert len(warnings) == 1
    assert "soon" not in json.dumps(warnings[0])


# -- the fourteen-day warning: pure status_document -----------------------------------

def test_the_status_route_warns_fourteen_days_before_the_token_expires() -> None:
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    registry = mock_index.IndexRegistry(peer, threading.Lock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=FakeFetch({}), allow_loopback_http=True,
                                        clock=clock, log=_no_log)
    registry.refreshed_at = NOW        # an expiry date only ever comes from a read that worked

    registry.token_expires_at = NOW + 13 * 86_400
    status, document = serve_mock.status_document(peer, registry, now=NOW)
    assert (status, document["reasons"]) == (503, ["index_token_expires_soon"])

    registry.token_expires_at = NOW + 15 * 86_400
    status, document = serve_mock.status_document(peer, registry, now=NOW)
    assert (status, document["reasons"]) == (200, [])

    registry.token_expires_at = NOW - 10                    # already expired: still "soon"
    status, document = serve_mock.status_document(peer, registry, now=NOW)
    assert (status, document["reasons"]) == (503, ["index_token_expires_soon"])


# -- nobody could ever register: pure status_document ---------------------------------

def test_an_index_that_was_never_read_is_not_ok() -> None:
    """Configured, no success, no recorded failure: the read this request triggers did not
    run. Saying "ok" then would be a green light with nothing behind it."""
    clock = FakeClock(NOW)
    peer = _peer(clock=clock)
    registry = mock_index.IndexRegistry(peer, threading.RLock(), {}, index_url=INDEX_URL,
                                        token=None, fetch=FakeFetch({}), clock=clock,
                                        log=_no_log)
    http_status, document = serve_mock.status_document(peer, registry, now=clock.now)
    assert (http_status, document["reasons"]) == (503, ["index_never_read"])
    assert document["index"]["last_read"] is None


def test_a_mock_nobody_can_register_with_says_so() -> None:
    peer = _peer(clock=FakeClock(NOW))

    status, document = serve_mock.status_document(peer, None, now=NOW)
    assert (status, document["reasons"]) == (503, ["registration_impossible"])

    _key, kid = _keypair()
    peer.key_owner[kid] = "bootstrap"
    status, document = serve_mock.status_document(peer, None, now=NOW)
    assert (status, document["reasons"]) == (200, [])


# -- privacy: no operator id, and never the token, in the body or in a log line -------

def test_the_status_body_names_no_operator_and_never_the_token(tmp_path) -> None:
    clock = FakeClock(NOW)
    charlie_key = ec.generate_private_key(ec.SECP256R1())
    peer, _reg = mock_server._peer_and_registry(
        tmp_path, joiners={"charlie": charlie_key}, clock=clock)
    joiners: dict = {}
    lock = threading.RLock()
    alpha_key, _ = _keypair()
    bravo_key, _ = _keypair()
    ep_a, ep_b = "http://127.0.0.1:91/hatm/v1/", "http://127.0.0.1:92/hatm/v1/"
    token = "tok-DO-NOT-LEAK-7f3a"                                          # noqa: S105
    fetch = FakeFetch({
        INDEX_URL: (200, _index_text([_operator("alpha", test_endpoint=ep_a),
                                      _operator("bravo", test_endpoint=ep_b)])),
        mock_index.jwks_url_for(ep_a): (200, _jwks_body(alpha_key)),
        mock_index.jwks_url_for(ep_b): (200, _jwks_body(bravo_key)),
    })
    logs: list[tuple] = []
    log = lambda severity, event, **fields: logs.append((severity, event, fields))   # noqa: E731
    registry = mock_index.IndexRegistry(peer, lock, joiners, index_url=INDEX_URL, token=token,
                                        fetch=fetch, allow_loopback_http=True, clock=clock,
                                        log=log)

    with mock_server.serving(peer, registry=joiners, lock=lock, index=registry) as port:
        status, _headers, body = mock_server.unsigned(port, "GET", mock_client.STATUS_PATH)

    assert status == 200
    assert {"alpha", "bravo"} <= set(joiners), "the fixture did not actually register anyone"

    for operator_id in ("alpha", "bravo", "charlie"):
        assert operator_id.encode() not in body
    assert token.encode() not in body
    blob = json.dumps(logs)
    assert token not in blob


# -- the page: the same fact, said in prose --------------------------------------------

def test_the_page_says_when_the_token_expires_and_still_names_no_operator(tmp_path) -> None:
    clock = FakeClock(NOW)
    peer, _reg = mock_server._peer_and_registry(tmp_path, joiners={}, clock=clock)
    joiners: dict = {}
    lock = threading.RLock()
    op_key, _ = _keypair()
    endpoint = "http://127.0.0.1:93/hatm/v1/"
    date = "2026-10-01 00:00:00 UTC"
    fetch = FakeFetch(
        {INDEX_URL: (200, _index_text([_operator("alpha", test_endpoint=endpoint)])),
        mock_index.jwks_url_for(endpoint): (200, _jwks_body(op_key))},
        headers={INDEX_URL: {"github-authentication-token-expiration": date}})
    registry = mock_index.IndexRegistry(peer, lock, joiners, index_url=INDEX_URL, token=None,
                                        fetch=fetch, allow_loopback_http=True, clock=clock,
                                        log=_no_log)
    assert registry.refresh_if_due(reason="stale") is True

    page = serve_mock.render_page(peer, registry)

    expected = to_rfc3339(mock_index.parse_token_expiry(date))
    assert f"The index token expires {expected}." in page
    assert "alpha" not in page


def test_the_page_and_the_status_route_agree_on_a_failed_read(tmp_path) -> None:
    clock = FakeClock(NOW)
    peer, _reg = mock_server._peer_and_registry(tmp_path, joiners={}, clock=clock)
    joiners: dict = {}
    lock = threading.RLock()
    fetch = FakeFetch({INDEX_URL: (500, b"boom")})
    registry = mock_index.IndexRegistry(peer, lock, joiners, index_url=INDEX_URL, token=None,
                                        fetch=fetch, allow_loopback_http=True, clock=clock,
                                        log=_no_log)

    with mock_server.serving(peer, registry=joiners, lock=lock, index=registry) as port:
        status, _headers, body = mock_server.unsigned(port, "GET", mock_client.STATUS_PATH)
        page = serve_mock.render_page(peer, registry)
        assert "Last attempt failed at" in page
        assert (status, json.loads(body)["reasons"]) == (503, ["index_read_failed"])

        clock.advance(mock_index.STALE_AFTER_S)
        fetch.responses[INDEX_URL] = (200, _index_text([]))
        status, _headers, body = mock_server.unsigned(port, "GET", mock_client.STATUS_PATH)
        page = serve_mock.render_page(peer, registry)

    assert "Last attempt failed at" not in page
    assert (status, json.loads(body)["reasons"]) == (200, [])

    # `_refresh` always clears `failed_at` together with a success, so the ordinary
    # fail-then-succeed flow above cannot alone prove the two share ONE definition of
    # "failed" -- only that both currently give the right answer for it. Forcing the
    # fields out of that lockstep does: a stale failure predating the last success
    # must read as cleared on BOTH, not just on whichever recomputed it correctly.
    registry.failed_at, registry.refreshed_at = NOW, NOW + 1
    stale_page = serve_mock.render_page(peer, registry)
    stale_status, stale_document = serve_mock.status_document(peer, registry, now=NOW + 1)
    assert "Last attempt failed at" not in stale_page
    assert (stale_status, stale_document["reasons"]) == (200, [])


def test_a_body_announced_to_a_bodyless_route_is_never_waited_for(tmp_path) -> None:
    """`/`, the JWKS and the status route take no body. One announced above `MAX_DRAIN` and
    never sent must cost the caller its connection, not this process a blocked thread."""
    peer, _reg = mock_server._peer_and_registry(tmp_path, joiners={})
    announced = serve_mock.MAX_DRAIN + 1
    with mock_server.serving(peer) as port:
        for path in ("/", serve_mock.JWKS_PATH, mock_client.STATUS_PATH):
            head, _body = mock_server.raw(port, (
                f"GET {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {announced}\r\n\r\n"
            ).encode())
            assert head.split(b"\r\n")[0].split()[1] in (b"200", b"503"), (path, head)
            assert b"connection: close" in head.lower(), path
