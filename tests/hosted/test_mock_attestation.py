"""The mock's attestation route: `testkit/hosted/mock_client.py` and its wiring into
`testkit/hosted/serve_mock.py`, driven directly where the route logic is what is under test
and over a real socket where the socket itself is part of the property.

A joiner's own account of an exchange is not evidence a third party can check. This
is the other half — a document the mock signs with the same key it answers the
exchange with — and these tests are organised around the two ways it could fail
silently: attesting something an element could be recovered from, and attesting the
wrong thing to the wrong caller. Both would look, from the outside, exactly like a
working feature.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from psi_discovery import pairs, signing
from psi_discovery.party import AuditRecord

import fake_joiner
import mock_server
from testkit import mock_gate1
from testkit.hosted import mock_client, mock_conformance
from testkit.hosted.serve_mock import PRUNE_EVERY_S, RECORD_CYCLES, owner_of


def _assert_response_is_signed_by_the_mock(peer, *, path: str, status: int,
                                           headers, body: bytes, method: str = "POST") -> None:
    si, sig = headers.get("signature-input"), headers.get("signature")
    assert si and sig, "the response carries no RFC 9421 signature"
    message = signing.Message(method, peer.authority, path, body, status=status)
    keyid = signing.verify(message, si, sig, now=int(time.time()),
                          pinned={peer.keyid: peer.signing_key.public_key()})
    assert keyid == peer.keyid


def _flip_signature_byte(headers: dict) -> dict:
    """Corrupt the signature's own bytes without touching its shape, so a request
    that looks exactly like a real one still fails verification -- a forged
    signature, not a missing or unrecognised one."""
    sig = headers["signature"]
    prefix, colon, rest = sig.partition(":")
    flipped = ("A" if rest[0] != "A" else "B") + rest[1:]
    return {**headers, "signature": f"{prefix}{colon}{flipped}"}


# -- the recipe, end to end -----------------------------------------------------------

def test_an_attestation_verifies_by_the_published_recipe(tmp_path) -> None:
    """A joiner runs a real exchange, fetches a signed attestation of it with the
    published client, and a third party verifies that attestation using only the
    mock's JWKS and a thumbprint — never anything the response says about itself.
    This is the property the attestation route exists to provide; everything else in
    this file is one way that property could fail without this test noticing.
    """
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    with mock_server.running(tmp_path, joiners={"joiner": joiner_key}) as (peer, port):
        joiner, cycle, _r3 = mock_server.run_exchange(
            port, peer.authority, "joiner", joiner_key, peer.party.cap, peer.party.craft)

        signer = mock_gate1.PemSigner(joiner_key)
        raw = mock_gate1.call(signer, mock_url=f"http://127.0.0.1:{port}",
                              mock_authority=peer.authority, path=mock_client.ATTESTATION_PATH,
                              body=b"", now=int(time.time()), allow_loopback_http=True)
        assert raw.status == 200, raw.body

        document = mock_gate1.verify_attestation(
            raw.body, raw.headers, mock_authority=peer.authority,
            thumbprint=peer.keyid, jwks=peer.jwks())

    assert len(document["records"]) == 1
    record = document["records"][0]
    assert record["mock_role"] == "responder"
    assert record["subject_role"] == "initiator"
    assert record["outcome"] == "OK"
    assert record["canary_ok"] is True

    # `AuditRecord.counts` is `(initiator_count, responder_count)`; the joiner
    # initiated, so its own record's counts are (mine, the mock's) -- the opposite
    # orientation from the attestation's "mock, subject".
    own_counts = joiner.records[(pairs.pair_id("joiner", "refmock"), cycle)].counts
    assert record["count_mock"] == own_counts[1]
    assert record["count_subject"] == own_counts[0]


def test_no_attested_byte_is_an_element_or_an_instance_value() -> None:
    """`project()`'s contract: `own_declaration`, `matched`, `withheld` and `mutual`
    must never reach a signed, counterparty-visible document. Planted directly on a
    record with a recognisable marker, rather than relying on what a real exchange
    happens to produce, so the absence being checked is the one the contract
    actually promises. The `/2` sections too: the joiner's own `/health` carries
    another pair's id and a value of the wrong type, and neither may be attested.
    """
    marker = "ELEMENT-CANARY-XYZ"
    fake = fake_joiner.world()
    record = fake.mock.party.open_record("joiner", 7)
    record.role = "responder"
    record.outcome = "OK"
    record.own_declaration = (marker,)
    record.matched = (marker,)
    record.withheld = ((marker, marker),)
    record.mutual = frozenset({marker})
    record.local_cause = f"canary {marker!r} is absent from the intersection"   # as CanaryFailed words it
    fetch = fake.fetch

    def marked(url, *args):
        status, body, headers = fetch(url, *args)
        if url.endswith("/health"):
            document = json.loads(body)
            document["peers"] = {f"{marker.lower()}~refmock": {"last_canary_ok": marker,
                                                                "last_canary_at": None}}
            body = json.dumps(document).encode()
        return status, body, headers

    fake.interface._fetch = marked
    assert fake.conformance()["health"]["verdict"] == "fail"
    fake.send(mock_client.REPORT_PATH, json.dumps({
        "cycle": 7, "outcome": "OK", "intersections_found_sent": None,
        "intersections_found_received": None, "matched_count": 1, "canary_ok": None}).encode())
    status, _headers, body = fake.send(mock_client.ATTESTATION_PATH)

    assert status == 200, body
    assert marker.encode() not in body and marker.lower().encode() not in body
    document = json.loads(body)
    for row in document["health"]["rows"]:
        assert row["got"] is None or row["got"].split(" ")[0] in mock_conformance.GOT_TOKENS

    # The new scalar fields carry a count and a duration, never the elements
    # themselves -- so a mistake that hands one of them the array outright shows up
    # as a list, which is exactly what the marker check above cannot see if the list
    # happens to be empty.
    [record_doc] = document["records"]
    assert record_doc["mock_declared"] == 1
    for key in ("mock_declared", "round1_ms", "round3_ms"):
        value = record_doc.get(key)
        assert value is None or isinstance(value, int), f"{key!r} is not an int or None"


def test_the_subject_is_a_digest_not_a_thumbprint(tmp_path) -> None:
    """The subject block identifies the caller without repeating the one value
    `auth.PINNING` says is verified out of band — printing it back would hand out
    exactly what a joiner is supposed to have checked independently."""
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    joiner_keyid = signing.jwk_thumbprint(joiner_key.public_key())
    peer, interface = mock_server.registered(tmp_path, joiners={"joiner": joiner_key})
    now = int(time.time())
    headers = mock_server.signed_headers(joiner_key, method="POST",
                                         path=mock_client.ATTESTATION_PATH, body=b"",
                                         authority=peer.authority, now=now)
    answer = interface.handle("POST", mock_client.ATTESTATION_PATH, headers, b"")

    assert answer.status == 200, answer.body
    assert joiner_keyid.encode() not in answer.body
    document = json.loads(answer.body)
    expected = hashlib.sha256(b"hatm-mock-gate1/1:" + joiner_keyid.encode("ascii")).hexdigest()
    assert document["subject"]["keyid_digest"] == expected


def test_a_joiner_sees_only_its_own_pair(tmp_path) -> None:
    """`records_for` filters on `pair_id`; without that filter one joiner's
    attestation would carry another operator's cycle, outcome and counts."""
    alpha_key = ec.generate_private_key(ec.SECP256R1())
    bravo_key = ec.generate_private_key(ec.SECP256R1())
    peer, interface = mock_server.registered(
        tmp_path, joiners={"alpha": alpha_key, "bravo": bravo_key})
    cycle = pairs.cycle_of(int(time.time()), pairs.DEFAULT_INTERVAL_S)
    for operator_id in ("alpha", "bravo"):
        record = peer.party.open_record(operator_id, cycle)
        record.role, record.outcome = "responder", "OK"

    for operator_id, key in (("alpha", alpha_key), ("bravo", bravo_key)):
        now = int(time.time())
        headers = mock_server.signed_headers(key, method="POST",
                                             path=mock_client.ATTESTATION_PATH, body=b"",
                                             authority=peer.authority, now=now)
        answer = interface.handle("POST", mock_client.ATTESTATION_PATH, headers, b"")
        assert answer.status == 200, answer.body
        document = json.loads(answer.body)
        assert [r["pair_id"] for r in document["records"]] == [
            pairs.pair_id("refmock", operator_id)]


def test_a_stranger_gets_a_signed_401(tmp_path) -> None:
    """No signature, a signature from a key the mock never pinned, and a signature
    from a pinned key whose bytes were then corrupted are three different faults
    with three different codes -- and the mock's refusal is as much its own signed
    word as a 200 would be, so a caller who cannot authenticate itself should still
    be able to authenticate the refusal."""
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    stranger_key = ec.generate_private_key(ec.SECP256R1())
    peer, interface = mock_server.registered(tmp_path, joiners={"joiner": joiner_key})

    answer = interface.handle("POST", mock_client.ATTESTATION_PATH, {}, b"")
    assert answer.status == 401 and json.loads(answer.body)["error"]["code"] == \
        "SIGNATURE_INVALID"
    _assert_response_is_signed_by_the_mock(
        peer, path=mock_client.ATTESTATION_PATH, status=answer.status,
        headers=answer.headers, body=answer.body)

    now = int(time.time())
    stranger_headers = mock_server.signed_headers(
        stranger_key, method="POST", path=mock_client.ATTESTATION_PATH, body=b"",
        authority=peer.authority, now=now)
    answer = interface.handle("POST", mock_client.ATTESTATION_PATH, stranger_headers, b"")
    assert answer.status == 401 and json.loads(answer.body)["error"]["code"] == "KEY_UNKNOWN"
    _assert_response_is_signed_by_the_mock(
        peer, path=mock_client.ATTESTATION_PATH, status=answer.status,
        headers=answer.headers, body=answer.body)

    forged_headers = _flip_signature_byte(mock_server.signed_headers(
        joiner_key, method="POST", path=mock_client.ATTESTATION_PATH, body=b"",
        authority=peer.authority, now=now))
    answer = interface.handle("POST", mock_client.ATTESTATION_PATH, forged_headers, b"")
    assert answer.status == 401 and json.loads(answer.body)["error"]["code"] == \
        "SIGNATURE_INVALID"
    _assert_response_is_signed_by_the_mock(
        peer, path=mock_client.ATTESTATION_PATH, status=answer.status,
        headers=answer.headers, body=answer.body)


def test_the_test_routes_share_the_protocol_rate_limit(tmp_path) -> None:
    """§7.7 is one limiter per sender, not one per route family — `_rate_limit` is
    called with the same `peer._rate` dict the protocol routes use."""
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    fixed_now = 1_800_000_000
    peer, interface = mock_server.registered(
        tmp_path, joiners={"joiner": joiner_key}, rate_limit=2, clock=lambda: fixed_now)
    results = []
    for _ in range(3):
        headers = mock_server.signed_headers(
            joiner_key, method="POST", path=mock_client.ATTESTATION_PATH, body=b"",
            authority=peer.authority, now=fixed_now)
        answer = interface.handle("POST", mock_client.ATTESTATION_PATH, headers, b"")
        results.append((answer.status, answer.headers.get("retry-after")))

    assert [status for status, _ in results[:2]] == [200, 200]
    assert results[2] == (429, "60")
    assert answer.sender == "joiner", "the log line should say who was rate-limited"


def test_an_oversized_body_is_refused_before_it_is_parsed(tmp_path) -> None:
    """Size is decided before the body is parsed AND before the sender is
    authenticated — an attacker gets no cheaper answer by skipping the signature.
    Kept on a real socket: the point is what the socket does with bytes it never
    reads, which `TestInterface.handle` -- given an already-read body -- cannot be
    asked about.
    """
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    body = b"{" + b"x" * 5_000                   # well above MAX_TEST_BODY, invalid JSON
    with mock_server.running(tmp_path, joiners={"joiner": joiner_key}) as (peer, port):
        signer = mock_gate1.PemSigner(joiner_key)
        signed = mock_gate1.call(signer, mock_url=f"http://127.0.0.1:{port}",
                                 mock_authority=peer.authority, path=mock_client.ATTESTATION_PATH,
                                 body=body, now=int(time.time()), allow_loopback_http=True)
        assert signed.status == 400
        error = json.loads(signed.body)["error"]
        assert error["code"] == "MALFORMED_REQUEST"
        assert "json" not in error["message"].lower(), "the refusal must speak of size, not of JSON"

        status, _headers, resp_body = mock_server.unsigned(
            port, "POST", mock_client.ATTESTATION_PATH, body)
        assert status == 400, "size must be decided before identity"
        assert json.loads(resp_body)["error"]["code"] == "MALFORMED_REQUEST"


def test_an_unknown_path_under_the_test_namespace_is_a_signed_400(tmp_path) -> None:
    """Every other method or path under the namespace is refused on its own terms,
    never handed to `peer.handle`, which knows nothing about this namespace --
    `owner_of` is what routes it here in the first place, so both are checked.
    """
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    peer, interface = mock_server.registered(tmp_path, joiners={"joiner": joiner_key})
    now = int(time.time())
    for method, path in (("POST", "/hatm-mock/v1/nope"), ("GET", mock_client.ATTESTATION_PATH)):
        assert owner_of(path) == "test"
        headers = mock_server.signed_headers(joiner_key, method=method, path=path,
                                             body=b"", authority=peer.authority, now=now)
        answer = interface.handle(method, path, headers, b"")
        assert answer.status == 400
        error = json.loads(answer.body)["error"]
        assert error["code"] == "MALFORMED_REQUEST"
        assert method in error["message"] and path in error["message"]
        _assert_response_is_signed_by_the_mock(
            peer, path=path, status=answer.status, headers=answer.headers,
            body=answer.body, method=method)


@pytest.mark.parametrize("body", [
    b"[]",
    b'{"cycle":"7"}',
    b'{"cycle":true}',
    b'{"cycle":1,"x":2}',
    b"not json",
])
def test_a_malformed_attestation_request_is_refused(tmp_path, body) -> None:
    """The only valid shapes are empty, `{}`, or `{"cycle": <plain int>}`. A string
    cycle, a boolean cycle, an extra key, and non-JSON are each a distinct way to be
    almost right, and each must still be refused."""
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    peer, interface = mock_server.registered(tmp_path, joiners={"joiner": joiner_key})
    now = int(time.time())
    headers = mock_server.signed_headers(joiner_key, method="POST",
                                         path=mock_client.ATTESTATION_PATH, body=body,
                                         authority=peer.authority, now=now)
    answer = interface.handle("POST", mock_client.ATTESTATION_PATH, headers, body)
    assert answer.status == 400
    assert json.loads(answer.body)["error"]["code"] == "MALFORMED_REQUEST"


# -- the orientation of the counts ---------------------------------------------------

@pytest.mark.parametrize("role,expected", [
    ("initiator", (5, 7)),
    ("responder", (7, 5)),
    (None, (None, None)),
])
def test_counts_are_oriented_by_the_role_the_mock_played(role, expected) -> None:
    """`AuditRecord.counts` is `(initiator, responder)` whoever wrote it, so "the mock's"
    is the first or the second depending on the role. No real exchange can test this:
    when it ends `OK` the two counts are equal by definition, and a swap is invisible.
    They differ only in a `FAILED_INCONSISTENT` record — the one a maintainer reads most
    carefully — so the orientation is pinned here with counts that disagree."""
    record = AuditRecord(pair_id="joiner~refmock", cycle=1, role=role, counts=(5, 7))
    assert mock_client.counts_for(record) == expected
    record.counts = None
    assert mock_client.counts_for(record) == (None, None)


# -- framing: what an unread body does to the next request ---------------------------

def test_an_unread_body_never_becomes_the_next_request(tmp_path) -> None:
    """On a keep-alive connection an unread request body is the first bytes of whatever
    comes next — and behind a proxy that reuses connections, "next" can be another
    caller's request. So every route that answers without *needing* a body still reads
    one: the page, and a test-route refusal decided on size alone."""
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    with mock_server.running(tmp_path, joiners={"joiner": joiner_key}) as (_peer, port):
        for method, path, body in (
                ("GET", "/", b"x" * 64),
                ("POST", mock_client.ATTESTATION_PATH, b"x" * (mock_client.MAX_TEST_BODY + 1))):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                connection.request(method, path, body=body)
                connection.getresponse().read()
                connection.request("GET", "/hatm/v1/health")
                second = connection.getresponse()
                assert second.status == 200, f"after {method} {path}: {second.status}"
                assert json.loads(second.read())["status"], "the second answer is not /health"
            finally:
                connection.close()


@pytest.mark.parametrize("path,content_length", [
    (mock_client.ATTESTATION_PATH, str(256 * 1024 + 1)),
    (mock_client.ATTESTATION_PATH, "-5"),
    (mock_client.ATTESTATION_PATH, "many"),
    ("/hatm/v1/psi/initiate", "many"),
])
def test_a_body_nobody_will_read_ends_the_connection_and_says_so(
        tmp_path, path, content_length) -> None:
    """Past the drain limit, or with a Content-Length that is not a length, the body is
    left unread — so the connection cannot be reused, the answer says `Connection:
    close`, and the server really does close (this test would hang on `recv` if it did
    not). One shared check makes this true of a protocol route too: `/hatm/v1/psi/initiate`
    used to reach an unhandled `ValueError` on a non-numeric length -- no response at
    all -- while a test route already answered properly.
    """
    with mock_server.running(tmp_path, joiners={}) as (_peer, port):
        head, body = mock_server.raw(port, (
            f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"Content-Length: {content_length}\r\n\r\n").encode() + b"x" * 32)
    assert head.startswith(b"HTTP/1.1 400"), head[:40]
    assert b"connection: close" in head.lower()
    assert json.loads(body)["error"]["code"] == "MALFORMED_REQUEST"


# -- format /2, the report, the quota ---------------------------------------------------

def _report_body(cycle: int, outcome: str = "UNKNOWN", **counts) -> bytes:
    return json.dumps({"cycle": cycle, "outcome": outcome, "intersections_found_sent": None,
                       "intersections_found_received": None, "matched_count": None,
                       "canary_ok": None, **counts}).encode()


def test_the_document_is_format_2_and_the_digest_prefix_is_unchanged(tmp_path) -> None:
    """The subject's digest keeps the first format's domain string, so a thumbprint a
    sponsor verified checks against evidence of either vintage."""
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    peer, interface = mock_server.registered(tmp_path, joiners={"joiner": joiner_key})
    headers = mock_server.signed_headers(joiner_key, method="POST",
                                         path=mock_client.ATTESTATION_PATH, body=b"",
                                         authority=peer.authority, now=int(time.time()))
    document = json.loads(interface.handle("POST", mock_client.ATTESTATION_PATH, headers, b"").body)
    thumbprint = signing.jwk_thumbprint(joiner_key.public_key())
    assert document["attestation"] == "hatm-mock-gate1/2"
    assert document["subject"]["keyid_digest"] == hashlib.sha256(
        b"hatm-mock-gate1/1:" + thumbprint.encode("ascii")).hexdigest()
    assert [document[name] for name in ("health", "responder", "faults", "reports")] == [
        {"verdict": "not_run"}, {"verdict": "not_run"}, [], []]


def test_a_report_that_agrees_and_one_that_does_not() -> None:
    """A real exchange's record agrees. Orientation shows only where the two counts
    differ -- a `FAILED_INCONSISTENT` record -- so that case is pinned with counts that
    do: what the joiner sent is the count the mock received, never the mock's own."""
    fake = fake_joiner.world()
    answer = fake.report(fake.initiate())
    assert (answer["status"], answer["agrees"], answer["reported_after_attestation"]) == (
        "recorded", True, False)
    assert answer["mock_record"]["outcome"] == "OK"

    record = AuditRecord(pair_id=fake.pair, cycle=1, role="responder",
                         outcome="FAILED_INCONSISTENT", counts=(5, 7))

    def report(sent: int, received: int, matched: int = 0) -> mock_client.Report:
        return mock_client.Report(1, "FAILED_INCONSISTENT", sent, received, matched, None, "",
                                  False)

    assert mock_client.agreement(record, report(5, 7)) is True
    assert mock_client.agreement(record, report(7, 5)) is False
    assert mock_client.agreement(record, report(5, 7, matched=4)) is False


def test_a_report_after_an_attestation_is_marked_and_does_not_count() -> None:
    fake = fake_joiner.world(report_after_attestation=True)
    cycle = fake.initiate()
    answer = fake.report(cycle)                 # the switch fetches an attestation first
    assert (answer["agrees"], answer["reported_after_attestation"]) == (True, True)
    document = json.loads(fake.send(mock_client.ATTESTATION_PATH)[2])
    [entry] = document["reports"]
    assert (entry["cycle"], entry["reported_after_attestation"]) == (cycle, True)
    assert mock_gate1.gate1_checks([document])[4] == "not satisfied"


def test_a_report_for_a_cycle_the_mock_never_saw_is_self_reported() -> None:
    fake = fake_joiner.world()
    status, _headers, body = fake.send(mock_client.REPORT_PATH, _report_body(12345))
    assert status == 200, body
    answer = json.loads(body)
    assert (answer["status"], answer["agrees"], answer["mock_record"]) == ("recorded", None, None)
    [entry] = json.loads(fake.send(mock_client.ATTESTATION_PATH)[2])["reports"]
    assert (entry["cycle"], entry["self_reported"], entry["agrees"]) == (12345, True, None)
    assert entry["report_digest"] == hashlib.sha256(_report_body(12345)).hexdigest()


def test_a_second_report_of_a_cycle_does_not_replace_the_first() -> None:
    """A wrong report, then a right one written after reading the first answer: the
    first is the one kept, and the attestation carries it, once."""
    fake = fake_joiner.world(report_lies=True)
    cycle = fake.initiate()
    first = fake.report(cycle)
    assert (first["status"], first["agrees"]) == ("recorded", False)
    fake.on.discard("report_lies")
    second = fake.report(cycle)
    assert (second["status"], second["agrees"], second["reported_after_attestation"]) == (
        "already_reported", False, False)
    assert second["mock_record"] == first["mock_record"]
    [entry] = json.loads(fake.send(mock_client.ATTESTATION_PATH)[2])["reports"]
    assert (entry["cycle"], entry["agrees"]) == (cycle, False)


def test_reports_are_pruned_by_age_not_by_record() -> None:
    """A self-reported cycle has no record to be pruned with. The served mock's own
    periodic prune keeps it as long as a record of its cycle would be kept, and no longer."""
    fake = fake_joiner.world()
    current = pairs.cycle_of(fake.clock())
    with mock_server.serving(fake.mock, registry=fake.registry, transport=fake.transport,
                             fetch=fake.fetch) as port:
        fake.mock_port = port
        for cycle in (current, current - RECORD_CYCLES - 1):
            assert fake.send(mock_client.REPORT_PATH, _report_body(cycle))[0] == 200
        fake.clock.advance(PRUNE_EVERY_S)
        fake.send(mock_client.ATTESTATION_PATH)                  # answered, then the prune runs
        reports = json.loads(fake.send(mock_client.ATTESTATION_PATH)[2])["reports"]
    assert [entry["cycle"] for entry in reports] == [current]


@pytest.mark.parametrize("path,body", [
    (mock_client.CONFORMANCE_PATH, b'{"suite":"responder","accept_alerts":"yes"}'),
    (mock_client.CONFORMANCE_PATH, b'{"suite":"health","run_id":"x"}'),
    (mock_client.CONFORMANCE_PATH, b""),
    (mock_client.REPORT_PATH, b'{"cycle":1}'),
    (mock_client.REPORT_PATH, _report_body(1, outcome="NO_OVERLAP")),
    (mock_client.REPORT_PATH, _report_body(1, matched_count=-1)),
    (mock_client.REPORT_PATH, _report_body(1, canary_ok=1)),
    (mock_client.REPORT_PATH, _report_body(1, intersections_found_sent=True)),
    (mock_client.REPORT_PATH, _report_body(pairs.cycle_of(fake_joiner.NOW) + 2)),   # not begun
])
def test_a_malformed_conformance_or_report_body_is_refused(path, body) -> None:
    status, _headers, out = fake_joiner.world().send(path, body)
    assert status == 400, out
    assert json.loads(out)["error"]["code"] == "MALFORMED_REQUEST"


def test_a_joiner_without_a_test_endpoint_is_told_so() -> None:
    fake = fake_joiner.world()
    del fake.registry["joiner"]
    answer = fake.conformance()
    assert answer["status"] == "no_test_endpoint" and "health" not in answer
    assert len(answer["run_id"]) == 32


@pytest.mark.parametrize("suite", ["health"])           # the next release adds its own suite
def test_the_quota_counts_started_runs_per_pair_per_utc_day(suite) -> None:
    fake = fake_joiner.world(quota_suites=(suite,))
    second = fake_joiner.FakeJoiner(fake.clock, fake.mock, fake.registry, operator_id="second",
                                    port=9445)
    second.interface = fake.interface
    statuses = [fake.conformance(suite)["status"] for _ in range(mock_client.MAX_RUNS_PER_DAY)]
    over = fake.conformance(suite)
    assert statuses == ["completed"] * mock_client.MAX_RUNS_PER_DAY
    next_day = (fake.clock.now // 86_400 + 1) * 86_400
    assert (over["status"], over["next_allowed_at"]) == ("quota", mock_client.to_rfc3339(next_day))
    assert second.conformance(suite)["status"] == "completed", "one pair's runs, not everyone's"
    fake.clock.now = next_day
    assert fake.conformance(suite)["status"] == "completed", "a new UTC day"


def test_request_exchange_still_verifies_by_the_published_recipe() -> None:
    """The `completed` answer is a `/2` document now, sections filled: still signed over
    the exact bytes sent, and still verified with the mock's JWKS and a thumbprint."""
    fake = fake_joiner.world()
    fake.conformance()
    status, headers, body = fake.request_exchange()
    document = mock_gate1.verify_attestation(body, headers, mock_authority=fake.mock.authority,
                                             thumbprint=fake.mock.keyid, jwks=fake.mock.jwks())
    assert (status, document["status"], document["attestation"]) == (
        200, "completed", "hatm-mock-gate1/2")
    assert document["health"]["verdict"] == "pass" and document["records"][0]["outcome"] == "OK"
