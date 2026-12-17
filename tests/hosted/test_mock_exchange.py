"""`request-exchange`: the mock as initiator, a registered joiner as responder.

Two reference `MockPeer`s in one process, joined by an in-process transport unless
a test's own property is the socket. `joiner` sorts before `refmock`, so `refmock`
is the designated initiator on ODD cycles [pairs.designated_initiator]."""
from __future__ import annotations

import json
import threading
from urllib.parse import urlsplit

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from psi_discovery import errors, pairs, signing
from psi_discovery.mock import MockPeer
from psi_discovery.params import SharedParameters
from psi_discovery.party import Party

from testkit import mock_gate1
from testkit.hosted import mock_client

MOCK_AUTHORITY = "127.0.0.1:9443"
JOINER_AUTHORITY = "127.0.0.1:9444"
JOINER_ENDPOINT = f"http://{JOINER_AUTHORITY}/hatm/v1/"
INTERVAL_S = pairs.DEFAULT_INTERVAL_S
NOW = 1_735_689_600                     # a cycle boundary; see module docstring
SHARED_CELL = "830800fffffffff"
HEIGHT_M = 20_000.0


class FakeClock:
    """A clock both peers share, advanced only by `RecordingSleep` or a test."""

    def __init__(self, now: int) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now += seconds


class RecordingSleep:
    """A `sleep` that advances the shared clock instead of waiting, and
    remembers every delay asked for."""

    def __init__(self, clock: FakeClock) -> None:
        self.calls: list[float] = []
        self._clock = clock

    def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)
        self._clock.advance(int(seconds))


class AutoAdvanceClock:
    """A clock that advances on its own, every time it is read -- for the one
    test about a slow round trip eating the deadline without any sleep at all."""

    def __init__(self, now: int, step: int) -> None:
        self.now = now
        self.step = step

    def __call__(self) -> int:
        value = self.now
        self.now += self.step
        return value


class FakeTimer:
    """Advances by a fixed step on every read. `_call_joiner` reads it exactly twice
    per attempt (before and after the transport call), so one attempt always measures
    `step` seconds, whatever else in the exchange also runs."""

    def __init__(self, step: float) -> None:
        self.value = 0.0
        self._step = step

    def __call__(self) -> float:
        value = self.value
        self.value += self._step
        return value


class TrackingLock:
    """A real `RLock` that also remembers whether this thread holds it, counted
    so reentrant use (a nested `with` on the same thread) still reads correctly."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._count = 0

    @property
    def held(self) -> bool:
        return self._count > 0

    def __enter__(self):
        self._lock.acquire()
        self._count += 1
        return self

    def __exit__(self, *exc) -> None:
        self._count -= 1
        self._lock.release()


def guard_party_method(party: Party, name: str, lock: TrackingLock) -> None:
    """Shadow `party.<name>` with a version that asserts `lock` is held --
    reached without it, that is exactly the race the lock exists to rule out."""
    original = getattr(party, name)

    def wrapper(*args, **kwargs):
        assert lock.held, f"Party.{name} ran without the lock held"
        return original(*args, **kwargs)

    setattr(party, name, wrapper)


def keypair() -> tuple[ec.EllipticCurvePrivateKey, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    return key, signing.jwk_thumbprint(key.public_key())


class World:
    """A mock and a joiner stand-in, wired together for one test."""

    def __init__(self, *, clock, mock_peer, joiner_peer, joiner, mock_key, joiner_key,
                interface, sleep, calls) -> None:
        self.clock = clock
        self.mock_peer = mock_peer
        self.joiner_peer = joiner_peer
        self.joiner = joiner
        self.mock_key = mock_key
        self.joiner_key = joiner_key
        self.interface = interface
        self.sleep = sleep
        self.transport_calls = calls


def build_world(now: int | None = None, *, clock=None, mock_cap: int = 400,
                joiner_cap: int = 400, pin_mock_at_joiner: bool = True,
                registered: bool = True, transport=None, lock=None,
                joiner_endpoint: str = JOINER_ENDPOINT, sleep=None, timer=None) -> World:
    clock = clock if clock is not None else FakeClock(now)
    mock_key, mock_keyid = keypair()
    joiner_key, joiner_keyid = keypair()

    mock_peer = MockPeer(party=Party("refmock", params=SharedParameters(), cap=mock_cap,
                                     peer_caps={"joiner": joiner_cap}),
                         signing_key=mock_key, authority=MOCK_AUTHORITY, clock=clock)
    mock_peer.pinned[joiner_keyid] = joiner_key.public_key()
    mock_peer.key_owner[joiner_keyid] = "joiner"
    mock_peer.party.craft = [(SHARED_CELL, HEIGHT_M)]

    joiner_peer = MockPeer(party=Party("joiner", params=SharedParameters(), cap=joiner_cap,
                                       peer_caps={"refmock": mock_cap}),
                           signing_key=joiner_key, authority=JOINER_AUTHORITY, clock=clock)
    if pin_mock_at_joiner:
        joiner_peer.pinned[mock_keyid] = mock_key.public_key()
        joiner_peer.key_owner[mock_keyid] = "refmock"
    joiner_peer.party.craft = [(SHARED_CELL, HEIGHT_M)]

    joiner = mock_client.Joiner(operator_id="joiner", test_endpoint=joiner_endpoint,
                                test_authority=JOINER_AUTHORITY)
    calls: list[tuple] = []

    def default_transport(method, url, body, headers, timeout_s):
        return joiner_peer.handle(method, urlsplit(url).path, headers, body)

    chosen = transport or default_transport

    def recording_transport(method, url, body, headers, timeout_s):
        calls.append((method, url, body, headers, timeout_s))
        return chosen(method, url, body, headers, timeout_s)

    sleep = sleep if sleep is not None else (lambda _s: None)
    interface = mock_client.TestInterface(
        mock_peer, lock or TrackingLock(),
        registry={"joiner": joiner} if registered else {},
        transport=recording_transport, allow_loopback_http=True, sleep=sleep,
        **({"timer": timer} if timer is not None else {}))
    return World(clock=clock, mock_peer=mock_peer, joiner_peer=joiner_peer, joiner=joiner,
                mock_key=mock_key, joiner_key=joiner_key, interface=interface, sleep=sleep,
                calls=calls)


def post(world: World, *, now: int, body: bytes = b"",
        defer_exchange: bool = False) -> mock_client.Answer:
    """The joiner's own signed call to `request-exchange`."""
    message = signing.Message("POST", MOCK_AUTHORITY, mock_client.REQUEST_EXCHANGE_PATH, body)
    si, sig = signing.sign(message, world.joiner_key, created=now,
                           keyid=signing.jwk_thumbprint(world.joiner_key.public_key()))
    headers = {"signature-input": si, "signature": sig,
              "content-digest": signing.content_digest(body)}
    return world.interface.handle("POST", mock_client.REQUEST_EXCHANGE_PATH, headers, body,
                                  defer_exchange=defer_exchange)


def window(mock_id: str = "refmock", joiner_id: str = "joiner", now: int = NOW,
          interval_s: int = INTERVAL_S) -> tuple[int, int, int]:
    return mock_client.choose_cycle(now, mock_id, joiner_id, interval_s)


# -- choose_cycle: pure, no world needed ----------------------------------------------

def test_the_cycle_is_the_next_one_the_mock_initiates_and_never_the_preceding() -> None:
    even_cycle = pairs.cycle_of(NOW, INTERVAL_S)
    assert even_cycle % 2 == 0

    cycle, send_at, closes = mock_client.choose_cycle(NOW, "joiner", "refmock", INTERVAL_S)
    assert cycle == even_cycle                          # "joiner" is designated already
    pair = pairs.pair_id("joiner", "refmock")
    assert send_at == pairs.cycle_start(cycle, INTERVAL_S) + pairs.send_offset_s(pair, cycle)
    assert closes == pairs.cycle_start(cycle + 2, INTERVAL_S)

    cycle2, send_at2, closes2 = mock_client.choose_cycle(NOW, "refmock", "joiner", INTERVAL_S)
    assert cycle2 == even_cycle + 1                      # "refmock" waits for the next one
    pair2 = pairs.pair_id("refmock", "joiner")
    assert send_at2 == pairs.cycle_start(cycle2, INTERVAL_S) + pairs.send_offset_s(pair2, cycle2)
    assert closes2 == pairs.cycle_start(cycle2 + 2, INTERVAL_S)


# -- the schedule ------------------------------------------------------------------

def test_before_the_send_time_the_answer_is_a_signed_receipt_and_nothing_is_sent() -> None:
    cycle, send_at, closes = window()
    world = build_world(NOW)
    assert NOW < send_at
    answer = post(world, now=NOW)
    assert answer.status == 200
    document = json.loads(answer.body)
    assert document["status"] == "scheduled"
    assert document["cycle"] == cycle
    assert document["send_at"] == mock_client.to_rfc3339(send_at)
    assert document["window_closes_at"] == mock_client.to_rfc3339(closes)
    assert document["will_sign_as"] == {
        "authority": JOINER_AUTHORITY,
        "path": urlsplit(JOINER_ENDPOINT).path + "psi/initiate"}
    assert world.transport_calls == []


def test_a_caller_without_a_test_endpoint_is_told_so() -> None:
    world = build_world(NOW, registered=False)
    answer = post(world, now=NOW)
    document = json.loads(answer.body)
    assert document["status"] == "no_test_endpoint"
    assert world.transport_calls == []


# -- the exchange itself -------------------------------------------------------------

def test_at_the_send_time_the_mock_initiates_and_both_records_agree() -> None:
    cycle, send_at, _closes = window()
    world = build_world(send_at)
    answer = post(world, now=send_at)
    document = json.loads(answer.body)
    assert document["status"] == "completed"
    [record] = document["records"]
    assert record["mock_role"] == "initiator"
    assert record["outcome"] == "OK"
    assert record["canary_ok"] is True

    pair = pairs.pair_id("refmock", "joiner")
    mock_record = world.mock_peer.party.records[(pair, cycle)]
    joiner_record = world.joiner_peer.party.records[(pair, cycle)]
    assert joiner_record.role == "responder"
    assert joiner_record.outcome == "OK"
    assert mock_record.counts == joiner_record.counts
    assert (record["count_mock"], record["count_subject"]) == mock_record.counts


def test_a_completed_answer_verifies_as_an_attestation() -> None:
    _cycle, send_at, _closes = window()
    world = build_world(send_at)
    answer = post(world, now=send_at)
    document = mock_gate1.verify_attestation(
        answer.body, answer.headers, mock_authority=MOCK_AUTHORITY,
        thumbprint=world.mock_peer.keyid, jwks=world.mock_peer.jwks())
    assert document["status"] == "completed"
    assert document["records"][0]["outcome"] == "OK"


def test_a_second_request_for_a_completed_cycle_sends_nothing() -> None:
    _cycle, send_at, _closes = window()
    world = build_world(send_at)
    first = post(world, now=send_at)
    assert json.loads(first.body)["status"] == "completed"
    made = len(world.transport_calls)

    second = post(world, now=send_at + 5)
    assert json.loads(second.body)["status"] == "completed"
    assert len(world.transport_calls) == made


def test_a_deferred_request_is_scheduled_even_after_send_at() -> None:
    """A request that already spent this call's budget on an index refresh must not
    also dial the joiner: the hosting layer cuts a request at 60 s, and a refresh and
    a 45 s exchange do not share one. `send_at` being in the past reads as "ask again"."""
    _cycle, send_at, _closes = window()
    world = build_world(send_at)
    pair = pairs.pair_id("refmock", "joiner")

    deferred = post(world, now=send_at, defer_exchange=True)
    assert deferred.status == 200
    assert json.loads(deferred.body)["status"] == "scheduled"
    assert world.transport_calls == []
    assert (pair, _cycle) not in world.mock_peer.party.records

    answered = post(world, now=send_at, defer_exchange=False)
    assert json.loads(answered.body)["status"] == "completed"
    assert world.transport_calls


def test_a_deferred_request_for_a_settled_cycle_still_answers_completed() -> None:
    _cycle, send_at, _closes = window()
    world = build_world(send_at)
    first = post(world, now=send_at)
    assert json.loads(first.body)["status"] == "completed"
    made = len(world.transport_calls)

    second = post(world, now=send_at + 5, defer_exchange=True)
    assert json.loads(second.body)["status"] == "completed"
    assert len(world.transport_calls) == made


def test_the_target_is_the_registration_never_the_request() -> None:
    world = build_world(NOW)
    body = json.dumps({"test_endpoint": "https://evil.test/hatm/v1/"}).encode()
    answer = post(world, now=NOW, body=body)
    assert answer.status == 400
    assert json.loads(answer.body)["error"]["code"] == "MALFORMED_REQUEST"
    assert world.transport_calls == []


# -- timings and the declared size, in the attestation --------------------------------

def test_round_timings_are_the_mocks_own_measurement_of_each_answer() -> None:
    _cycle, send_at, _closes = window()
    timer = FakeTimer(0.25)                      # 250 ms per call, whatever the result
    world = build_world(send_at, timer=timer)
    answer = post(world, now=send_at)
    [record] = json.loads(answer.body)["records"]
    assert record["outcome"] == "OK"
    assert record["round1_ms"] == 250
    assert record["round3_ms"] == 250


def test_a_round_never_attempted_has_no_timing() -> None:
    _cycle, send_at, _closes = window()
    timer = FakeTimer(0.1)
    world = build_world(send_at, pin_mock_at_joiner=False, timer=timer)   # joiner can't verify us
    answer = post(world, now=send_at)
    [record] = json.loads(answer.body)["records"]
    assert record["outcome"] == "FAILED"
    assert record["round1_ms"] == 100
    assert "round3_ms" not in record


def test_a_round_that_was_never_dialled_has_no_timing_at_all() -> None:
    """An endpoint refused at dial time is never called. A signed `round1_ms: 0` would read
    as the fastest answer there is, from a responder that was not even asked."""
    _cycle, send_at, _closes = window()
    world = build_world(send_at, joiner_endpoint="https://10.1.2.3/hatm/v1/", timer=FakeTimer(0.1))
    answer = post(world, now=send_at)
    [record] = json.loads(answer.body)["records"]
    assert world.transport_calls == []
    assert (record["outcome"], record["cause"]) == ("UNKNOWN", "PEER_UNREACHABLE")
    assert "round1_ms" not in record and "round3_ms" not in record


def test_mock_declared_is_what_went_on_the_wire_canary_included() -> None:
    """The mock-initiated half: `mock_declared` is the count on the SAME round-1
    request the stand-in joiner actually received."""
    _cycle, send_at, _closes = window()
    world = build_world(send_at)
    answer = post(world, now=send_at)
    [record] = json.loads(answer.body)["records"]
    assert record["outcome"] == "OK"
    [call] = [c for c in world.transport_calls if c[1].endswith("psi/initiate")]
    assert record["mock_declared"] == len(json.loads(call[2])["elements"])


def test_mock_declared_is_what_went_on_the_wire_canary_included_when_the_mock_responds() -> None:
    """The joiner-initiated half: `respond()`'s own `elements` field is the mock's
    array, never `initiator_elements_double_encrypted`, which is the joiner's."""
    world = build_world(NOW)
    cycle = pairs.cycle_of(NOW, INTERVAL_S)
    if pairs.designated_initiator("joiner", "refmock", cycle) != "joiner":
        cycle += 1
    r1 = world.joiner_peer.party.initiate("refmock", cycle, NOW)
    r2 = world.mock_peer.party.respond(r1, NOW)
    record = world.mock_peer.party.records[(pairs.pair_id("refmock", "joiner"), cycle)]
    assert mock_client.project(record)["mock_declared"] == len(r2["elements"])


# -- round 1 refusals ------------------------------------------------------------------

def test_round_one_refused_non_retryably_is_FAILED_with_the_peers_code() -> None:
    _cycle, send_at, _closes = window()
    world = build_world(send_at, pin_mock_at_joiner=False)      # joiner cannot verify us
    answer = post(world, now=send_at)
    document = json.loads(answer.body)
    assert document["status"] == "completed"
    [record] = document["records"]
    assert record["outcome"] == "FAILED"
    assert record["peer_code"] == "KEY_UNKNOWN"
    assert len(world.transport_calls) == 1


def test_a_retryable_refusal_is_retried_with_a_fresh_session_then_UNKNOWN() -> None:
    _cycle, send_at, _closes = window()
    clock = FakeClock(send_at)
    sleep = RecordingSleep(clock)
    world = build_world(clock=clock, sleep=sleep)
    world.joiner_peer.party.fleet_ingest_ok = False              # -> 503 DECLARATION_UNAVAILABLE

    answer = post(world, now=send_at)
    document = json.loads(answer.body)
    [record] = document["records"]
    assert record["outcome"] == "UNKNOWN"
    assert record["peer_code"] == "DECLARATION_UNAVAILABLE"
    assert record["attempts"] == 4
    assert sleep.calls == [1, 2, 4]
    session_ids = {json.loads(call[2])["session_id"] for call in world.transport_calls}
    assert len(session_ids) == 4


def test_an_unreachable_joiner_leaves_UNKNOWN_and_may_be_asked_again() -> None:
    _cycle, send_at, _closes = window()

    def raising_transport(method, url, body, headers, timeout_s):
        raise ConnectionError("no route to host")

    world = build_world(send_at, transport=raising_transport)
    answer = post(world, now=send_at)
    [record] = json.loads(answer.body)["records"]
    assert (record["outcome"], record["cause"], record["attempts"]) == ("UNKNOWN", "PEER_UNREACHABLE", 1)
    made = len(world.transport_calls)
    assert made == 1, "a request that got no answer may have landed: it is never retried in place"

    world.clock.advance(1)
    second = post(world, now=world.clock.now)
    [record2] = json.loads(second.body)["records"]
    assert record2["outcome"] == "UNKNOWN"
    assert len(world.transport_calls) > made


def test_a_response_signed_by_another_registered_key_is_refused() -> None:
    _cycle, send_at, _closes = window()
    other_key, other_keyid = keypair()

    def wrong_signer_transport(method, url, body, headers, timeout_s):
        path = urlsplit(url).path
        status, resp_headers, resp_body = world.joiner_peer.handle(method, path, headers, body)
        message = signing.Message(method, JOINER_AUTHORITY, path, resp_body, status=status)
        si, sig = signing.sign(message, other_key, created=world.clock.now, keyid=other_keyid)
        return status, {**resp_headers, "signature-input": si, "signature": sig}, resp_body

    world = build_world(send_at, transport=wrong_signer_transport)
    world.mock_peer.pinned[other_keyid] = other_key.public_key()
    world.mock_peer.key_owner[other_keyid] = "other"

    answer = post(world, now=send_at)
    [record] = json.loads(answer.body)["records"]
    assert record["outcome"] == "FAILED"
    assert record["cause"] == "RESPONSE_UNVERIFIED"


def test_round_three_unconfirmed_is_INCOMPLETE() -> None:
    _cycle, send_at, _closes = window()

    def flaky_round3(method, url, body, headers, timeout_s):
        if url.endswith("psi/complete"):
            raise ConnectionError("gone")
        return world.joiner_peer.handle(method, urlsplit(url).path, headers, body)

    world = build_world(send_at, transport=flaky_round3)
    answer = post(world, now=send_at)
    [record] = json.loads(answer.body)["records"]
    assert record["outcome"] == "INCOMPLETE"
    assert record["cause"] == "ROUND3_UNCONFIRMED"


def test_the_deadline_stops_retries() -> None:
    """Only a refusal the table marks retryable is retried, and only while the request's
    own deadline leaves room: on a clock that jumps 30 s a read, it never gets to four."""
    clock = AutoAdvanceClock(NOW, step=30)
    holder: dict = {}
    busy = json.dumps(errors.ProtocolError(
        "DECLARATION_UNAVAILABLE", "the declaration is not built yet").envelope()).encode()
    world = build_world(clock=clock, transport=lambda *a: holder["t"](*a))

    def refusing(method, url, _body, _headers, _timeout_s):
        message = signing.Message(method, JOINER_AUTHORITY, urlsplit(url).path, busy, status=503)
        si, sig = signing.sign(message, world.joiner_peer.signing_key, created=clock.now,
                               keyid=world.joiner_peer.keyid)
        return 503, {"signature-input": si, "signature": sig}, busy

    holder["t"] = refusing
    pair = pairs.pair_id("refmock", "joiner")
    world.interface._run_exchange(world.joiner, "joiner", pair, 1, NOW)
    note = world.interface._notes[(pair, 1)]
    assert note["attempts"] < mock_client.MAX_ROUND_ATTEMPTS, "without a deadline it would be four"


# -- locking and disclosure -----------------------------------------------------------

def test_no_exchange_state_is_touched_outside_the_lock_and_no_io_under_it() -> None:
    _cycle, send_at, _closes = window()
    lock = TrackingLock()

    def checked_transport(method, url, body, headers, timeout_s):
        assert not lock.held, "network I/O happened while the lock was held"
        return world.joiner_peer.handle(method, urlsplit(url).path, headers, body)

    world = build_world(send_at, lock=lock, transport=checked_transport)
    for name in ("initiate", "complete", "conclude"):
        guard_party_method(world.mock_peer.party, name, lock)

    answer = post(world, now=send_at)
    [record] = json.loads(answer.body)["records"]
    assert record["outcome"] == "OK"


def test_nothing_the_joiner_says_reaches_a_record_or_a_log() -> None:
    _cycle, send_at, _closes = window()
    marker = "MARKER-XYZ-DO-NOT-STORE"

    def transport(method, url, body, headers, timeout_s):
        path = urlsplit(url).path
        error_body = json.dumps(
            errors.ProtocolError("KEY_UNKNOWN", f"no such key ({marker})").envelope(),
            separators=(",", ":"), sort_keys=True).encode()
        message = signing.Message(method, JOINER_AUTHORITY, path, error_body, status=401)
        si, sig = signing.sign(message, world.joiner_peer.signing_key, created=world.clock.now,
                               keyid=world.joiner_peer.keyid)
        return 401, {"signature-input": si, "signature": sig,
                    "content-digest": signing.content_digest(error_body)}, error_body

    world = build_world(send_at, transport=transport)
    answer = post(world, now=send_at)
    assert marker not in answer.body.decode()
    document = json.loads(answer.body)
    assert marker not in json.dumps(document)
    [record] = document["records"]
    assert record["outcome"] == "FAILED"
    assert record["peer_code"] == "KEY_UNKNOWN"


# -- the endpoint check ---------------------------------------------------------------

@pytest.mark.parametrize("url,resolves_to,allow_loopback_http,expect_refused", [
    ("http://example.test/hatm/v1/", None, False, True),
    ("https://93.184.216.34/hatm/v1/", None, False, True),
    ("http://localhost/hatm/v1/", None, False, True),
    ("https://user:pw@example.test/hatm/v1/", "93.184.216.34", False, True),
    ("https://example.test/hatm/v1/?x=1", "93.184.216.34", False, True),
    ("https://example.test/wrong/", "93.184.216.34", False, True),
    ("https://example.test/hatm/v1/", "10.0.0.1", False, True),
    ("https://example.test/hatm/v1/", "93.184.216.34", False, False),
])
def test_a_test_endpoint_must_be_public_https_under_hatm_v1(
        monkeypatch, url, resolves_to, allow_loopback_http, expect_refused) -> None:
    if resolves_to is not None:
        monkeypatch.setattr(mock_client.socket, "getaddrinfo",
                           lambda host, port: [(2, 1, 6, "", (resolves_to, 0))])
    reason = mock_client.endpoint_refusal(url, allow_loopback_http=allow_loopback_http)
    assert (reason is not None) == expect_refused


# -- a joiner's answer is signed, and wrong ---------------------------------------------

def signed_answer(world: World, status: int, body: bytes):
    """What the joiner's endpoint would send, signed with the joiner's own key."""
    def transport(method, url, _body, _headers, _timeout_s):
        message = signing.Message(method, JOINER_AUTHORITY, urlsplit(url).path, body, status=status)
        si, sig = signing.sign(message, world.joiner_peer.signing_key, created=world.clock.now,
                               keyid=world.joiner_peer.keyid)
        return status, {"signature-input": si, "signature": sig}, body
    return transport


def test_a_code_the_protocol_does_not_list_is_the_peers_free_text_by_another_name() -> None:
    """`error.code` is a string the peer chose. Only a name from the protocol's own
    table may travel into a signed record; anything else is dropped, not quoted."""
    _cycle, send_at, _closes = window()
    marker = "MARKER-IN-THE-CODE-FIELD"
    holder: dict = {}
    body = json.dumps({"error": {"code": marker, "message": "x", "retryable": False}}).encode()
    world = build_world(send_at, transport=lambda *a: holder["t"](*a))
    holder["t"] = signed_answer(world, 400, body)
    answer = post(world, now=send_at)
    assert marker not in answer.body.decode()
    [record] = json.loads(answer.body)["records"]
    assert (record["outcome"], record["cause"], record["peer_code"]) == ("FAILED", "PEER_REFUSED", None)


@pytest.mark.parametrize("body", [b"not json", b"[]", b'{"session_id": 7}'])
def test_a_signed_200_that_is_not_a_round_two_body_is_FAILED_and_the_caller_is_still_answered(body) -> None:
    """Their responder is at fault, not the caller's request: the answer is `completed`
    with a closed `FAILED` record, never an error about a request that was fine."""
    _cycle, send_at, _closes = window()
    holder: dict = {}
    world = build_world(send_at, transport=lambda *a: holder["t"](*a))
    holder["t"] = signed_answer(world, 200, body)
    answer = post(world, now=send_at)
    assert answer.status == 200, answer.body
    document = json.loads(answer.body)
    [record] = document["records"]
    assert (document["status"], record["outcome"], record["cause"]) == ("completed", "FAILED", "RESPONSE_INVALID")
    assert record["closed_at"] is not None


def test_round_three_refused_non_retryably_is_FAILED_not_INCOMPLETE() -> None:
    """§10: `INCOMPLETE` is silence — no 200 and no non-retryable refusal by expiry. A
    refusal the table marks final is an answer, and the answer is `FAILED`."""
    _cycle, send_at, _closes = window()
    holder: dict = {}

    def transport(method, url, body, headers, timeout_s):
        if url.endswith("psi/complete"):
            refusal = json.dumps(errors.ProtocolError(
                "SESSION_STATE_INVALID", "this session is not awaiting round three").envelope()).encode()
            return signed_answer(world, 409, refusal)(method, url, body, headers, timeout_s)
        return world.joiner_peer.handle(method, urlsplit(url).path, headers, body)

    world = build_world(send_at, transport=transport)
    [record] = json.loads(post(world, now=send_at).body)["records"]
    assert (record["outcome"], record["cause"], record["peer_code"]) == (
        "FAILED", "PEER_REFUSED", "SESSION_STATE_INVALID")


def test_asking_again_cannot_keep_the_mock_dialling() -> None:
    """One call may try round 1 four times; every call after it shares one ceiling for
    the cycle, so a caller that keeps asking gets the record back and no more dials."""
    _cycle, send_at, _closes = window()

    def unreachable(*_args):
        raise OSError("connection refused")

    world = build_world(send_at, transport=unreachable)
    for _ in range(mock_client.MAX_TOTAL_ATTEMPTS + 3):
        post(world, now=send_at)
    assert len(world.transport_calls) == mock_client.MAX_TOTAL_ATTEMPTS
    [record] = json.loads(post(world, now=send_at).body)["records"]
    assert (record["outcome"], record["attempts"]) == ("UNKNOWN", mock_client.MAX_TOTAL_ATTEMPTS)


def test_registration_never_depends_on_a_joiners_dns(monkeypatch) -> None:
    """At load the URL's syntax is checked and nothing is resolved: a process that needed
    a joiner's DNS to start would be taken down by it, on every cold start."""
    def no_dns(*_args, **_kwargs):
        raise OSError("resolver unavailable")

    monkeypatch.setattr(mock_client.socket, "getaddrinfo", no_dns)
    assert mock_client.endpoint_refusal("https://joiner.test/hatm/v1/",
                                        allow_loopback_http=False, resolve=False) is None
    assert "does not resolve" in mock_client.endpoint_refusal(
        "https://joiner.test/hatm/v1/", allow_loopback_http=False)
    assert mock_client.endpoint_refusal("https:///hatm/v1/", allow_loopback_http=False,
                                        resolve=False) == "has no host"


def test_a_response_that_never_ends_costs_an_exchange_not_the_process(monkeypatch) -> None:
    """The live transport reads no further than the largest cap could account for. Over a
    real socket, because `stream=True` and the raw read are the property."""
    import http.server

    class Endless(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("content-length") or 0))
            payload = b"x" * 50_000
            self.send_response(200)
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Endless)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02},
                              daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/hatm/v1/psi/initiate"
    try:
        status, _headers, body = mock_client.requests_transport("POST", url, b"{}", {}, 5)
        assert (status, len(body)) == (200, 50_000)            # under the limit: read whole
        monkeypatch.setattr(mock_client, "MAX_PEER_CAP", 1)     # limit: 8,320 bytes
        with pytest.raises(ValueError, match="larger than"):
            mock_client.requests_transport("POST", url, b"{}", {}, 5)
    finally:
        server.shutdown()
        server.server_close()


def test_a_slow_answer_is_never_retried_because_it_may_have_landed() -> None:
    """The first live run: a cold responder accepted round 1 in 7.8 s, the mock had given
    up at 8 and retried, and the retry met `SESSION_DUPLICATE_CYCLE` — a correct responder
    recorded as a failed one. Silence is `UNKNOWN`, once, and the wait is the mock's own
    published client timeout."""
    _cycle, send_at, _closes = window()

    def too_slow(*_args):
        raise TimeoutError("ReadTimeout")

    world = build_world(send_at, transport=too_slow)
    [record] = json.loads(post(world, now=send_at).body)["records"]
    assert (record["outcome"], record["cause"], record["attempts"]) == ("UNKNOWN", "PEER_TIMEOUT", 1)
    [call] = world.transport_calls
    assert call[4] == mock_client.CLIENT_TIMEOUT_S == 20


def test_the_live_transport_calls_no_answer_in_time_a_timeout() -> None:
    """`requests` has its own timeout classes; the exchange tells a timeout from "could
    not connect" by the builtin, so the transport is where the two are made one."""
    import http.server

    release = threading.Event()

    class Silent(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            release.wait(5)

        def log_message(self, *_args) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Silent)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    try:
        with pytest.raises(TimeoutError):
            mock_client.requests_transport(
                "POST", f"http://127.0.0.1:{server.server_address[1]}/hatm/v1/psi/initiate", b"{}", {}, 0.2)
    finally:
        release.set()
        server.shutdown()
        server.server_close()
