"""`testkit/hosted/mock_conformance.py`: the mock's check of a joiner's own `/health` and JWKS.

The way this suite could fail silently is a row that cannot fail, so it is organised
around the fake joiner's switches: each breaks exactly one thing, and the row it names
must fail (or warn) while every other row stays green. The reference joiner with every
switch off must pass all fifteen -- in process, and with the mock on a socket.
"""
from __future__ import annotations

import dataclasses
import json
import math
import pathlib
from urllib.parse import urlsplit

import pytest
from psi_discovery import errors, pairs
from psi_discovery.party import SESSION_VALIDITY_S, AuditRecord
from psi_discovery.wire import from_rfc3339, to_rfc3339

import fake_joiner
import mock_server
from test_mock_exchange import TrackingLock, guard_party_method
from testkit.hosted import gate1_cases, gen_health_schema, mock_client, mock_conformance, serve_mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
ROWS = [row.name for row in mock_conformance.HEALTH_ROWS]
HEALTH = b'{"suite":"health"}'
#: switch -> (the row it must break, and how; or the report field, and its value).
EXPECTED = {
    "health_unreachable": ("reachable", "fail"),
    "health_requires_auth": ("unauthenticated_json", "fail"),
    "health_wrong_content_type": ("unauthenticated_json", "fail"),
    "health_drop_field": ("schema", "fail"),
    "health_wrong_type": ("schema", "fail"),
    "health_wrong_digest": ("params_digest", "fail"),
    "health_wrong_suite": ("vector_suite_passed", "fail"),
    "health_omits_our_wire_version": ("wire_versions", "fail"),
    "health_skewed_clock_31s": ("server_time", "warn"),
    "health_skewed_clock_61s": ("server_time", "fail"),
    "health_build_id_changes": ("build_id", "fail"),
    "health_not_ready": ("ready", "warn"),
    "health_cache_public": ("no_store", "warn"),
    "health_empty_peers": ("peers_after_exchange", "fail"),
    "jwks_private_member": ("jwks_no_private_member", "fail"),
    "jwks_wrong_kid": ("jwks_shape", "fail"),
    "jwks_long_cache": ("jwks_cache_lifetime", "warn"),
    "slow_round1": ("cold_round1_vs_timeouts", "warn"),
    "report_lies": ("agrees", False),
    "report_after_attestation": ("reported_after_attestation", True),
}


def _rows(document: dict) -> dict[str, tuple[str, str | None]]:
    return {row["check"]: (row["verdict"], row["got"]) for row in document["health"]["rows"]}


def _check(fake, fetch=None, **overrides) -> dict[str, tuple[str, str | None]]:
    """`check_health` on the fake joiner directly, with nothing from an exchange."""
    arguments = {"own_record": None, "smallest_client_timeout_s": None,
                 "latest_round1_ms": None, **overrides}
    verdict = mock_conformance.check_health(
        fetch or fake.fetch, fake.registry["joiner"], now=fake.clock, mock=fake.mock,
        allow_loopback_http=True, sleep=fake.sleep, **arguments)
    return _rows({"health": verdict.as_json()})


def _edited(fake, edit):
    """`fake.fetch`, with every `/health` document passed through `edit`."""
    def fetch(url, *args):
        status, body, headers = fake.fetch(url, *args)
        if url.endswith("/health"):
            document = json.loads(body)
            edit(document)
            body = json.dumps(document).encode()
        return status, body, headers
    return fetch


# -- every row can pass, and every row can fail ------------------------------------------

def test_the_reference_joiner_passes_every_health_row() -> None:
    everything = dict.fromkeys(ROWS, ("pass", None))
    document = fake_joiner.run(fake_joiner.world())
    assert (document["status"], document["health"]["verdict"]) == ("completed", "pass")
    assert _rows(document) == everything

    fake = fake_joiner.world()
    smallest = fake_joiner.CLIENT_TIMEOUT_S
    with mock_server.serving(fake.mock, registry=fake.registry, transport=fake.transport,
                             fetch=fake.fetch, smallest_client_timeout_s=lambda: smallest) as port:
        fake.mock_port = port
        assert _rows(fake_joiner.run(fake)) == everything


@pytest.mark.parametrize("switch", fake_joiner.HEALTH_SWITCHES)
def test_each_switch_fails_exactly_its_row(switch) -> None:
    check, expected = EXPECTED[switch]
    document = fake_joiner.run(fake_joiner.world(**{switch: True}))
    rows = _rows(document)
    if check in ("agrees", "reported_after_attestation"):
        [report] = document["reports"]
        assert report[check] is expected, report
    else:
        verdict, got = rows.pop(check)
        assert verdict == expected, (verdict, got)
        assert got.split(" ")[0] in mock_conformance.GOT_TOKENS or got.isdigit(), got
    assert {verdict for verdict, _got in rows.values()} <= {"pass", "not_applicable"}, rows


# -- the schema is the OpenAPI document's, and nothing else --------------------------------

def test_the_shipped_schema_equals_the_vendored_document() -> None:
    shipped = json.loads((ROOT / "testkit" / "hosted" / "health_schema.json").read_text(encoding="utf-8"))
    assert shipped == gen_health_schema.health_schema()


def test_the_schema_row_reads_the_shipped_schema(monkeypatch) -> None:
    fake = fake_joiner.world()
    assert _check(fake)["schema"] == ("pass", None)
    schema = mock_conformance.health_schema()
    monkeypatch.setitem(schema, "required", [*schema["required"], "no_such_field"])
    assert _check(fake)["schema"][0] == "fail"


def test_a_schema_error_never_carries_an_instance_value() -> None:
    """Another pair's id, and a value of the wrong type, in the joiner's own `peers`: the
    validator's message would quote the value, and the pointer would name the pair."""
    fake = fake_joiner.world()
    fetch = _edited(fake, lambda doc: doc.update(peers={"bravo~refmock": {
        "last_canary_ok": "MARKER-VALUE", "last_canary_at": None}}))
    rows = _check(fake, fetch)
    assert rows["schema"] == ("fail", "schema /peers/<pair>/last_canary_ok")
    assert "bravo" not in json.dumps(rows) and "MARKER" not in json.dumps(rows)


# -- the clock, the build, the peers row ----------------------------------------------------

def test_server_time_tolerance_spans_the_fetch() -> None:
    """A fetch that takes 100 s is not a clock 100 s fast: the joiner stamped its answer
    somewhere between the request leaving and the answer arriving."""
    fake = fake_joiner.world()

    def slow(url, *args):
        if url.endswith("/health"):
            fake.clock.advance(100)
        return fake.fetch(url, *args)

    assert _check(fake, slow)["server_time"] == ("pass", None)


@pytest.mark.parametrize("skew,verdict", [(30, "pass"), (31, "warn"), (-31, "warn"),
                                          (60, "warn"), (61, "fail"), (-61, "fail")])
def test_a_skew_of_31s_warns_and_61s_fails(skew, verdict) -> None:
    fake = fake_joiner.world()
    fetch = _edited(fake, lambda doc: doc.update(server_time=to_rfc3339(fake.clock() + skew)))
    assert _check(fake, fetch)["server_time"][0] == verdict


@pytest.mark.parametrize("builds,expected", [
    (("abc123", "abc123"), ("pass", None)),
    (("abc123", "def456"), ("fail", "mismatch /build_id")),
    (("dev", "dev"), ("warn", "mismatch /build_id")),
])
def test_build_id_must_not_change_across_a_run(builds, expected) -> None:
    fake = fake_joiner.world()
    reads = iter(builds)
    assert _check(fake, _edited(fake, lambda doc: doc.update(build_id=next(reads))))["build_id"] \
        == expected


def test_peers_row_is_not_applicable_without_an_ok_record() -> None:
    fake = fake_joiner.world(health_empty_peers=True)          # would fail the row if it applied
    assert _check(fake)["peers_after_exchange"] == ("not_applicable", None)
    failed = AuditRecord(pair_id=fake.pair, cycle=1, role="initiator", outcome="FAILED",
                         closed_at=fake.clock())
    assert _check(fake, own_record=failed)["peers_after_exchange"] == ("not_applicable", None)
    ok = AuditRecord(pair_id=fake.pair, cycle=1, role="initiator", outcome="OK", canary_ok=True,
                     closed_at=fake.clock())
    assert _check(fake, own_record=ok)["peers_after_exchange"][0] == "fail"


# -- reaching the joiner ----------------------------------------------------------------------

def test_a_cold_joiner_is_retried_once() -> None:
    fake = fake_joiner.world()
    cold = iter([TimeoutError("scaled to zero")])

    def waking(url, *args):
        exc = next(cold, None)
        if exc is not None:
            raise exc
        return fake.fetch(url, *args)

    assert _check(fake, waking)["reachable"] == ("pass", None)
    assert fake.sleep.calls == [mock_conformance.HEALTH_RETRY_AFTER_S]

    fake = fake_joiner.world()

    def silent(url, *args):
        raise TimeoutError("still asleep")

    assert _check(fake, silent)["reachable"] == ("fail", "timeout")
    assert fake.sleep.calls == [mock_conformance.HEALTH_RETRY_AFTER_S], "one retry, not two"


def test_the_health_check_fits_inside_one_call() -> None:
    """The hosting layer cuts a request at 60 s and `request-exchange` keeps to 45: the
    worst case -- the first read timing out, the wait, the retry timing out, then the JWKS
    and the second read -- must fit in 40, and each read must use its own timeout."""
    c = mock_conformance
    assert c.HEALTH_TIMEOUT_S + c.HEALTH_RETRY_AFTER_S + c.HEALTH_RETRY_TIMEOUT_S \
        + 2 * c.HEALTH_FOLLOWUP_TIMEOUT_S <= 40
    fake = fake_joiner.world()
    timeouts = []

    def cold_then_warm(url, headers, timeout_s, max_bytes):
        timeouts.append(timeout_s)
        if len(timeouts) == 1:
            raise TimeoutError("scaled to zero")
        return fake.fetch(url, headers, timeout_s, max_bytes)

    assert _check(fake, cold_then_warm)["reachable"] == ("pass", None)
    assert timeouts == [c.HEALTH_TIMEOUT_S, c.HEALTH_RETRY_TIMEOUT_S,
                        c.HEALTH_FOLLOWUP_TIMEOUT_S, c.HEALTH_FOLLOWUP_TIMEOUT_S]
    assert fake.sleep.calls == [c.HEALTH_RETRY_AFTER_S]


def test_an_unreachable_joiner_is_a_fail_not_a_traceback() -> None:
    fake = fake_joiner.world(health_unreachable=True)
    status, _headers, body = fake.send(mock_client.CONFORMANCE_PATH, HEALTH)
    assert status == 200, body
    document = json.loads(body)
    assert (document["status"], document["health"]["verdict"]) == ("completed", "fail")
    assert _rows(document) == {"reachable": ("fail", "unreachable"),
                               **dict.fromkeys(ROWS[1:], ("not_applicable", None))}


def test_no_fetch_runs_under_the_lock() -> None:
    """The fetches and the retry's sleep are a joiner's to make slow; under the lock they
    would hold every other caller of the mock for as long."""
    lock = TrackingLock()
    fake = fake_joiner.world(lock=lock)
    held, fetched = [], []

    def fetch(url, *args):
        held.append(lock.held)
        fetched.append(url)
        if len(fetched) == 1:
            raise TimeoutError("cold")                    # so the retry's sleep runs too
        return fake.fetch(url, *args)

    fake.interface._fetch, fake.interface._sleep = fetch, lambda _s: held.append(lock.held)
    assert fake.conformance()["health"]["verdict"] == "pass"
    assert len(held) == 5 and not any(held), held         # four fetches and one sleep


# == the responder suite ==================================================================
#
# One whole run per test, on the shared fake clock (`FakeJoiner.run_responder`): about an
# hour of the mock's time, a tenth of a second of the suite's.

RESPONDER = {"suite": "responder", "accept_alerts": True}
CASE = mock_conformance.ROWS
PROBE_NAMES = [case.name for case in gate1_cases.PROBES]
ROUND3 = [case.name for case in gate1_cases.PROBES if case.phase == "round3"]
SLOT1 = [c.name for c in gate1_cases.PROBES if c.phase in ("after_claim", "round3")]
#: column switch -> every column its fault fails; the reference verifier refuses what the
#: profile forbids, so a profile fault fails the signature column too.
COLUMNS_BROKEN = {
    "no_retry_after": {"retry_after_on_429"},
    "message_restates_code": {"message_not_the_code"},
    "unsigned_errors": {"response_signed", "hosting_layer_answered"},
    "response_profile_short": {"response_profile", "response_signed"},
    "retryable_from_status": {"retryable_is_the_table"},
    "flat_error_body": {"envelope_schema"},
    "high_s_signatures": {"low_s", "response_signed"},
}
#: row switch -> every row its fault fails.
ROWS_BROKEN = {
    "strict_top_level_fields": {"control-extension-field"},
    "rerenders_params": {"complete-legal-reordered-params"},
    "refuses_rfc3339_offset": {"rfc3339-offset-accepted"},
    "derives_canary_from_own_clock": {"canary-from-request-cycle"},
    "deletes_expired_sessions": {"complete-expired"},
    "not_idempotent": {"complete-repeat", "complete-repeat-count-changed"},
    "fingerprints_the_count": {"complete-repeat-count-changed"},
    "cross_check_refuses": {"complete-wrong-count"},
    "no_rate_limit": {"rate-limited"},
    "proxy_413_on_large_body": {"over-cap", "unknown-key-and-over-cap"},
}


def _rows_of(document: dict) -> dict[str, dict]:
    return {row["case"]: row for row in document["responder"]["rows"]}


def _failed(document: dict) -> set[str]:
    return {name for name, row in _rows_of(document).items() if row["verdict"] == "fail"}


def _logged(fake, hook=None) -> list[dict]:
    """Every request the mock sends the joiner, in order: when, which row, where, what.
    `hook(entry)` may answer in the joiner's place, or return `None` to let it answer."""
    sent, inner = [], fake.transport

    def transport(method, url, body, headers, timeout_s):
        entry = {"at": fake.clock(), "case": fake.current_case(), "route": url.rsplit("/", 1)[1],
                 "body": json.loads(body) if body[:1] == b"{" else None, "headers": headers}
        sent.append(entry)
        answer = hook(entry) if hook is not None else None
        return answer if answer is not None else inner(method, url, body, headers, timeout_s)

    fake.interface._transport = transport
    return sent


def _refusal(fake, route: str, code: str, **headers) -> tuple[int, dict, bytes]:
    """A refusal as the fake joiner signs one."""
    out = json.dumps(errors.envelope(code, "answered so on purpose")).encode()
    status = errors.BY_NAME[code].status
    return status, {**fake._signed(f"/hatm/v1/{route}", status, out), **headers}, out


def _slots(fake) -> dict:
    return [a["slots"] for a in fake.answers if "slots" in a][-1]


def test_the_shipped_envelope_schema_equals_the_vendored_document() -> None:
    shipped = json.loads((ROOT / "testkit" / "hosted" / "error_envelope_schema.json").read_text(encoding="utf-8"))
    assert shipped == gen_health_schema.schema("ErrorEnvelope")


def test_the_reference_joiner_passes_every_responder_row(monkeypatch) -> None:
    """Every row passes with nothing noted, in process and with the mock on a socket; and
    the rows that need state go in the order `_script` gives."""
    fake = fake_joiner.world()
    sent = _logged(fake)
    document = fake.run_responder()
    rows = _rows_of(document)
    assert (document["status"], document["responder"]["verdict"]) == ("completed", "pass")
    assert list(rows) == PROBE_NAMES
    assert all((r["verdict"], r["note"], r["columns_failed"]) == ("pass", None, []) for r in rows.values())
    order = list(dict.fromkeys(e["case"] for e in sent if e["case"] and CASE[e["case"]].phase))
    assert order == ["declaration-empty", "over-cap", "identity-element", "repeated-element",
                     "control-extension-field", *SLOT1, "rate-limited", "rfc3339-offset-accepted",
                     "small-over-cap", "small-control", "complete-wrong-count",
                     "complete-after-inconsistent", "preceding-cycle-accepted", "complete-expired"]

    fake = fake_joiner.world()
    monkeypatch.setattr(serve_mock.time, "sleep", fake.sleep)     # the served run waits on it
    with mock_server.serving(fake.mock, registry=fake.registry, transport=fake.transport,
                             fetch=fake.fetch,
                             smallest_client_timeout_s=lambda: fake_joiner.CLIENT_TIMEOUT_S) as port:
        fake.mock_port = port
        served = fake.run_responder()
    assert {row["verdict"] for row in _rows_of(served).values()} == {"pass"}


@pytest.mark.parametrize("name", PROBE_NAMES)
def test_each_row_can_fail(name) -> None:
    """The joiner answers this row wrongly -- a signed refusal with another code, or for
    the canary, which nothing is sent for, its own clock's canary -- and this row alone
    fails (warns, if that is its grade); rows that needed its answer are not run."""
    case = CASE[name]
    code = "SESSION_STATE_INVALID" if case.expect == "MALFORMED_REQUEST" else "MALFORMED_REQUEST"
    wrong = (errors.BY_NAME[code].status, json.dumps(errors.envelope(code, "wrong on purpose")).encode(), None)
    fake = (fake_joiner.world(derives_canary_from_own_clock=True) if case.route == "derived"
            else fake_joiner.world(answer={name: wrong}))
    rows = _rows_of(fake.run_responder())
    assert rows[name]["verdict"] == case.grade, rows[name]
    assert {r["verdict"] for n, r in rows.items() if n != name} <= {"pass", "not_run"}, \
        {n: r["verdict"] for n, r in rows.items() if n != name and r["verdict"] != "pass"}


@pytest.mark.parametrize("switch", fake_joiner.COLUMN_SWITCHES)
def test_each_column_switch_fails_exactly_its_column(switch) -> None:
    rows = _rows_of(fake_joiner.world(**{switch: True}).run_responder())
    assert {c for row in rows.values() for c in row["columns_failed"]} == COLUMNS_BROKEN[switch]


@pytest.mark.parametrize("switch", fake_joiner.ROW_SWITCHES)
def test_each_row_switch_fails_exactly_its_rows(switch) -> None:
    assert _failed(fake_joiner.world(**{switch: True}).run_responder()) == ROWS_BROKEN[switch]


def test_a_500_fails_even_a_row_that_only_warns() -> None:
    """An edge row may be refused by a conforming joiner whose clock sits a window away,
    so a wrong code there warns; a 500 is never a conforming answer to anything."""
    out = json.dumps(errors.envelope("INTERNAL_ERROR", "something broke")).encode()
    rows = _rows_of(fake_joiner.world(answer={"edge-created-minus-30": (500, out, None)})
                    .run_responder())
    row = rows["edge-created-minus-30"]
    assert (row["verdict"], row["columns_failed"]) == ("fail", ["no_internal_error"])


def test_every_request_is_paced_but_the_burst() -> None:
    """§7.7 counts requests: every one the run sends is one pacing gap after the last,
    whatever it carries, and the burst alone goes back to back."""
    fake = fake_joiner.world()
    sent = _logged(fake)
    fake.run_responder()
    gap = math.ceil(60 / fake_joiner.RPM)
    burst = [i for i, entry in enumerate(sent) if entry["case"] == "rate-limited"]
    assert len(burst) == fake_joiner.RPM + 1 and len({sent[i]["at"] for i in burst}) == 1
    for i in range(1, len(sent)):
        if i not in burst[1:]:
            assert sent[i]["at"] - sent[i - 1]["at"] >= gap, (sent[i - 1]["case"], sent[i]["case"])


def test_a_spurious_429_is_retried_and_warns() -> None:
    fake = fake_joiner.world()
    limited: list[int] = []

    def hook(entry):
        if entry["case"] == "missing-field" and not limited:
            limited.append(entry["at"])
            return _refusal(fake, "psi/initiate", "RATE_LIMITED", **{"retry-after": "45"})
        return None

    sent = _logged(fake, hook)
    row = _rows_of(fake.run_responder())["missing-field"]
    assert (row["verdict"], row["note"], row["got"]) == ("warn", "rate_limited_retried", "MALFORMED_REQUEST")
    attempts = [entry["at"] for entry in sent if entry["case"] == "missing-field"]
    assert len(attempts) == 2 and attempts[1] - attempts[0] >= 45


def test_the_stage9_rows_wait_for_send_at() -> None:
    """Unpaced, the rows that need no state go at once; the stage-9 rows still wait for
    the send time `flow.CALL_OFFSET` gives the mock's own round 1s."""
    fake = fake_joiner.world()
    fake.registry["joiner"] = dataclasses.replace(fake.registry["joiner"], rate_limit_rpm=None)
    sent = _logged(fake)
    fake.run_responder()
    cycle = _slots(fake)["slot1"]
    send_at = pairs.cycle_start(cycle) + pairs.send_offset_s(fake.pair, cycle)
    stage9 = [e["at"] for e in sent if e["case"] and CASE[e["case"]].phase == "stage9"
              and CASE[e["case"]].via == gate1_cases.MAIN]
    assert len(stage9) == 4 and min(stage9) >= send_at > sent[0]["at"]


def test_a_claimed_control_moves_to_the_next_cycle() -> None:
    fake = fake_joiner.world()
    sent = _logged(fake, lambda e: _refusal(fake, "psi/initiate", "SESSION_DUPLICATE_CYCLE")
                   if e["case"] == "control-extension-field" and not any(
                       x["case"] == "control-extension-field" for x in sent[:-1]) else None)
    rows = _rows_of(fake.run_responder())
    assert (rows["control-extension-field"]["verdict"], rows["control-extension-field"]["note"]) \
        == ("pass", "cycle_claimed_elsewhere")
    first, moved = [e["body"]["cycle"] for e in sent if e["case"] == "control-extension-field"]
    assert moved == first + 2 == _slots(fake)["slot1"]
    assert {row["verdict"] for row in rows.values()} == {"pass"}


def test_a_timed_out_control_moves_at_most_twice() -> None:
    fake = fake_joiner.world()

    def hook(entry):
        if entry["case"] == "control-extension-field":
            raise TimeoutError("the answer never came")

    sent = _logged(fake, hook)
    rows = _rows_of(fake.run_responder())
    cycles = [e["body"]["cycle"] for e in sent if e["case"] == "control-extension-field"]
    assert cycles == [cycles[0] + 2 * i for i in range(1 + mock_conformance.MAX_SLOT_MOVES)]
    for name in ["control-extension-field", *SLOT1]:
        assert (rows[name]["verdict"], rows[name]["note"]) == ("fail", "slow_round1"), name


def test_the_round3_rows_run_before_the_legal_complete_and_the_session_stays_open() -> None:
    """Refused rows leave the session open for the legal complete; the rows after it ask
    a completed session."""
    fake = fake_joiner.world()
    states: dict[str, str] = {}

    def hook(entry):
        if entry["case"] in ROUND3:
            states[entry["case"]] = fake.peer.party.sessions[entry["body"]["session_id"]].status

    sent = _logged(fake, hook)
    rows = _rows_of(fake.run_responder())
    assert [e["case"] for e in sent if e["case"] in ROUND3] == ROUND3
    legal = ROUND3.index(mock_conformance.LEGAL_COMPLETE)
    assert [states[n] for n in ROUND3] == ["open"] * (legal + 1) + ["complete"] * (len(ROUND3) - legal - 1)
    assert all(rows[name]["verdict"] == "pass" for name in ROUND3)


def test_slot3_names_the_preceding_cycle_and_checks_the_canary() -> None:
    fake = fake_joiner.world()
    sent = _logged(fake)
    rows = _rows_of(fake.run_responder())
    [entry] = [e for e in sent if e["case"] == "preceding-cycle-accepted"]
    assert entry["body"]["cycle"] == pairs.cycle_of(entry["at"]) - 1 == _slots(fake)["slot3"]
    assert pairs.designated_initiator("refmock", "joiner", entry["body"]["cycle"]) == "refmock"
    assert rows["canary-from-request-cycle"]["verdict"] == "pass"
    rows = _rows_of(fake_joiner.world(derives_canary_from_own_clock=True).run_responder())
    assert rows["canary-from-request-cycle"]["verdict"] == "fail"


def test_the_expiry_row_waits_630s_after_the_joiners_200() -> None:
    """Measured from when the 200 arrived: a slow responder opened its session late."""
    fake = fake_joiner.world()
    sent = _logged(fake, lambda e: fake.clock.advance(25) if e["case"] == "preceding-cycle-accepted"
                   else None)
    rows = _rows_of(fake.run_responder())
    [opened] = [e["at"] for e in sent if e["case"] == "preceding-cycle-accepted"]
    [expired] = [e["at"] for e in sent if e["case"] == "complete-expired"]
    assert expired - (opened + 25) >= mock_conformance.EXPIRY_WAIT_S > SESSION_VALIDITY_S
    assert rows["complete-expired"]["verdict"] == "pass"


@pytest.mark.parametrize("joiner", ["joiner", "refmock-a"])
def test_the_small_identity_rows_run_on_their_own_pair(joiner) -> None:
    """Signed by the second identity, naming it, on a cycle IT initiates and at ITS pair's
    send time; its record is its own pair's, and injected. An id sorting between the two
    identities' gives the two pairs opposite parities, where the mock's own cycle would be
    the joiner's to initiate for the second pair."""
    fake = fake_joiner.world(operator_id=joiner)
    sent = _logged(fake)
    document = fake.run_responder()
    small = fake.mock.small
    pair = pairs.pair_id(small.party.operator_id, fake.operator_id)
    entries = [e for e in sent if e["case"] in ("small-over-cap", "small-control")]
    assert len(entries) == 3
    for entry in entries:
        cycle = entry["body"]["cycle"]
        assert mock_client.claimed_keyid(entry["headers"]) == small.keyid
        assert entry["body"]["sender"] == small.party.operator_id
        assert pairs.designated_initiator(small.party.operator_id, joiner, cycle) == small.party.operator_id
        assert entry["at"] >= pairs.cycle_start(cycle) + pairs.send_offset_s(pair, cycle)
    # Its exchange is the row's evidence, not the attestation's: the mock's own record of
    # it closed OK, and no record of that pair is attested -- the report route and check 4
    # name no pair, so a second pair's cycles would ride on the first pair's reports.
    cycle = entries[-1]["body"]["cycle"]
    assert small.party.records[(pair, cycle)].outcome == "OK"
    assert {r["pair_id"] for r in document["records"]} == {fake.pair}


def test_the_small_control_needs_the_mocks_own_record_to_close_ok() -> None:
    """Round 1 and round 3 accepted is not the pair working: the count the joiner answers
    must be the mock's own, or the mock records FAILED_INCONSISTENT and the row fails --
    here, since that record is not attested."""
    fake = fake_joiner.world()
    inner = fake.transport

    def transport(method, url, body, headers, timeout_s):
        status, sent, out = inner(method, url, body, headers, timeout_s)
        if fake.current_case() == "small-control" and url.endswith("psi/complete") and status == 200:
            answer = json.loads(out)
            answer["intersections_found"] += 1
            out = json.dumps(answer).encode()
            sent = fake._signed(urlsplit(url).path, 200, out)
        return status, sent, out

    fake.interface._transport = transport
    rows = _rows_of(fake.run_responder())
    assert (rows["small-control"]["verdict"], rows["small-control"]["got"]) == ("fail", "mismatch")
    assert {n for n, r in rows.items() if r["verdict"] != "pass"} == {"small-control"}


def test_an_abandoned_run_stops_holding_the_pair() -> None:
    """A joiner whose client died mid-run must not keep `request-exchange` answering
    `busy` until the instance is recycled: after `RUN_ABANDON_S` without a call the run is
    dead -- its id answers `restarted`, a fresh body starts anew, and the pair is free."""
    fake = fake_joiner.world()
    first = fake.conformance(RESPONDER)
    fake.clock.advance(mock_conformance.RUN_ABANDON_S)
    assert json.loads(fake.send(mock_client.REQUEST_EXCHANGE_PATH)[2])["status"] == "busy"
    fake.clock.advance(1)
    assert json.loads(fake.send(mock_client.REQUEST_EXCHANGE_PATH)[2])["status"] != "busy"
    assert fake.conformance({**RESPONDER, "run_id": first["run_id"]})["status"] == "restarted"
    second = fake.conformance(RESPONDER)
    assert second["status"] == "started" and second["run_id"] != first["run_id"]


def test_a_refused_accept_row_is_retried_plain_and_fails_alone() -> None:
    fake = fake_joiner.world(strict_top_level_fields=True)
    sent = _logged(fake)
    rows = _rows_of(fake.run_responder())
    assert {n for n, r in rows.items() if r["verdict"] != "pass"} == {"control-extension-field"}
    i = next(i for i, e in enumerate(sent) if e["case"] == "control-extension-field")
    plain = sent[i + 1]
    assert plain["case"] is None and "x-probe" not in plain["body"]
    assert plain["body"]["session_id"] == sent[i]["body"]["session_id"]


def test_injected_marks_every_record_the_run_caused() -> None:
    fake = fake_joiner.world()
    document = fake.run_responder()
    slots = _slots(fake)
    expected = {(fake.pair, slots["slot1"]): False, (fake.pair, slots["slot2"]): True,
                (fake.pair, slots["slot3"]): True}
    assert {(r["pair_id"], r["cycle"]): r["injected"] for r in document["records"]} == expected
    later = json.loads(fake.send(mock_client.ATTESTATION_PATH)[2])
    assert {(r["pair_id"], r["cycle"]): r["injected"] for r in later["records"]} == expected


def test_consent_is_required_and_the_first_answer_names_the_alerts() -> None:
    fake = fake_joiner.world()
    answer = fake.conformance({"suite": "responder"})
    assert answer["status"] == "consent_required" and fake.interface.runs == {}
    assert [(a["slot"], a["outcome"]) for a in answer["alerts"]] == [
        ("slot2", "FAILED_INCONSISTENT"), ("slot3", "UNKNOWN")]
    first = fake.conformance(RESPONDER)
    assert (first["status"], len(first["run_id"])) == ("started", 32)
    assert [a["outcome"] for a in first["alerts"]] == ["FAILED_INCONSISTENT", "UNKNOWN"]
    assert first["slots"]["slot1"] is not None


def test_an_unknown_run_id_answers_restarted_and_starts_nothing() -> None:
    fake = fake_joiner.world()
    assert fake.conformance({**RESPONDER, "run_id": "0" * 32})["status"] == "restarted"
    assert fake.interface.runs == {}
    fake.conformance(RESPONDER)
    run = fake.interface.runs[fake.pair]
    done = dict(run.rows)
    assert fake.conformance({**RESPONDER, "run_id": "1" * 32})["status"] == "restarted"
    assert fake.interface.runs[fake.pair] is run and run.rows == done


def test_request_exchange_is_busy_during_a_run() -> None:
    fake = fake_joiner.world()
    sent = _logged(fake)
    fake.conformance(RESPONDER)
    before = len(sent)
    assert json.loads(fake.send(mock_client.REQUEST_EXCHANGE_PATH)[2])["status"] == "busy"
    assert len(sent) == before, "it dialled"
    other = fake_joiner.world()
    other.interface._exchanging.add(other.pair)
    assert other.conformance(RESPONDER)["status"] == "busy" and other.interface.runs == {}


def test_in_progress_answers_carry_no_verdict_fields_and_report_now_after_each_slot() -> None:
    fake = fake_joiner.world()
    fake.run_responder()
    allowed = {"status", "run_id", "next_at", "done", "total", "slots", "alerts", "report_now",
               "route", "issued_at"}
    for answer in fake.answers[:-1]:
        assert set(answer) <= allowed, set(answer) - allowed
    slots = _slots(fake)
    assert [c for a in fake.answers for c in a.get("report_now", [])] == [
        slots["slot1"], slots["slot2"], slots["slot3"]]


def test_the_quota_meters_started_responder_runs() -> None:
    fake = fake_joiner.world()
    for _ in range(mock_client.MAX_RUNS_PER_DAY):
        assert fake.conformance({**RESPONDER, "run_id": "f" * 32})["status"] == "restarted"
        assert fake.run_responder(report=False)["status"] == "completed"
    assert fake.conformance(RESPONDER)["status"] == "quota"


def test_no_network_or_sleep_under_the_lock_and_no_party_outside_it() -> None:
    """A joiner answering slowly must not hold every other caller of the mock, and the
    reference's `Party` is not safe to touch from two request threads at once."""
    lock = TrackingLock()
    fake = fake_joiner.world(lock=lock)
    for party in (fake.mock.party, fake.mock.small.party):
        for name in ("initiate", "complete", "conclude"):
            guard_party_method(party, name, lock)
    held: list[bool] = []
    interface = fake.interface
    transport, fetch, sleep = interface._transport, interface._fetch, interface._sleep
    interface._transport = lambda *a: held.append(lock.held) or transport(*a)
    interface._fetch = lambda *a: held.append(lock.held) or fetch(*a)
    interface._sleep = lambda s: held.append(lock.held) or sleep(s)
    assert fake.run_responder()["responder"]["verdict"] == "pass"
    assert len(held) > 60 and not any(held)


def test_a_call_whose_clock_ticks_at_once_still_reads_health() -> None:
    """`/health` takes a whole call, so it starts only at a call's first second; a wall
    clock that ticks between reading the deadline and reading the time must not put it
    off to the next call, and the next, for as long as the tick keeps landing there."""
    fake = fake_joiner.world()
    run = mock_conformance.ConformanceRun("r" * 32, fake.pair, "joiner", fake.clock(), None)
    mock_conformance._begin(fake.interface, run, fake.registry["joiner"])
    reads = iter([fake.clock(), *[fake.clock() + 1] * 1000])
    run.ctx.clock = lambda: next(reads)
    mock_conformance._advance(run.ctx)
    assert run.build_id_before == "fake-joiner-1"


def test_a_report_now_answer_holds_the_run_for_five_minutes() -> None:
    """The call that ends the run attests every cycle, after which a report is no longer
    blind; a person reporting from an audit store needs more than the one-minute floor."""
    fake = fake_joiner.world()
    fake.run_responder()
    holds = [from_rfc3339(a["next_at"]) - from_rfc3339(a["issued_at"])
             for a in fake.answers if a.get("report_now")]
    assert len(holds) == 3 and min(holds) >= mock_conformance.REPORT_GRACE_S > mock_conformance.NEXT_AT_FLOOR_S


def test_next_at_is_never_closer_than_a_minute_during_a_wait() -> None:
    fake = fake_joiner.world()
    fake.run_responder()
    for answer in fake.answers[:-1]:
        assert from_rfc3339(answer["next_at"]) - from_rfc3339(answer["issued_at"]) \
            >= mock_conformance.NEXT_AT_FLOOR_S
