"""The mock's test interface: everything about it that does not need a socket.

`serve_mock.py` is the socket. This is the rest — who signed a request, the attestation
document, the mock's own signed refusal — so that a route's behaviour is provable without
a port: `TestInterface.handle` is to these routes what `MockPeer.handle` is to the
protocol's, a function of the request that never raises.

**Why its own path namespace.** The specification refuses any undocumented path under
`/hatm/v1/` with `MALFORMED_REQUEST`, and a conformance target has to model that exactly
or it stops being what a joiner is measured against. `/hatm-mock/` is a namespace the
specification says nothing about, so serving something there diverges from nothing.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import time
import uuid
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Callable, NamedTuple
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from psi_discovery import errors, pairs, signing
from psi_discovery.mock import MockPeer
from psi_discovery.party import AuditRecord
from psi_discovery.wire import to_rfc3339

from testkit.hosted import gate1_cases

#: The format's version tag. `/2` added the `health`, `responder`, `faults` and `reports`
#: sections; a verifier that knows only `/1` refuses it as another format.
ATTESTATION_FORMAT = "hatm-mock-gate1/2"
#: `keyid_digest`'s domain-separation prefix, frozen at the first format's string rather
#: than following the format: a thumbprint verified at Gate 2 then checks against
#: evidence of any vintage.
KEYID_DIGEST_PREFIX = "hatm-mock-gate1/1:"

TEST_NAMESPACE = "/hatm-mock/"
ATTESTATION_PATH = "/hatm-mock/v1/attestation"
REQUEST_EXCHANGE_PATH = "/hatm-mock/v1/request-exchange"
CONFORMANCE_PATH = "/hatm-mock/v1/conformance"
REPORT_PATH = "/hatm-mock/v1/report"
TEST_ROUTES = (ATTESTATION_PATH, REQUEST_EXCHANGE_PATH, CONFORMANCE_PATH, REPORT_PATH)
#: A suite that alerts the joiner is metered: at most this many started runs per pair per
#: UTC day. `health` alerts nobody, so it is not in `QUOTA_SUITES`.
MAX_RUNS_PER_DAY = 3
QUOTA_SUITES = ("responder",)
#: §10's outcomes: all a report may say a cycle ended as.
OUTCOMES = ("OK", "DEGRADED", "CANARY_FAILED", "FAILED", "FAILED_INCONSISTENT", "INCOMPLETE",
            "UNKNOWN")
_REPORT_KEYS = ("cycle", "outcome", "intersections_found_sent", "intersections_found_received",
                "matched_count", "canary_ok")
STATUS_PATH = "/hatm-mock/status"
#: Two weeks: long enough to mint a token and add a secret version on a working day.
TOKEN_EXPIRY_WARN_S = 14 * 86_400

#: Above this a test-route body is malformed by construction — the largest valid one is
#: `{"cycle": N}` — so it is read and thrown away, never parsed, and then refused.
MAX_TEST_BODY = 4096

#: The operator service's arithmetic for the largest body worth reading from a party with
#: a given cap, restated because the mock may not import the service; a test holds the two
#: equal. A Ristretto255 point is 43 base64url characters plus quoting, so 64 is generous,
#: and the doubling keeps this off the conformance surface: a declaration up to ~2.8 times
#: the cap still reaches the reference and is refused by it, not by size.
BODY_BYTES_PER_ELEMENT = 64
BODY_ENVELOPE_BYTES = 4096
#: The largest cap the mock will register anyone under, and so the most it will ever read
#: from a joiner it dialled: measured harmless (20,000 elements is about a second of CPU).
MAX_PEER_CAP = 20_000


def max_body_bytes(cap: int) -> int:
    return (cap * BODY_BYTES_PER_ELEMENT + BODY_ENVELOPE_BYTES) * 2

_KEYID_RE = re.compile(r';keyid="([^"]*)"')
_LOOPBACK_HOSTS = ("127.0.0.1", "localhost")

#: `request-exchange`'s own budget: an overall wall-clock deadline shorter than the
#: hosting layer's own 60 s cutoff, a floor below which a retry is not worth starting,
#: and round 1's `flow.RETRY` schedule (three retries, 1/2/4 s apart).
EXCHANGE_DEADLINE_S = 45
#: How long the mock waits for a joiner's answer: the client timeout its own row publishes.
#: Not the joiner's — theirs says how long THEY wait. Eight seconds was tried first, to
#: leave room for retries, and the first live run lost to it: a cold responder answered
#: round 1 correctly in 7.8 s, just too late to be heard.
CLIENT_TIMEOUT_S = 20
MIN_RETRY_BUDGET_S = 20
ROUND_DELAYS_S = (1, 2, 4)
MAX_ROUND_ATTEMPTS = len(ROUND_DELAYS_S) + 1
#: A ceiling on attempts for one `(pair, cycle)` summed across separate
#: `request-exchange` calls, so a caller that keeps asking cannot keep dialling.
MAX_TOTAL_ATTEMPTS = 5


@dataclass(frozen=True)
class Joiner:
    """A registered peer's TEST endpoint: where `request-exchange` dials to test
    them as a responder, and the authority signed for that call. Absent for a
    peer that never registered one."""

    operator_id: str
    test_endpoint: str        # ends with "/hatm/v1/"
    test_authority: str       # what the mock signs as @authority when it dials
    rate_limit_rpm: int | None = None       # from the index row; None for a file entry
    client_timeout_s: int | None = None


def endpoint_refusal(url: str, *, allow_loopback_http: bool, resolve: bool = True) -> str | None:
    """Why `url` may not be dialled as a test endpoint, or `None`.

    Registration checks the syntax (`resolve=False`): a process whose start depended on
    a joiner's DNS would be taken down by it. The addresses are checked immediately
    before dialling, where a name's answer can have changed anyway.
    """
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if not host:
        return "has no host"
    loopback = allow_loopback_http and host in _LOOPBACK_HOSTS
    if parsed.scheme not in ("https", "http") or (parsed.scheme == "http" and not loopback):
        return f"scheme must be https, got {parsed.scheme or '(none)'!r}"
    if parsed.username is not None or parsed.password is not None:
        return "must carry no userinfo"
    if parsed.query:
        return "must carry no query"
    if parsed.fragment:
        return "must carry no fragment"
    if not parsed.path.endswith("/hatm/v1/"):
        return "path must end '/hatm/v1/'"
    try:
        ipaddress.ip_address(host)
        is_literal = True
    except ValueError:
        is_literal = False
    if is_literal and not loopback:
        return "host must not be an IP literal"
    if loopback or not resolve:
        return None
    try:
        resolved = socket.getaddrinfo(host, None)
    except OSError as exc:
        return f"host does not resolve: {exc}"
    for info in resolved:
        addr = ipaddress.ip_address(info[4][0].split("%")[0])      # drop an IPv6 scope id
        if not addr.is_global:
            return f"resolves to a non-global address ({addr})"
    return None


def default_test_authority(url: str) -> str:
    """`host[:port]` for a `test_endpoint` that carries no explicit `test_authority`:
    the URL's own port, else 443 for https or 80 for http."""
    parsed = urlsplit(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return f"{parsed.hostname}:{port}"


def _window(pair: str, cycle: int, interval_s: int) -> tuple[int, int]:
    send_at = pairs.cycle_start(cycle, interval_s) + pairs.send_offset_s(pair, cycle)
    return send_at, pairs.cycle_start(cycle + 2, interval_s)


def choose_cycle(now: int, mock_id: str, joiner_id: str, interval_s: int) -> tuple[int, int, int]:
    """(cycle, send_at, window_closes_at)"""
    cycle = pairs.cycle_of(now, interval_s)
    if pairs.designated_initiator(mock_id, joiner_id, cycle) != mock_id:
        cycle += 1                    # parity alternates every cycle; never the preceding one
    send_at, window_closes_at = _window(pairs.pair_id(mock_id, joiner_id), cycle, interval_s)
    return cycle, send_at, window_closes_at


#: `(method, url, body, headers, timeout_s) -> (status, headers, body)`.
Transport = Callable[[str, str, bytes, Mapping[str, str], float], tuple[int, Mapping[str, str], bytes]]


def requests_transport(method: str, url: str, body: bytes, headers: Mapping[str, str],
                       timeout_s: float) -> tuple[int, Mapping[str, str], bytes]:
    """The one live transport: TLS verified (`requests`'s default), no redirect
    followed — it changes the addressee the signature is over — and a response read no
    further than the largest cap could account for, so an endpoint that streams without
    end costs a refused exchange and not the process's memory."""
    limit = max_body_bytes(MAX_PEER_CAP)
    try:
        with requests.request(method, url, data=body, headers=dict(headers),
                              timeout=(min(5.0, timeout_s), timeout_s),
                              allow_redirects=False, stream=True) as response:
            content = response.raw.read(limit + 1, decode_content=True)
            if len(content) > limit:
                raise ValueError(f"response larger than {limit} bytes")
            return response.status_code, dict(response.headers), content
    except (requests.exceptions.Timeout, TimeoutError) as exc:
        # One name for "no answer in time", whatever the library calls it: the caller
        # must tell it from "could not connect", because only a timeout may have landed.
        raise TimeoutError(type(exc).__name__) from None


def authenticate(peer: MockPeer, *, method: str, path: str,
                 headers: Mapping[str, str], body: bytes) -> tuple[str, str]:
    """`(operator_id, keyid)` of whoever signed, by the reference's own `_verify` — it
    takes no opinion on the route, and a hand-kept copy of it would silently skip
    whatever check a later release adds. `_verify` drops the `keyid`, so it is read
    back out of the header it has just verified and cannot disagree with."""
    owner = peer._verify(method, path, headers, body)
    return owner, claimed_keyid(headers)


def claimed_keyid(headers: Mapping[str, str]) -> str | None:
    """The `keyid` a request's `Signature-Input` names, or `None`. A claim until
    `_verify` has accepted that header: enough to size a read, never to identify."""
    lower = {k.lower(): v for k, v in headers.items()}
    match = _KEYID_RE.search(lower.get("signature-input") or "")
    return match.group(1) if match else None


def keyid_digest(keyid: str) -> str:
    """A one-way binding to the caller's key, for the subject block of an attestation.

    An attestation is attached to a join request, and the joining procedure keeps a
    candidate's thumbprint out of that request on purpose: it enters the index only
    inside the sponsors' signed introductions, after they have verified it with the
    joiner directly. A digest lets those sponsors confirm that the key they verified is
    the key this evidence is about — they recompute it from the thumbprint in their
    hands — without the document handing a pin to anyone who only read the issue.
    """
    return hashlib.sha256(KEYID_DIGEST_PREFIX.encode("ascii") + keyid.encode("ascii")).hexdigest()


def counts_for(record: AuditRecord) -> tuple[int | None, int | None]:
    """`(count_mock, count_subject)` for one record, or `(None, None)`.

    `AuditRecord.counts` is always `(initiator_count, responder_count)`, whichever side
    wrote it — `Party.conclude` and `Party.finish` both store it in that order — so
    "ours" and "theirs" depend on the role this mock played. The log line and the
    attestation both need that reorientation, and two copies of it would be two chances
    to get it wrong in a way no healthy exchange ever shows: when the counts agree, a
    swap is invisible, and they only disagree in the `FAILED_INCONSISTENT` record
    somebody will one day read very carefully.
    """
    if record.counts is None:
        return None, None
    initiator_count, responder_count = record.counts
    if record.role == "initiator":
        return initiator_count, responder_count
    if record.role == "responder":
        return responder_count, initiator_count
    return None, None


def record_fields(record: AuditRecord) -> dict:
    """The scalar view of a record that both the request log and the attestation
    carry: one home, so a field cannot reach one and miss the other."""
    count_mock, count_subject = counts_for(record)
    subject_role = {"initiator": "responder", "responder": "initiator"}.get(record.role)
    return {"pair_id": record.pair_id, "cycle": record.cycle, "outcome": record.outcome,
            "mock_role": record.role, "subject_role": subject_role,
            "count_mock": count_mock, "count_subject": count_subject,
            "canary_ok": record.canary_ok}


def project(record: AuditRecord, *, note: Mapping | None = None) -> dict:
    """One record, reduced to what a signed, third-party-visible document may say.

    `record_fields`, plus whether the record is closed and whether the mock declared
    anything but its canary — without the second, "OK, one match" reads as a sky with
    a craft in it. JSON scalars only.

    Never `own_declaration`, `matched`, `withheld` or `mutual`: those are the elements.
    And never `local_cause`, which looks harmless and is not: it is free text the
    reference composed, and for `CANARY_FAILED` that text quotes the canary — an
    element. The outcome names the class of failure; the signed refusal the joiner
    received at the time said the rest.

    `note` is `request-exchange`'s own closed-vocabulary annotation of a
    mock-initiated attempt (`cause`, `peer_code`, `attempts`) — never free text,
    and absent entirely for a record no `request-exchange` call ever touched. When
    present it may also carry `round1_ms` / `round3_ms`, the mock's own measurement
    of how long that round's answer took -- present only for a round actually
    attempted, never defaulted for one that was not.

    `mock_declared` is always present: a COUNT, never the array, of what the mock
    itself put on the wire this exchange, canary included -- `None` before any
    declaration was built at all.
    """
    out = {**record_fields(record), "closed_at": record.closed_at,
          "canaries_only": record.canaries_only,
          "mock_declared": len(record.own_declaration) if record.own_declaration else None}
    if note is not None:
        out.update(cause=note["cause"], peer_code=note["peer_code"], attempts=note["attempts"])
        for key in ("round1_ms", "round3_ms"):
            if key in note:
                out[key] = note[key]
    return out


def records_for(peer: MockPeer, *, subject: str, cycle: int | None) -> list[AuditRecord]:
    """Every record this mock holds for its pair with `subject`, optionally narrowed to
    one `cycle`. The caller holds `peer`'s lock: this only reads `peer.party.records`,
    never mutates it, but a read while `prune()` is deleting keys from the same dict is
    exactly the race the lock exists to rule out.
    """
    pair = pairs.pair_id(peer.party.operator_id, subject)
    return [record for record in peer.party.records.values()
            if record.pair_id == pair and (cycle is None or record.cycle == cycle)]


def attestation_document(peer: MockPeer, *, route: str, subject: str, subject_keyid: str,
                         records: Iterable[AuditRecord], now: int,
                         notes: Mapping[tuple[str, int], dict] | None = None,
                         health: dict | None = None, responder: dict | None = None,
                         faults: Iterable[dict] = (), reports: Iterable[dict] = (),
                         injected: Collection[tuple[str, int]] = ()) -> dict:
    """Everything a joiner needs to check this mock's own claim about an exchange,
    and (`project`'s contract) nothing an exchange's elements ever touched.

    The `mock` block is read from the same attributes `Party.health` reads, so a
    counterparty comparing an attestation against `/health` is comparing the same
    facts through two different doors, not two different sources of them. Returned
    as a `dict`, not yet serialised, so `request-exchange`'s `completed` answer can
    add its own fields before this is the one thing that gets signed.

    `/2`'s four sections are always present: a suite not run says `not_run`, rather
    than a missing key a reader could take for an older document. A record a test run
    caused on purpose -- a count mismatch, a session left to expire -- says `injected`,
    so the joiner's audit trail can say so beside the alert it raised.
    """
    party = peer.party
    notes = notes or {}
    return {
        "attestation": ATTESTATION_FORMAT,
        "route": route,
        "mock": {
            "operator_id": party.operator_id,
            "authority": peer.authority,
            "keyid": peer.keyid,
            "build_id": party.build_id,
            "vector_suite_passed": party.vector_suite_passed,
            "params_digest": party.params.params_digest(),
            "wire_version": party.params.wire_version,
            "interval_s": party.interval_for(subject),
        },
        # Never the keyid itself: `keyid_digest` says why.
        "subject": {"operator_id": subject, "keyid_digest": keyid_digest(subject_keyid)},
        "records": [{**project(r, note=notes.get((r.pair_id, r.cycle))),
                     "injected": (r.pair_id, r.cycle) in injected}
                    for r in sorted(records, key=lambda r: r.cycle)],
        "health": health if health is not None else {"verdict": "not_run"},
        "responder": responder if responder is not None else {"verdict": "not_run"},
        "faults": list(faults),
        "reports": list(reports),
        "issued_at": to_rfc3339(now),
    }


@dataclass(frozen=True)
class Report:
    """A joiner's signed statement of its own record of one cycle, as the mock keeps it."""

    cycle: int
    outcome: str
    intersections_found_sent: int | None
    intersections_found_received: int | None
    matched_count: int | None
    canary_ok: bool | None
    report_digest: str                  # SHA-256 of the signed body, so a third party can check
    reported_after_attestation: bool


def agreement(record: AuditRecord | None, report: Report) -> bool | None:
    """Whether a report agrees with the mock's own record of the cycle, or `None` when
    the mock holds none and the report is the joiner's word alone. What the joiner sent is
    what the mock received, so the counts go through `counts_for`, the one reorientation
    the attestation already uses; and a `FAILED_INCONSISTENT` record keeps no matches."""
    if record is None:
        return None
    count_mock, count_subject = counts_for(record)
    return (report.outcome == record.outcome
            and (report.intersections_found_sent, report.intersections_found_received)
            == (count_subject, count_mock)
            and report.canary_ok == record.canary_ok
            and (report.outcome != "FAILED_INCONSISTENT" or report.matched_count == 0))


def attestation_body(peer: MockPeer, *, route: str, subject: str, subject_keyid: str,
                     records: Iterable[AuditRecord], now: int,
                     notes: Mapping[tuple[str, int], dict] | None = None) -> bytes:
    """The document `signed_response` signs: `attestation_document`, serialised."""
    document = attestation_document(peer, route=route, subject=subject,
                                    subject_keyid=subject_keyid, records=records, now=now,
                                    notes=notes)
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


def signed_response(peer: MockPeer, *, method: str, path: str, body: bytes, status: int,
                    created: int) -> dict[str, str]:
    """The headers of a response signed as the mock signs a protocol response, so a
    joiner verifies both the same way. `created` must be the `now` that produced any
    `issued_at` inside `body`: a verifier checks the two are equal, and two clock reads
    a request apart is how they stop being."""
    message = signing.Message(method, peer.authority, path, body, status=status)
    si, sig = signing.sign(message, peer.signing_key, created=created, keyid=peer.keyid)
    return {"signature-input": si, "signature": sig,
            "content-digest": signing.content_digest(body),
            "content-type": "application/json", "cache-control": "no-store"}


def _error_code_of(body: bytes) -> str | None:
    """The `error.code` out of a refusal body, or `None`. Never raises: a body that
    fails to parse this way is simply not a code we can act on."""
    try:
        return str(json.loads(body)["error"]["code"])
    except Exception:                                                   # noqa: BLE001
        return None


def _parse_request_exchange_body(body: bytes) -> None:
    """The only valid shapes are empty or `{}` — nothing chooses a target here, so
    nothing in the body is read beyond its shape."""
    if body == b"":
        return
    try:
        parsed = json.loads(body)
    except ValueError:
        raise errors.ProtocolError("MALFORMED_REQUEST", "the body is not valid JSON") from None
    if parsed != {}:
        raise errors.ProtocolError(
            "MALFORMED_REQUEST", "the request-exchange body must be empty or an empty object")


def _parse_attestation_cycle(body: bytes) -> int | None:
    """The attestation request's only valid shapes: empty, `{}`, or `{"cycle": N}` for
    a plain (non-boolean) integer `N`. Anything else — another key, a string cycle, a
    JSON array, unparseable JSON — is `MALFORMED_REQUEST`; this is stage 2's own
    "missing field, bad type" check, run for a route the reference does not define."""
    if body == b"":
        return None
    try:
        parsed = json.loads(body)
    except ValueError:
        raise errors.ProtocolError("MALFORMED_REQUEST", "the body is not valid JSON") from None
    if parsed == {}:
        return None
    if (isinstance(parsed, dict) and set(parsed) == {"cycle"}
            and isinstance(parsed["cycle"], int) and not isinstance(parsed["cycle"], bool)):
        return parsed["cycle"]
    raise errors.ProtocolError(
        "MALFORMED_REQUEST",
        "the attestation request body must be empty, an empty object, or an object "
        "with only an integer 'cycle' field")


def _parse_suite(body: bytes) -> dict:
    """`{"suite": "health"}` exactly, or `{"suite": "responder", "accept_alerts": <bool>}`
    with the `run_id` a first answer gave, echoed on every later call."""
    try:
        parsed = json.loads(body)
    except ValueError:
        parsed = None
    if parsed == {"suite": "health"}:
        return parsed
    if (isinstance(parsed, dict) and parsed.get("suite") == "responder"
            and set(parsed) <= {"suite", "accept_alerts", "run_id"}
            and type(parsed.get("accept_alerts", False)) is bool
            and (parsed.get("run_id") is None
                 or (isinstance(parsed["run_id"], str) and 0 < len(parsed["run_id"]) <= 64))):
        return {"suite": "responder", "accept_alerts": parsed.get("accept_alerts", False),
                "run_id": parsed.get("run_id")}
    raise errors.ProtocolError(
        "MALFORMED_REQUEST", 'the conformance request body must be {"suite": "health"} or '
        '{"suite": "responder", "accept_alerts": true}, with the run_id once one is given')


def _parse_report(body: bytes) -> dict:
    """Exactly the six keys: a cycle, one of §10's outcomes, the two wire counts and the
    recorded match count as non-negative integers or `null`, the canary as a boolean or
    `null`. `type() is` rather than `isinstance`, so `true` is never the count 1."""
    try:
        parsed = json.loads(body)
    except ValueError:
        parsed = None

    def count(value: object) -> bool:
        return value is None or (type(value) is int and value >= 0)

    if not (isinstance(parsed, dict) and set(parsed) == set(_REPORT_KEYS)
            and type(parsed["cycle"]) is int and parsed["cycle"] >= 0
            and parsed["outcome"] in OUTCOMES
            and all(count(parsed[key]) for key in _REPORT_KEYS[2:5])
            and (parsed["canary_ok"] is None or type(parsed["canary_ok"]) is bool)):
        raise errors.ProtocolError(
            "MALFORMED_REQUEST", "a report carries exactly cycle, outcome, "
            "intersections_found_sent, intersections_found_received, matched_count and canary_ok")
    return parsed


class Answer(NamedTuple):
    """What a test route sends back, before anything writes it to a socket."""

    status: int
    headers: dict[str, str]
    body: bytes
    sender: str | None = None          # the authenticated operator, for the log line only


class _RoundResult(NamedTuple):
    """One HTTP call to a joiner. `kind` is `"ok"`, `"refused"` (a verified
    non-200), `"unverified"` (a 200 whose signature fails), `"timeout"` (sent, no
    answer in time: it may have landed) or `"unreachable"` (any other transport fault,
    or the endpoint failing its pre-dial recheck). `elapsed_ms` is the transport call's
    own wall time, whatever `kind` came back -- `None` when it was never dialled at all:
    a signed "0 ms" would read as the fastest answer there is."""

    kind: str
    body: bytes | None = None
    code: str | None = None
    retryable: bool = False
    elapsed_ms: int | None = None
    #: The answer as received, whatever `kind` says -- `None` without one. The responder
    #: suite judges every answer by these, not by `kind`.
    status: int | None = None
    headers: Mapping[str, str] | None = None
    raw: bytes | None = None


class TestInterface:
    """Everything under `TEST_NAMESPACE`, as a function of the request."""

    def __init__(self, peer: MockPeer, lock, *, registry: Mapping[str, Joiner] | None = None,
                transport: Transport | None = None, allow_loopback_http: bool = False,
                sleep: Callable[[float], None] | None = None,
                timer: Callable[[], float] = time.monotonic, fetch=None,
                smallest_client_timeout_s: Callable[[], int | None] | None = None,
                quota_suites: Collection[str] = QUOTA_SUITES, small: MockPeer | None = None) -> None:
        # The responder suite's table, refused before a single request rather than read
        # wrong in every run: a code a pin bump removed, an order the text does not give.
        reasons = gate1_cases.check_table(gate1_cases.PROBES)
        if reasons:
            raise ValueError("the responder suite cannot run: " + "; ".join(reasons))
        self._peer = peer
        self._small = small
        self._lock = lock
        # The SAME object a caller passed in, never a copy: `mock_index.IndexRegistry`
        # mutates this dict on a refresh, and the mutation must be visible here too.
        self._registry = registry if registry is not None else {}
        self._transport = transport
        self._allow_loopback_http = allow_loopback_http
        self._sleep = sleep or time.sleep
        self._timer = timer          # a fake in tests; wall time, never the protocol clock
        # `request-exchange`'s own bookkeeping, keyed like `Party.records`: never an
        # element, and pruned in step with the record it annotates.
        self._notes: dict[tuple[str, int], dict] = {}
        self._round1_ok: set[tuple[str, int]] = set()
        # The conformance and report routes'. `fetch` is `mock_index.Fetch`-shaped (the live
        # one when unset); `smallest_client_timeout_s` is read from the index at run time.
        self._fetch = fetch
        self._smallest_client_timeout_s = smallest_client_timeout_s
        self._quota_suites = tuple(quota_suites)
        self._health: dict[str, object] = {}                  # pair -> latest HealthVerdict
        self._reports: dict[tuple[str, int], tuple[Report, bool | None]] = {}   # the first only
        self._attested: dict[tuple[str, int], int] = {}       # issued to the caller, and when
        self._runs_today: dict[str, tuple[int, int]] = {}     # pair -> (UTC day, runs started)
        self.runs: dict[str, object] = {}                     # pair -> its latest responder run
        self._responder: dict[str, dict] = {}                 # pair -> that run's document, once done
        self._injected: set[tuple[str, int]] = set()          # records a run caused on purpose
        self._exchanging: set[str] = set()                    # pairs with a request-exchange in flight

    def prune(self, live: Mapping[tuple[str, int], object], *,
              oldest_cycle: int | None = None) -> None:
        """Drop bookkeeping for a `(pair, cycle)` whose record is already gone. Reports
        and attestation marks go by age instead when `oldest_cycle` is given: a
        self-reported cycle never had a record, so pruning it with one lost it in a minute."""
        with self._lock:
            for key in [k for k in self._notes if k not in live]:
                del self._notes[key]
            self._round1_ok &= set(live)
            for store in (self._reports, self._attested):
                for key in [k for k in store if (k[1] < oldest_cycle if oldest_cycle is not None
                                                 else k not in live)]:
                    del store[key]
            if oldest_cycle is not None:
                self._injected = {key for key in self._injected if key[1] >= oldest_cycle}

    def refuse(self, exc: errors.ProtocolError, *, method: str, path: str) -> Answer:
        """A test-route refusal, signed like every other response this mock sends --
        an unsigned error would tell a caller that a stranger could have injected it.
        """
        now = self._peer.clock()
        body = json.dumps(exc.envelope(), separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = signed_response(self._peer, method=method, path=path, body=body,
                                  status=exc.code.status, created=now)
        if exc.code.name == "RATE_LIMITED":
            headers = {**headers, "retry-after": "60"}          # §7.7 makes this mandatory
        return Answer(exc.code.status, headers, body)

    def handle(self, method: str, path: str, headers: Mapping[str, str], body: bytes, *,
              defer_exchange: bool = False) -> Answer:
        """Never raises: an unexpected exception becomes a signed `INTERNAL_ERROR`
        naming the exception's type, the same shape `MockPeer.handle` gives every
        protocol route. `defer_exchange` reaches only `request-exchange`: the
        attestation route runs no exchange to defer."""
        sender = None
        try:
            if method != "POST" or path not in TEST_ROUTES:
                raise errors.ProtocolError("MALFORMED_REQUEST", f"no route for {method} {path}")
            sender, keyid = authenticate(self._peer, method=method, path=path,
                                         headers=headers, body=body)
            if path == REQUEST_EXCHANGE_PATH:
                return self._request_exchange(path, sender, keyid, body, defer=defer_exchange)
            route = {ATTESTATION_PATH: self._attest, CONFORMANCE_PATH: self._conformance,
                     REPORT_PATH: self._report}[path]
            return route(path, sender, keyid, body)
        except errors.ProtocolError as exc:
            refusal = self.refuse(exc, method=method, path=path)
        except Exception as exc:                                    # noqa: BLE001
            refusal = self.refuse(errors.ProtocolError("INTERNAL_ERROR", type(exc).__name__),
                                  method=method, path=path)
        return refusal._replace(sender=sender)      # who was rate-limited is worth a log line

    def _attest(self, path: str, sender: str, keyid: str, body: bytes) -> Answer:
        now = self._peer.clock()          # feeds both `issued_at` and this response's `created`
        with self._lock:
            self._peer._rate_limit(sender, now)
        return self._issue(path, sender, keyid, now, cycle=_parse_attestation_cycle(body))

    def _issue(self, path: str, sender: str, keyid: str, now: int, *, cycle: int | None = None,
               extra: Mapping | None = None) -> Answer:
        """A `/2` document of the caller's own pair, signed. Built whole under the lock,
        not merely looked up under it: `project` reads a record field by field, and
        `Party._close` writes those fields one at a time on another request's thread.
        Every record it carries is marked attested: a report of that cycle made after it
        is recorded as made with the mock's numbers in hand."""
        pair = pairs.pair_id(self._peer.party.operator_id, sender)
        with self._lock:
            # The mock's own pair only. The second identity's exchange is the responder
            # run's `small-control` row; attesting its records too would put a second
            # pair's cycles into a report route and a fourth check that name no pair.
            records = records_for(self._peer, subject=sender, cycle=cycle)
            health = self._health.get(pair)
            document = attestation_document(
                self._peer, route=path, subject=sender, subject_keyid=keyid, records=records,
                now=now, notes=self._notes, health=health.as_json() if health else None,
                responder=self._responder.get(pair), injected=self._injected,
                reports=[{"cycle": report.cycle, "outcome": report.outcome, "agrees": agrees,
                          "self_reported": agrees is None,
                          "reported_after_attestation": report.reported_after_attestation,
                          "report_digest": report.report_digest}
                         for (p, _c), (report, agrees) in sorted(self._reports.items())
                         if p == pair])
            self._attested.update(((r.pair_id, r.cycle), now) for r in records)
        return self._signed(path, now, {**document, **(extra or {})}, sender)

    def _signed(self, path: str, now: int, fields: Mapping, sender: str) -> Answer:
        document = {"route": path, "issued_at": to_rfc3339(now), **fields}
        out = json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return Answer(200, signed_response(self._peer, method="POST", path=path, body=out,
                                           status=200, created=now), out, sender)

    # -- conformance and report: the joiner's own surface, and its own record ------------

    def _conformance(self, path: str, sender: str, keyid: str, body: bytes) -> Answer:
        """The `health` suite, answered as a `/2` document, or a call of the `responder`
        run (`mock_conformance.responder_call`). Everything the health check needs is
        read under the lock and the check runs outside it: it is network I/O and a sleep,
        and a joiner answering slowly must not hold every other caller."""
        from testkit.hosted import mock_conformance  # here, not at import: it imports this module

        now = self._peer.clock()
        with self._lock:
            self._peer._rate_limit(sender, now)
        request = _parse_suite(body)
        if request["suite"] == "responder":
            return mock_conformance.responder_call(self, path, sender, keyid, request, now)
        suite = request["suite"]
        pair, day = pairs.pair_id(self._peer.party.operator_id, sender), now // 86_400
        answer = {"run_id": uuid.uuid4().hex}
        with self._lock:
            ran_on, runs = self._runs_today.get(pair, (day, 0))
            runs = runs if ran_on == day else 0
            joiner = self._registry.get(sender)
            if suite in self._quota_suites and runs >= MAX_RUNS_PER_DAY:
                answer.update(status="quota", next_allowed_at=to_rfc3339((day + 1) * 86_400))
            elif joiner is None:
                answer.update(status="no_test_endpoint")
            else:
                if suite in self._quota_suites:
                    self._runs_today[pair] = (day, runs + 1)
                verdicts = [r for r in records_for(self._peer, subject=sender, cycle=None)
                            if r.canary_ok is not None and r.closed_at is not None]
                own_record = max(verdicts, key=lambda r: r.closed_at, default=None)
                timings = [(cycle, note["round1_ms"]) for (p, cycle), note in self._notes.items()
                           if p == pair and "round1_ms" in note]
                latest_round1_ms = max(timings, default=(None, None))[1]
        if "status" in answer:
            return self._signed(path, now, answer, sender)
        smallest = self._smallest_client_timeout_s
        verdict = mock_conformance.check_health(
            self._fetch or mock_conformance.mock_index.requests_fetch, joiner,
            now=self._peer.clock, mock=self._peer, own_record=own_record,
            smallest_client_timeout_s=smallest() if smallest is not None else None,
            latest_round1_ms=latest_round1_ms, allow_loopback_http=self._allow_loopback_http,
            sleep=self._sleep)
        with self._lock:
            self._health[pair] = verdict
        return self._issue(path, sender, keyid, self._peer.clock(),
                           extra={"status": "completed", **answer})

    def _report(self, path: str, sender: str, keyid: str, body: bytes) -> Answer:
        """The joiner's own record of a cycle, compared with the mock's. The first report
        of a cycle is the one kept: a later one is answered `already_reported` with the
        first's verdict and stores nothing, so neither a report copying an earlier answer
        nor a retry whose answer was lost can replace it. The answer carries the mock's
        record, so the first marks the cycle attested like any document that does. A
        cycle that has not begun is refused: reports are pruned by age, and a report of
        the far future would never age out."""
        now = self._peer.clock()
        with self._lock:
            self._peer._rate_limit(sender, now)
        fields = _parse_report(body)
        if fields["cycle"] > pairs.cycle_of(now, self._peer.party.interval_for(sender)) + 1:
            raise errors.ProtocolError("MALFORMED_REQUEST",
                                       f"cycle {fields['cycle']} has not begun")
        key = (pairs.pair_id(self._peer.party.operator_id, sender), fields["cycle"])
        with self._lock:
            record = self._peer.party.records.get(key)
            mock_record = None if record is None else project(record, note=self._notes.get(key))
            status, first = "already_reported", self._reports.get(key)
            if first is None:
                report = Report(**fields, report_digest=hashlib.sha256(body).hexdigest(),
                                reported_after_attestation=key in self._attested)
                status, first = "recorded", (report, agreement(record, report))
                self._reports[key] = first
                if record is not None:
                    self._attested[key] = now
        report, agrees = first
        return self._signed(path, now, {
            "status": status, "cycle": report.cycle, "agrees": agrees,
            "reported_after_attestation": report.reported_after_attestation,
            "mock_record": mock_record}, sender)

    # -- request-exchange: the mock asks a registered joiner to be a responder ------

    def _request_exchange(self, path: str, sender: str, keyid: str, body: bytes, *,
                          defer: bool = False) -> Answer:
        now = self._peer.clock()                     # the one `now` this whole answer uses
        with self._lock:
            self._peer._rate_limit(sender, now)
        _parse_request_exchange_body(body)

        joiner = self._registry.get(sender)
        if joiner is None:
            return self._signed(path, now, {"status": "no_test_endpoint"}, sender)

        mock_id = self._peer.party.operator_id
        interval_s = self._peer.party.interval_for(sender)
        cycle, send_at, window_closes_at = choose_cycle(now, mock_id, sender, interval_s)
        pair = pairs.pair_id(mock_id, sender)
        with self._lock:
            run = self.runs.get(pair)
        if run is not None and run.alive(now):
            # A responder run holds this pair's cycles; a second initiator would claim one.
            return self._signed(path, now, {"status": "busy"}, sender)

        if now < send_at:
            return self._signed(
                path, now, self._scheduled(cycle, send_at, window_closes_at, joiner), sender)

        with self._lock:
            settled = (pair, cycle) in self._round1_ok
            attempts = self._notes.get((pair, cycle), {}).get("attempts", 0)
        if settled or attempts >= MAX_TOTAL_ATTEMPTS:
            return self._completed_answer(path, sender, keyid, joiner, pair, cycle, now)

        if defer:
            # This request already spent its budget on an index refresh: the hosting
            # layer cuts a request at 60 s, and a refresh and a 45 s exchange do not
            # share one. `send_at` is in the past here, so this reads as "ask again now".
            return self._signed(
                path, now, self._scheduled(cycle, send_at, window_closes_at, joiner), sender)

        with self._lock:
            self._exchanging.add(pair)
        try:
            self._run_exchange(joiner, sender, pair, cycle, now)
        finally:
            with self._lock:
                self._exchanging.discard(pair)
        return self._completed_answer(path, sender, keyid, joiner, pair, cycle, self._peer.clock())

    def _scheduled(self, cycle: int, send_at: int, window_closes_at: int, joiner: Joiner) -> dict:
        path = urlsplit(joiner.test_endpoint).path + "psi/initiate"
        return {"status": "scheduled", "cycle": cycle, "send_at": to_rfc3339(send_at),
                "window_closes_at": to_rfc3339(window_closes_at),
                "will_sign_as": {"authority": joiner.test_authority, "path": path}}

    def _completed_answer(self, path: str, sender: str, keyid: str, joiner: Joiner,
                          pair: str, cycle: int, now: int) -> Answer:
        """The `completed` answer IS an attestation of this one cycle, with `status`
        and `next_send_at` added to the same signed document."""
        next_send_at, _ = _window(pair, cycle + 2, self._peer.party.interval_for(sender))
        return self._issue(path, sender, keyid, now, cycle=cycle,
                           extra={"status": "completed", "next_send_at": to_rfc3339(next_send_at)})

    # -- the exchange itself: network I/O never under the lock, Party never outside it --

    def _destroy_by_id(self, session_id: str | None) -> None:
        if session_id is None:
            return
        with self._lock:
            session = self._peer.party.sessions.get(session_id)
            if session is not None:
                self._peer.party._destroy(session)

    def _finalize(self, pair: str, cycle: int, session_id: str | None, note: dict, *,
                 outcome: str | None = None, local_cause: str | None = None) -> None:
        self._destroy_by_id(session_id)
        with self._lock:
            record = self._peer.party.records.get((pair, cycle))
            now = self._peer.clock()
            if record is not None:
                if outcome is not None and record.outcome == "UNKNOWN":
                    record.outcome, record.local_cause = outcome, local_cause
                if record.closed_at is None:
                    record.closed_at = now
            stored = self._notes.setdefault((pair, cycle),
                                            {"cause": None, "peer_code": None, "attempts": 0})
            stored["attempts"] += note["attempts"]
            stored["cause"], stored["peer_code"] = note["cause"], note["peer_code"]
            for key in ("round1_ms", "round3_ms"):
                if key in note:
                    stored[key] = note[key]

    def _call_joiner(self, joiner: Joiner, sender: str, path_suffix: str, payload: bytes,
                     now: int, *, signer=None, mutate=None) -> _RoundResult:
        """One signed POST to a joiner, by `signer` (the mock, unless another identity or
        a stranger is named) and with `mutate` applied to the headers once signed -- how the
        responder suite puts a signing fault on the wire. `now` is the signature's
        `created`."""
        if endpoint_refusal(joiner.test_endpoint,
                           allow_loopback_http=self._allow_loopback_http) is not None:
            return _RoundResult("unreachable")
        signer = signer or self._peer
        url = joiner.test_endpoint + path_suffix
        path = urlsplit(joiner.test_endpoint).path + path_suffix
        message = signing.Message("POST", joiner.test_authority, path, payload)
        si, sig = signing.sign(message, signer.signing_key, created=now, keyid=signer.keyid)
        headers = {"content-type": "application/json", "signature-input": si,
                  "signature": sig, "content-digest": signing.content_digest(payload)}
        if mutate is not None:
            key = signer.signing_key
            headers = mutate(gate1_cases.Signed(headers, message, now, signer.keyid, lambda base: (
                signing.der_to_raw(key.sign(base, ec.ECDSA(hashes.SHA256()))))))
        started = self._timer()
        try:
            status, resp_headers, resp_body = self._transport(
                "POST", url, payload, headers, CLIENT_TIMEOUT_S)
        except TimeoutError:
            return _RoundResult("timeout", elapsed_ms=self._elapsed_ms(started))
        except Exception:                                            # noqa: BLE001
            return _RoundResult("unreachable", elapsed_ms=self._elapsed_ms(started))
        elapsed_ms = self._elapsed_ms(started)          # the transport call only, not what follows

        lower = {k.lower(): v for k, v in resp_headers.items()}
        seen = {"elapsed_ms": elapsed_ms, "status": status, "headers": lower, "raw": resp_body}
        si_r, sig_r = lower.get("signature-input"), lower.get("signature")
        if not si_r or not sig_r:
            return _RoundResult("unverified", **seen)
        with self._lock:
            allowed = {kid: key for kid, key in self._peer.pinned.items()
                      if self._peer.key_owner.get(kid) == sender}
            verify_now = self._peer.clock()
        response_message = signing.Message("POST", joiner.test_authority, path, resp_body,
                                           status=status)
        try:
            signing.verify(response_message, si_r, sig_r, now=verify_now, pinned=allowed)
        except (signing.KeyUnknown, signing.SignatureInvalid):
            return _RoundResult("unverified", **seen)

        if status == 200:
            return _RoundResult("ok", body=resp_body, **seen)
        code = _error_code_of(resp_body)
        if code not in errors.BY_NAME:
            code = None                   # an unlisted "code" is the peer's free text by another name
        return _RoundResult("refused", code=code,
                            retryable=code is not None and errors.retryable(code), **seen)

    def _elapsed_ms(self, started: float) -> int:
        return round((self._timer() - started) * 1000)

    def _run_exchange(self, joiner: Joiner, sender: str, pair: str, cycle: int,
                      start_now: int) -> None:
        deadline_at = start_now + EXCHANGE_DEADLINE_S
        with self._lock:
            prior_attempts = self._notes.get((pair, cycle), {}).get("attempts", 0)
        note = {"cause": None, "peer_code": None, "attempts": 0}

        session_id: str | None = None
        round1_body: bytes | None = None
        for attempt in range(MAX_ROUND_ATTEMPTS):
            now = start_now if attempt == 0 else self._peer.clock()
            with self._lock:
                self._peer.party.records.pop((pair, cycle), None)
                note["attempts"] += 1
                try:
                    body1 = self._peer.party.initiate(sender, cycle, now)
                except errors.ProtocolError:
                    self._finalize(pair, cycle, None, note)   # our own declaration failed
                    return
            session_id = body1["session_id"]
            payload = json.dumps(body1, separators=(",", ":"), sort_keys=True).encode("utf-8")
            result = self._call_joiner(joiner, sender, "psi/initiate", payload, now)
            if result.elapsed_ms is not None:
                note["round1_ms"] = result.elapsed_ms  # the LAST attempt's; earlier ones are overwritten

            if result.kind == "ok":
                round1_body = result.body
                break
            self._destroy_by_id(session_id)
            if result.kind == "unverified":
                self._finalize(pair, cycle, None, {**note, "cause": "RESPONSE_UNVERIFIED"},
                               outcome="FAILED", local_cause="RESPONSE_UNVERIFIED")
                return
            if result.kind == "refused" and not result.retryable:
                self._finalize(pair, cycle, None,
                               {**note, "cause": "PEER_REFUSED", "peer_code": result.code},
                               outcome="FAILED", local_cause=f"peer refused {result.code}")
                return
            if result.kind != "refused":
                # No answer. NOT retried here: the request may have landed — the joiner
                # claims the cycle on a round 1 it accepts — and a second session would
                # then be refused for good, turning a slow responder into a failed one.
                # The record stays UNKNOWN; the caller may ask again.
                cause = "PEER_TIMEOUT" if result.kind == "timeout" else "PEER_UNREACHABLE"
                self._finalize(pair, cycle, None, {**note, "cause": cause})
                return
            note["cause"], note["peer_code"] = "PEER_REFUSED", result.code
            remaining = deadline_at - self._peer.clock()
            exhausted = (attempt + 1 >= MAX_ROUND_ATTEMPTS
                        or prior_attempts + attempt + 1 >= MAX_TOTAL_ATTEMPTS)
            if exhausted or remaining < MIN_RETRY_BUDGET_S:
                self._finalize(pair, cycle, None, note)        # stays UNKNOWN: ask again later
                return
            self._sleep(ROUND_DELAYS_S[attempt])

        with self._lock:
            self._round1_ok.add((pair, cycle))
        self._run_round3(joiner, sender, pair, cycle, session_id, round1_body, deadline_at, note)

    def _run_round3(self, joiner: Joiner, sender: str, pair: str, cycle: int, session_id: str,
                    round1_body: bytes, deadline_at: int, note: dict) -> None:
        start_now = self._peer.clock()
        invalid = {**note, "cause": "RESPONSE_INVALID"}
        try:
            with self._lock:
                body3, _matches = self._peer.party.complete(
                    sender, json.loads(round1_body), start_now)
        except errors.ProtocolError as exc:
            # `complete` records FAILED itself for a bad array, but not for what it rejects
            # before it finds the session (a wrong `session_id`), so both are closed here.
            self._finalize(pair, cycle, session_id, {**invalid, "peer_code": exc.code.name},
                           outcome="FAILED", local_cause="RESPONSE_INVALID")
            return
        except (ValueError, TypeError, KeyError, AttributeError):
            # Signed, 200, and not a round-2 body at all: theirs to fix, and our record
            # to close — not an internal error answered to a request that was fine.
            self._finalize(pair, cycle, session_id, invalid, outcome="FAILED",
                           local_cause="RESPONSE_INVALID")
            return

        # flow.RETRY: round 3 is retried with this SAME body -- only the signature
        # wrapping it, and its `created`, are fresh on each attempt.
        payload = json.dumps(body3, separators=(",", ":"), sort_keys=True).encode("utf-8")
        for attempt in range(MAX_ROUND_ATTEMPTS):
            now = start_now if attempt == 0 else self._peer.clock()
            result = self._call_joiner(joiner, sender, "psi/complete", payload, now)
            if result.elapsed_ms is not None:
                note["round3_ms"] = result.elapsed_ms
            if result.kind == "ok":
                try:
                    with self._lock:
                        self._peer.party.conclude(json.loads(result.body), now)
                except (errors.ProtocolError, ValueError, TypeError, KeyError, AttributeError):
                    self._finalize(pair, cycle, session_id, invalid, outcome="FAILED",
                                   local_cause="RESPONSE_INVALID")
                    return
                self._finalize(pair, cycle, session_id, note)
                return
            if result.kind == "unverified" or (result.kind == "refused" and not result.retryable):
                cause = "RESPONSE_UNVERIFIED" if result.kind == "unverified" else "PEER_REFUSED"
                self._finalize(pair, cycle, session_id,
                               {**note, "cause": cause, "peer_code": result.code},
                               outcome="FAILED", local_cause=cause)
                return
            remaining = deadline_at - self._peer.clock()
            exhausted = attempt + 1 >= MAX_ROUND_ATTEMPTS
            if exhausted or remaining < MIN_RETRY_BUDGET_S:
                self._finalize(pair, cycle, session_id,
                               {**note, "cause": "ROUND3_UNCONFIRMED", "peer_code": result.code},
                               outcome="INCOMPLETE", local_cause="ROUND3_UNCONFIRMED")
                return
            self._sleep(ROUND_DELAYS_S[attempt])
