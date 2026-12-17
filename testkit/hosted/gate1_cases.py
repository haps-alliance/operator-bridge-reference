"""The Gate 1 negative cases, as data: one request per row, one expected answer each.

Two drivers read it. A joiner's own Gate 1 tool sends `CASES` -- fifteen rows, from a
joiner to a peer's responder. The mock's conformance run
sends `PROBES` from the mock to a joiner's responder: `CASES` and forty rows more, some
of them requests that must be *accepted*. One table rather than two, because two
copies drift apart with nothing to show it, each driver passing against its own.

It imports `psi_discovery` and the standard library and nothing else, so that the mock
and a joiner's tooling can each import it without carrying the other's code.

**Every expectation is read out of `errors.TABLE`**, never typed here: a row names a
code, and `ROW` gives that code's status, retryability and stage. `check_table` refuses
a table naming a code the table lost, or an order the text does not give.

**The columns** judge every answer, whatever the row asked: the §7.5 envelope, the
response signature and its profile, `Retry-After` on a 429. A row can come back with
the right code and still fail on one of them.
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from psi_discovery import errors, group, mock, signing
from psi_discovery.params import SharedParameters
from psi_discovery.wire import b64u, from_rfc3339, to_rfc3339

ROW = {code.name: code for code in errors.TABLE}

#: How far outside the window "stale" means. A multiple of the reference's own
#: `TIMESTAMP_WINDOW_S` rather than a literal, so a widened window does not quietly
#: turn these cases into requests the peer is right to accept.
STALE_MULTIPLIER = 4

#: What an accept row names instead of a code.
ACCEPT = "ACCEPT"
#: The two identities a row may be sent by, as `via` names them: the mock, and a second
#: identity with a small published cap. The runner maps each to the operator id the mock
#: is configured with, and a `body` that writes one of them into `sender` gets that id.
MAIN, SMALL = "refmock", "refmock-small"
#: The edge rows' offset: half the freshness window. Two parties that each keep
#: `flow.CLOCK_DISCIPLINE` can sit a whole window apart, so a refusal here warns.
EDGE_S = mock.TIMESTAMP_WINDOW_S // 2
#: The stage whose rows need a cycle nobody has claimed (see `Case.phase`).
DECLARATION_STAGE = ROW["DECLARATION_EMPTY"].stage


@dataclass(frozen=True)
class Case:
    """One request, one expected answer: the code `expect` names, or a 200 if `accept`."""

    name: str
    expect: str
    why: str
    #: Rewrites the body a real `Party` produced. `None` leaves it valid.
    body: Callable[[dict, int], dict] | None = None
    #: `"none"` sends no signature headers; `"stranger"` signs with a key the peer has
    #: never pinned; `None` signs correctly.
    sign: str | None = None
    #: Age the BODY's timestamp (stage 6) or the SIGNATURE's `created` (stage 1). They
    #: are different faults with different codes, and the reference says so in the
    #: message it raises: a stale `created` "is a property of the signature, so it is
    #: SIGNATURE_INVALID and not TIMESTAMP_INVALID".
    stale_body: bool = False
    stale_signature: bool = False
    #: `flow.ONE_SESSION` claims the (pair, cycle) on a *successful* round 1, and stage
    #: 8 is evaluated before stage 9 — so one accepted request turns every later
    #: declaration case into `SESSION_DUPLICATE_CYCLE`, which would look like this tool
    #: finding faults it invented. Everything that must reach stage 9 therefore runs
    #: before the control, and only these two run after it.
    after_claim: bool = False
    #: The stages this request actually trips, as `errors.TABLE` numbers them. The
    #: expected code must be the row for the EARLIEST of them — which is the whole
    #: property Gate 1's third item is about, stated where it can be checked rather
    #: than implied by a case name. `check_table` holds it.
    faults: tuple[int, ...] = ()
    #: Sent as a deliberate burst rather than one paced request: the only way to reach
    #: the stage the pacing exists to stay clear of.
    burst: bool = False
    #: The route the request goes to: `"initiate"`, round 1, or `"complete"`, round 3.
    #: `SESSION_UNKNOWN`, `SESSION_EXPIRED`, `SESSION_STATE_INVALID` and the
    #: array-length rule are reachable only on round 3, which a table confined to
    #: round 1 never tests.
    route: str = "initiate"
    #: Rewrites the signed headers: given the request as signed (`Signed`: its headers,
    #: its payload and the sender's key as a function), it returns the headers to send.
    #: `None` sends them as signed. §8's request-signing faults are properties of the
    #: headers once the body is final, which neither `body` nor `sign` reaches, and most
    #: of them need a signature made again over a different base.
    headers: Callable[[Signed], dict] | None = None
    #: How a wrong answer counts: `"fail"`, or `"warn"` for a row two conforming
    #: responders may answer differently — those at the edge of the freshness window,
    #: where two clocks that each keep `flow.CLOCK_DISCIPLINE` can sit 60 s apart.
    grade: str = "fail"
    #: Where a row that needs state belongs in the mock's run — an unclaimed cycle, the
    #: claim itself, an open session: `"stage9"`, `"control"`, `"after_claim"`,
    #: `"round3"`, `"slot2"`, `"slot3"` or `"expired"`. `None` for a row that can be
    #: sent at any time. `phase` reads it.
    slot: str | None = None
    #: The identity that sends the row: `"refmock"`, or `"refmock-small"`, a second
    #: identity with a small published cap. A receiver that checks its own cap rather
    #: than the sender's still refuses an over-cap row from any sender whose cap is at
    #: least its own; a sender with a small cap is what exposes it.
    via: str = "refmock"
    #: The row must be answered 200: `expect` then names no code, and `ROW` is not
    #: consulted for it. A responder that refuses too much — an unknown top-level
    #: field, a legal parameter order, an RFC 3339 offset — passes every refusal row,
    #: and only a row that must be accepted catches it.
    accept: bool = False

    @property
    def phase(self) -> str | None:
        """Where in a run this row is sent. The original rows say so through `burst`,
        `after_claim` and a stage-9 fault rather than `slot`, and those are read first,
        so every one of them keeps its place without restating it. A row whose EARLIEST
        stage is 9 needs a cycle nobody has claimed: `flow.ONE_SESSION` claims the cycle
        on a successful round 1, and stage 8 is evaluated before stage 9. A row refused
        earlier never gets that far, so it can be sent at any time."""
        if self.burst:
            return "burst"
        if self.after_claim:
            return "after_claim"
        if self.faults and min(self.faults) == DECLARATION_STAGE:
            return "stage9"
        return self.slot


def check_table(cases) -> list[str]:
    """Why `cases` cannot be run as written; empty when they can.

    A row naming a code the table no longer has would never be checked: a pin bump
    removed it. Two faults in ONE stage have a specified winner only where §7.6 gives
    that stage a sub-order; elsewhere `errors.first_failing` falls back to the table's
    own order, which no text promises, so such a row would hold a responder to an order
    nobody specified -- stage 1, for one, has none.
    """
    reasons = [f"{c.name}: {c.expect!r} is not in errors.TABLE" for c in cases
               if not c.accept and c.expect not in ROW]
    reasons += [f"{c.name}: two faults in stage {stage}, which errors.SUBORDERS does not order"
                for c in cases for stage in sorted(set(c.faults))
                if c.faults.count(stage) > 1 and stage not in errors.SUBORDERS]
    return reasons


def elements(n: int, params: SharedParameters) -> list[str]:
    """`n` distinct, valid group encodings. Distinct on purpose: one element repeated
    would let a receiver that deduplicates before counting pass the cap case."""
    return [b64u(group.hash_to_group(f"d:gate1:{i}", params)) for i in range(n)]


def digests(n: int) -> list[str]:
    """`n` plausible round-3 values: 16 bytes each, 22 base64url characters."""
    return [b64u(hashlib.sha256(f"gate1:digest:{i}".encode()).digest()[:16]) for i in range(n)]


CASES: tuple[Case, ...] = (
    Case("unsigned", "SIGNATURE_INVALID",
         "an unsigned request is refused before anything in the body is read",
         sign="none", faults=(1,)),
    Case("unknown-key", "KEY_UNKNOWN",
         "a well-formed signature from a key the peer never pinned is not a signature",
         sign="stranger", faults=(1,)),
    Case("stale-signature", "SIGNATURE_INVALID",
         "an old `created` is a property of the signature, not of the payload",
         stale_signature=True, faults=(1,)),
    Case("stale-timestamp", "TIMESTAMP_INVALID",
         "a fresh signature over a stale body is the replay the window exists for",
         stale_body=True, faults=(6,)),
    Case("cycle-outside-window", "CYCLE_INVALID",
         "a cycle neither current nor immediately preceding",
         body=lambda b, cap: {**b, "cycle": b["cycle"] - 99}, faults=(7,)),
    Case("declaration-empty", "DECLARATION_EMPTY",
         "zero elements is always an error, never 'nothing to declare'",
         body=lambda b, cap: {**b, "elements": []}, faults=(9,)),
    Case("over-cap", "DECLARATION_TOO_LARGE",
         "the cap is refused, never truncated — a truncation is invisible on both sides",
         body=lambda b, cap: {**b, "elements": elements(cap + 1, SharedParameters())}, faults=(9,)),
    Case("identity-element", "ELEMENT_INVALID",
         "the identity encodes cleanly and carries no information; it must be refused",
         body=lambda b, cap: {**b, "elements": [b64u(group.IDENTITY), *b["elements"][1:]]}, faults=(9,)),

    # -- the ordering cases: two faults, and the earlier stage must win ----------------
    Case("unsigned-and-stale-body", "SIGNATURE_INVALID",
         "stage 1 before stage 6: transport auth is decided before freshness",
         sign="none", stale_body=True, faults=(1, 6)),
    Case("stale-body-and-bad-cycle", "TIMESTAMP_INVALID",
         "stage 6 before stage 7: freshness is decided before the cycle window",
         body=lambda b, cap: {**b, "cycle": b["cycle"] - 99}, stale_body=True, faults=(6, 7)),
    Case("bad-cycle-and-empty", "CYCLE_INVALID",
         "stage 7 before stage 9: the cycle window is decided before the declaration",
         body=lambda b, cap: {**b, "cycle": b["cycle"] - 99, "elements": []}, faults=(7, 9)),
    Case("unknown-key-and-over-cap", "KEY_UNKNOWN",
         "stage 1 before stage 9: a stranger's over-cap declaration is never counted",
         body=lambda b, cap: {**b, "elements": elements(cap + 1, SharedParameters())},
         sign="stranger", faults=(1, 9)),

    # -- after the control has been accepted, and only these ---------------------------
    Case("repeated-session-id", "SESSION_DUPLICATE_ID",
         "the same session_id twice is a replay, not a retry (§6.7 wants a fresh one)",
         after_claim=True, faults=(8,)),
    Case("second-session-same-cycle", "SESSION_DUPLICATE_CYCLE",
         "flow.ONE_SESSION: a fresh id does not buy a second session for one cycle",
         after_claim=True, faults=(8,)),

    # -- and stage 5, which everything above is paced to stay clear of -----------------
    Case("rate-limited", "RATE_LIMITED",
         "§7.7 is a stage like any other; unimplemented it silently reorders every "
         "stage below it",
         burst=True, faults=(5,)),
)


# -- the request mutations the probes are built from -----------------------------------

@dataclass(frozen=True)
class Signed:
    """A request as it was signed, and the sender's key as a function over a signature
    base: what a `headers` mutation needs to rebuild a signature. The key stays with the
    caller, so this module never holds one."""

    headers: Mapping[str, str]
    message: signing.Message
    created: int
    keyid: str
    sign: Callable[[bytes], bytes]          # a base -> the profile's 64-byte low-s r || s

    def base(self, *, created: int | None = None, **message) -> str:
        """The reference's own base for this request, with `message` fields changed."""
        return signing.signature_base(dataclasses.replace(self.message, **message),
                                      self.created if created is None else created, self.keyid)

    def over(self, base: str, *, body: bytes | None = None) -> dict:
        """The headers signing `base`, its `@signature-params` line as `Signature-Input`;
        `body` names the body `base` covers when it is not the one sent."""
        params = base.rpartition("\n")[2].partition(": ")[2]
        out = {**self.headers, "signature-input": f"{signing.LABEL}={params}",
               "signature": signing.signature_header(self.sign(base.encode("utf-8")))}
        if body is not None:
            out["content-digest"] = signing.content_digest(body)
        return out


def raw_signature(value: str) -> bytes:
    """The bytes of a `Signature` header's byte sequence. Raises `ValueError`."""
    return base64.b64decode(value.strip()[len(signing.LABEL) + 2:-1])


def _high_s(s: Signed) -> dict:
    """The same signature with `s` replaced by `n - s`: valid ECDSA, refused by §8."""
    raw = raw_signature(s.headers["signature"])
    high = signing.P256_ORDER - int.from_bytes(raw[signing.COORD_BYTES:], "big")
    return {**s.headers, "signature": signing.signature_header(
        raw[:signing.COORD_BYTES] + high.to_bytes(signing.COORD_BYTES, "big"))}


def _der(s: Signed) -> dict:
    return {**s.headers, "signature": signing.signature_header(
        signing.raw_to_der(raw_signature(s.headers["signature"])))}


def _without_path(s: Signed) -> dict:
    """`@path` dropped from the base and from the covered list, and signed so: a
    signature that verifies over a base that binds it to no route."""
    lines = [line for line in s.base().split("\n") if not line.startswith('"@path"')]
    lines[-1] = lines[-1].replace('"@path" ', "")
    return s.over("\n".join(lines))


def _tampered(s: Signed) -> dict:
    """A signature over a body one timestamp digit away from the one sent. The same
    fault as a body altered after signing, seen from the receiver: the digest the
    signature covers is not the digest of what arrived."""
    body = json.loads(s.message.body)
    stamp = body["timestamp"]
    body["timestamp"] = f"{stamp[:-2]}{(int(stamp[-2]) + 1) % 10}{stamp[-1]}"
    tampered = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    return s.over(s.base(body=tampered), body=tampered)


def _reordered(s: Signed) -> dict:
    """The legal request, its parameters in the order `keyid`, `alg`, `created`: the
    receiver rebuilds the base from the parameters as received (`auth.VERIFY`)."""
    head, _, last = s.base().rpartition("\n")
    return s.over(f'{head}\n{last[:last.index(")") + 1]};keyid="{s.keyid}";'
                  f'alg="{signing.ALG}";created={s.created}')


_B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _non_canonical(b: dict, cap: int) -> dict:
    """The first element's last character with a low bit set: the same 32 bytes to a
    lenient decoder, a spelling `wire.unb64u` refuses."""
    first, *rest = b["elements"]
    return {**b, "elements": [first[:-1] + _B64URL[_B64URL.index(first[-1]) | 1], *rest]}


def _with_offset(b: dict, cap: int) -> dict:
    """The same instant, written at `+01:00` (§7.1: a receiver accepts any offset)."""
    at = datetime.fromtimestamp(from_rfc3339(b["timestamp"]), timezone(timedelta(hours=1)))
    return {**b, "timestamp": at.isoformat()}


def _count_plus_one(b: dict, cap: int) -> dict:
    return {**b, "intersections_found": b["intersections_found"] + 1}


def _other_first_digest(b: dict, cap: int) -> dict:
    first, *rest = b["responder_elements_double_encrypted"]
    other = b64u(hashlib.sha256(first.encode()).digest()[:16])
    return {**b, "responder_elements_double_encrypted": [other, *rest]}


# -- the mock's rows, sent from the mock to a joiner's responder ------------------------

PROBES: tuple[Case, ...] = CASES + (
    # -- stage 1, the signing profile live (§8); every one of these is refused unread --
    Case("future-created", "SIGNATURE_INVALID",
         "`created` as far ahead as the stale row's is behind: the window has two edges",
         headers=lambda s: s.over(s.base(created=s.created + STALE_MULTIPLIER
                                         * mock.TIMESTAMP_WINDOW_S)), faults=(1,)),
    Case("high-s", "SIGNATURE_INVALID",
         "valid ECDSA with a high s: auth.LOW_S fixes one of the two encodings",
         headers=_high_s, faults=(1,)),
    Case("der-signature", "SIGNATURE_INVALID",
         "the profile carries 64 bytes r || s, never the DER most libraries emit",
         headers=_der, faults=(1,)),
    Case("component-omitted", "SIGNATURE_INVALID",
         "a signature binding no @path is replayable on the other route",
         headers=_without_path, faults=(1,)),
    Case("body-tampered", "SIGNATURE_INVALID",
         "the signature covers a digest of the body, so a changed digit is a bad signature",
         headers=_tampered, faults=(1,)),
    Case("wrong-authority", "SIGNATURE_INVALID",
         "signed for another host: @authority comes from the addressee's annex row",
         headers=lambda s: s.over(s.base(authority="other.example:443")), faults=(1,)),
    Case("wrong-alg", "SIGNATURE_INVALID",
         "one algorithm, not negotiable, whatever the parameters claim",
         headers=lambda s: s.over(s.base().replace(f'alg="{signing.ALG}"', 'alg="ed25519"')),
         faults=(1,)),

    # -- stage 2: the body parses and names its signer ------------------------------------
    Case("sender-not-key-owner", "MALFORMED_REQUEST",
         "api.SENDER_BOUND: the body names the operator the key belongs to",
         body=lambda b, cap: {**b, "sender": "someone-else"}, faults=(2,)),
    Case("missing-field", "MALFORMED_REQUEST",
         "a missing field is stage 2, never a later stage's KeyError answered 500",
         body=lambda b, cap: {k: v for k, v in b.items() if k != "elements"}, faults=(2,)),
    Case("non-canonical-element", "MALFORMED_REQUEST",
         "two spellings of one value is one too many where a digest is compared",
         body=_non_canonical, faults=(2,)),
    Case("uppercase-session-id", "MALFORMED_REQUEST",
         "session_id is a canonical lowercase UUIDv4",
         body=lambda b, cap: {**b, "session_id": b["session_id"].upper()}, faults=(2,)),
    Case("sender-not-grammar", "MALFORMED_REQUEST",
         "flow.OPERATOR_ID: an identifier is refused, never normalised",
         body=lambda b, cap: {**b, "sender": MAIN.upper()}, faults=(2,)),
    Case("wire-version-grammar", "MALFORMED_REQUEST",
         "a wire_version that is not major.minor is a grammar fault, not a version",
         body=lambda b, cap: {**b, "wire_version": "one.oh"}, faults=(2,)),

    # -- stage 4 and the stateless half of stage 8 ----------------------------------------
    Case("unsupported-version", "UNSUPPORTED_VERSION",
         "a well-formed version nobody speaks is 426, not 400",
         body=lambda b, cap: {**b, "wire_version": "9.9"}, faults=(4,)),
    Case("role-conflict", "ROLE_CONFLICT",
         "a round 1 on a cycle the receiver initiates; the probes are sent on that cycle",
         faults=(8,)),
    Case("complete-unknown-session", "SESSION_UNKNOWN",
         "a round 3 naming a session that never existed is 404, not 410",
         route="complete", faults=(8,)),

    # -- two faults, and the earlier stage must win ---------------------------------------
    Case("complete-sender-mismatch", "MALFORMED_REQUEST",
         "stage 2 before stage 8, on round 3 as on round 1",
         route="complete", body=lambda b, cap: {**b, "sender": "someone-else"}, faults=(2, 8)),
    Case("sender-mismatch-and-bad-cycle", "MALFORMED_REQUEST",
         "stage 2 before stage 7: the signer is decided before the cycle window",
         body=lambda b, cap: {**b, "sender": "someone-else", "cycle": b["cycle"] - 99},
         faults=(2, 7)),
    Case("version-and-stale-body", "UNSUPPORTED_VERSION",
         "stage 4 before stage 6: the version is decided before freshness",
         body=lambda b, cap: {**b, "wire_version": "9.9"}, stale_body=True, faults=(4, 6)),
    Case("wrong-parity-and-empty", "ROLE_CONFLICT",
         "stage 8 before stage 9: the role is decided before the declaration",
         body=lambda b, cap: {**b, "elements": []}, faults=(8, 9)),

    # -- stage 9, on a cycle nobody has claimed ---------------------------------------------
    Case("repeated-element", "ELEMENT_INVALID",
         "flow.DECLARATION_IS_A_SET, seen from the receiving side",
         body=lambda b, cap: {**b, "elements": [*b["elements"], *elements(1, SharedParameters()) * 2]},
         faults=(9,), slot="stage9"),

    # -- slot 1: one real exchange, and everything asked of its session -------------------
    Case("control-extension-field", ACCEPT,
         "api.EXTENSIONS: an unknown top-level field is ignored, never refused",
         body=lambda b, cap: {**b, "x-probe": True}, accept=True, slot="control"),
    Case("edge-created-minus-30", "SESSION_DUPLICATE_CYCLE",
         "`created` half a window old passes stage 1 and reaches the claim",
         headers=lambda s: s.over(s.base(created=s.created - EDGE_S)),
         grade="warn", faults=(8,), slot="after_claim"),
    Case("edge-timestamp-plus-30", "SESSION_DUPLICATE_CYCLE",
         "a timestamp half a window ahead passes stage 6 and reaches the claim",
         body=lambda b, cap: {**b, "timestamp": to_rfc3339(from_rfc3339(b["timestamp"]) + EDGE_S)},
         grade="warn", faults=(8,), slot="after_claim"),
    Case("complete-wrong-cycle", "SESSION_STATE_INVALID",
         "api.REQUEST_CYCLE_GOVERNS: round 3 carries the session's own cycle",
         route="complete", body=lambda b, cap: {**b, "cycle": b["cycle"] - 1}, faults=(8,),
         slot="round3"),
    Case("complete-wrong-length", "MALFORMED_REQUEST",
         "flow.ARRAY_LENGTH: a short array is refused before any comparison",
         route="complete", body=lambda b, cap: {**b, "responder_elements_double_encrypted":
                                                b["responder_elements_double_encrypted"][:-1]},
         faults=(2,), slot="round3"),
    Case("complete-by-other-identity", "SESSION_STATE_INVALID",
         "api.COMPLETE_SENDER: a session is bound to the key that opened it",
         route="complete", faults=(8,), slot="round3", via=SMALL),
    Case("complete-by-other-identity-wrong-sender", "MALFORMED_REQUEST",
         "the same key naming the session's own operator fails stage 2 first",
         route="complete", body=lambda b, cap: {**b, "sender": MAIN}, faults=(2, 8),
         slot="round3", via=SMALL),
    Case("complete-legal-reordered-params", ACCEPT,
         "auth.VERIFY: parameters in another order are the same signature",
         route="complete", headers=_reordered, accept=True, slot="round3"),
    Case("complete-repeat", ACCEPT,
         "flow.IDEMPOTENT_COMPLETE: a repeat with a fresh envelope gets the first answer",
         route="complete", accept=True, slot="round3"),
    Case("complete-repeat-count-changed", ACCEPT,
         "the idempotency fingerprint is the session and the array, never the count",
         route="complete", body=_count_plus_one, accept=True, slot="round3"),
    Case("complete-different-array", "SESSION_STATE_INVALID",
         "a completed session is not completed twice with another array",
         route="complete", body=_other_first_digest, faults=(8,), slot="round3"),

    # -- slot 2: the count cross-check --------------------------------------------------------
    Case("rfc3339-offset-accepted", ACCEPT,
         "§7.1: a receiver accepts any RFC 3339 offset",
         body=_with_offset, accept=True, slot="slot2"),
    Case("complete-wrong-count", ACCEPT,
         "flow.CROSS_CHECK: a disagreeing count is answered 200 with the receiver's own",
         route="complete", body=_count_plus_one, accept=True, slot="slot2"),
    Case("complete-after-inconsistent", "SESSION_STATE_INVALID",
         "the FAILED_INCONSISTENT verdict is terminal for the session",
         route="complete", faults=(8,), slot="slot2"),

    # -- slot 3: the preceding cycle, and a session left to expire -------------------------
    Case("preceding-cycle-accepted", ACCEPT,
         "api.CYCLE_WINDOW accepts the preceding cycle; flow.PREPARE allows a 503",
         accept=True, slot="slot3"),
    Case("canary-from-request-cycle", ACCEPT,
         "canary.CELL: the canary is the request's cycle's, never the receiver's clock's",
         route="derived", accept=True, slot="slot3"),
    Case("complete-expired", "SESSION_EXPIRED",
         "session.STATE: an expired session is 410, told apart from one never seen",
         route="complete", faults=(8,), slot="expired"),

    # -- the second identity, whose cap is small ------------------------------------------
    Case("small-over-cap", "DECLARATION_TOO_LARGE",
         "the sender's published cap, not the receiver's own: 51 from a cap of 50",
         body=lambda b, cap: {**b, "elements": elements(cap + 1, SharedParameters())},
         faults=(9,), slot="stage9", via=SMALL),
    Case("small-control", ACCEPT,
         "the largest declaration that cap admits, then round 3: the pair works",
         accept=True, slot="control", via=SMALL),
)


# -- the columns: every answer, whatever the row asked ----------------------------------

@dataclass(frozen=True)
class Reply:
    """One answer from the joiner's responder, and what the columns judge it against."""

    status: int
    headers: Mapping[str, str]                  # names lower-cased
    body: bytes
    request: signing.Message                    # as sent, so as it is answered
    pins: Mapping[str, object]                  # the joiner's keys, by thumbprint
    now: int
    schema_valid: Callable[[object], bool]      # Appendix D's ErrorEnvelope, applied by the caller

    def document(self) -> object:
        try:
            return json.loads(self.body)
        except ValueError:
            return None

    def error(self) -> dict | None:
        document = self.document()
        error = document.get("error") if isinstance(document, dict) else None
        return error if isinstance(error, dict) and self.status != 200 else None


@dataclass(frozen=True)
class Column:
    """A rule over one answer: `True` holds, `False` fails, `None` does not apply."""

    name: str
    grade: str
    rule: Callable[[Reply], bool | None]


def _retryable(r: Reply) -> bool | None:
    error = r.error()
    if error is None or error.get("code") not in errors.BY_NAME:
        return None
    return error.get("retryable") is errors.BY_NAME[error["code"]].retryable


def _message(r: Reply) -> bool | None:
    error = r.error()
    if error is None:
        return None
    message = error.get("message")
    return (isinstance(message, str) and bool(message.strip())
            and message.strip().upper().replace(" ", "_") != error.get("code"))


def _verifies(r: Reply) -> bool:
    """Over the raw bytes, as the answer to this request, against the joiner's own keys."""
    si, sig = r.headers.get("signature-input"), r.headers.get("signature")
    if not si or not sig:
        return False
    try:
        signing.verify(dataclasses.replace(r.request, body=r.body, status=r.status), si, sig,
                       now=r.now, pinned=dict(r.pins))
    except Exception:                                                   # noqa: BLE001
        return False
    return True


_SIGNATURE_INPUT = re.compile(rf'{signing.LABEL}=\(([^)]*)\)((?:;[a-z]+=(?:"[^"]*"|\d+))*)')
_PADDED = re.compile(rf"{signing.LABEL}=:(?:[A-Za-z0-9+/]{{4}})*"
                     r"(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{4}):")


def _profile(r: Reply) -> bool | None:
    """§8's response profile to the letter: the five components in order, the label,
    exactly the three parameters, a padded standard-base64 byte sequence."""
    si, sig = r.headers.get("signature-input"), r.headers.get("signature")
    if not si or not sig:
        return None
    m = _SIGNATURE_INPUT.fullmatch(si.strip())
    inner = signing.sign_input_only(dataclasses.replace(r.request, status=r.status), 0, "")[0]
    return bool(m and m.group(1) == inner and _PADDED.fullmatch(sig.strip())
                and sorted(re.findall(r";([a-z]+)=", m.group(2))) == ["alg", "created", "keyid"])


def _low_s(r: Reply) -> bool | None:
    if not r.headers.get("signature"):
        return None
    try:
        raw = raw_signature(r.headers["signature"])
    except ValueError:
        return False
    return len(raw) == signing.SIGNATURE_BYTES and signing.is_low_s(raw)


COLUMNS: tuple[Column, ...] = (
    Column("envelope_schema", "fail",
           lambda r: None if r.status == 200 else r.schema_valid(r.document())),
    Column("retryable_is_the_table", "fail", _retryable),
    Column("message_not_the_code", "fail", _message),
    Column("response_signed", "fail", _verifies),
    Column("response_profile", "fail", _profile),
    Column("low_s", "fail", _low_s),
    Column("retry_after_on_429", "fail",
           lambda r: None if r.status != 429 else r.headers.get("retry-after", "").isdigit()),
    Column("no_internal_error", "fail", lambda r: r.status != 500),
    # A proxy's answer, not the joiner's: nothing JSON, or nothing signed.
    Column("hosting_layer_answered", "fail",
           lambda r: r.document() is not None and bool(r.headers.get("signature"))),
)
