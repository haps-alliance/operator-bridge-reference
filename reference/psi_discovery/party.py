"""§6–§7 — the exchange itself: one party, both roles.

This is the reference mock's core (§13.2), kept free of I/O so the byte-exact
parts are testable without a socket. `mock.py` is the thin HTTP adapter over it.

The three messages are a commutative-encryption intersection. Each side encrypts
its own elements under a fresh per-session scalar; the responder double-encrypts
what it receives and returns its own singly-encrypted set; the initiator
double-encrypts that and both compare 16-byte digests. Neither learns anything
outside the intersection, and neither learns the other's scalar.

Three rules here have no cryptographic content and carry most of the risk:

`flow.ORDER_PRESERVED` — the counterparty's array is returned **in the order
received**. A hash-map implementation passes every small test and misattributes
matches at scale, silently.

`flow.CROSS_CHECK` — a count mismatch discards *both* results. Five lines, and the
likeliest defect between two independent implementations is exactly the ordering
bug it catches.

`fail.UNKNOWN_FLOOR` — the record opens as `UNKNOWN` before anything is attempted,
so a process killed mid-exchange has already left the honest answer behind.

**The exchange has four steps, not three.** `initiate`, `respond` and `complete`
put the three messages on the wire; `conclude` ingests the responder's answer to
the third. Without it the initiator never runs its half of `flow.CROSS_CHECK`,
never verifies the canary, and closes no record.

**The `authz-v1` extension is one object, or absent.** Every branch that belongs
to it — stage 3, the mutual set, the filter, the scope digest, the audit fields
`mutual`, `mapping_version` and `withheld` — runs only when `self.authorization`
is set, so the core profile has no dormant authorization code paths to get
wrong. Stage 3 is not performed here in either profile: the HTTP adapter runs it
before the envelope checks, because the evaluation order puts it above version,
freshness, cycle and session, and `respond` takes the already-validated `Claims`
when the profile is on.
"""
from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass
from typing import Callable, Mapping, Sequence

from . import canary as canary_mod
from . import errors, group, pairs
from .authz import AuthorizationProfile
from .assertion import Claims
from .element import band_index, buckets_for_window, element
from .params import SharedParameters
from .scope import ScopeBinding
from .wire import b64u, from_rfc3339, to_rfc3339, unb64u

#: §9 — a session stops being usable ten minutes after it is created. Distinct
#: from any retention deadline: expiry is decided by comparing this to the
#: clock, never inferred from a record's absence.
SESSION_VALIDITY_S = 600

#: §5 `size.CAP_PUBLISHED` — a party's cap is its own published number. This
#: default is the example index's `bravo` row, so a two-party test needs no
#: configuration; a deployment sets the cap it published.
DEFAULT_CAP = 281

#: §7.1 grammars checked at stage 2. A UUIDv4 in canonical lowercase form; a
#: `major.minor` wire version. Anything else is MALFORMED_REQUEST, not a code
#: from a later stage that the value happened to reach.
SESSION_ID_RE = re.compile(r"\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
WIRE_VERSION_RE = re.compile(r"\A[0-9]+\.[0-9]+\Z")

#: §7.1 / Appendix D — the fields a body must carry to parse at all. Checked at
#: evaluation stage 2 (`MALFORMED_REQUEST`: "missing field"), before any later
#: stage looks at a value. A missing field that surfaced from a later stage as a
#: bare `KeyError` would be answered `500 INTERNAL_ERROR`, *retryable*, for a
#: request that can never succeed.
REQUIRED_FIELDS: Mapping[str, tuple[tuple[str, type], ...]] = {
    "initiate": (("wire_version", str), ("session_id", str), ("cycle", int),
                 ("sender", str), ("timestamp", str), ("elements", list)),
    "complete": (("wire_version", str), ("session_id", str), ("cycle", int),
                 ("sender", str), ("timestamp", str),
                 ("responder_elements_double_encrypted", list),
                 ("intersections_found", int)),
}


def validate_cap(cap: object) -> int:
    """§5 `size.CAP_PUBLISHED` — a positive integer, canary included. The cap is
    taken as published; nothing derives it, and a value with no room for the
    canary would make every declaration over-cap."""
    if isinstance(cap, bool) or not isinstance(cap, int) or cap < 1:
        raise ValueError(f"cap must be a positive integer, got {cap!r} "
                         "[hatm.v1.size.CAP_PUBLISHED]")
    return cap


@dataclass
class Session:
    """§9 — one exchange, keyed by `session_id` and bound to `(pair, cycle)`."""

    session_id: str
    pair_id: str
    cycle: int
    role: str                      # "initiator" | "responder"
    own_order: tuple[str, ...]     # our element strings, in the order we sent them
    created_at: int = 0
    own_encrypted: tuple[bytes, ...] = ()
    peer_double: tuple[bytes, ...] = ()   # what we double-encrypted for them, round 2
    #: `crypto.SCALAR_PER_SESSION` — held for the session, `None` once it closes.
    scalar: bytes | None = None
    canary: str = ""
    scope_digest: str | None = None       # authz-v1 only
    pending_matched: tuple[str, ...] = ()   # initiator: computed in round 3, judged in `conclude`
    status: str = "open"           # open | complete | failed
    completed_fingerprint: tuple | None = None
    completed_response: dict | None = None

    def expires_at(self) -> int:
        return self.created_at + SESSION_VALIDITY_S


@dataclass(frozen=True)
class PendingParamChange:
    """`meta.PARAM_CHANGE` / `api.HEALTH` — a scheduled switch, whole or absent.

    One object rather than two nullable fields, so that "I know what we are changing
    to but not when" cannot be represented. Half a scheduled change is not something
    a peer can check, and a field that can be filled in halfway eventually is.
    """

    params_digest: str
    effective_cycle: int

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[0-9a-f]{16}", self.params_digest):
            raise ValueError(
                f"params_digest must be 16 lowercase hex characters, got "
                f"{self.params_digest!r}")
        if self.effective_cycle < 0:
            raise ValueError(f"effective_cycle must be non-negative, got "
                             f"{self.effective_cycle}")

    def as_json(self) -> dict:
        return {"params_digest": self.params_digest,
                "effective_cycle": self.effective_cycle}


@dataclass
class AuditRecord:
    """§10–§11 — opened at the cycle boundary, keyed `(pair_id, cycle)`."""

    pair_id: str
    cycle: int
    role: str | None = None
    outcome: str = "UNKNOWN"       # fail.UNKNOWN_FLOOR: never "no overlap" by default
    local_cause: str | None = None
    own_declaration: tuple[str, ...] = ()
    matched: tuple[str, ...] = ()
    counts: tuple[int, int] | None = None
    canary_ok: bool | None = None
    #: A declaration of the canary and nothing else, from a party that flies —
    #: wire-identical to an empty sky, and the signature of a collapsed fleet
    #: ingest. See `Party.canaries_only`.
    canaries_only: bool = False
    closed_at: int | None = None
    # -- authz-v1 only; empty under the core profile --------------------------
    mutual: frozenset[str] = frozenset()
    mapping_version: str = ""
    withheld: tuple[tuple[str, str], ...] = ()


class Party:
    """One operator. Holds its parameters, its sessions and its records — and,
    when the pair activates it, the authorization profile."""

    def __init__(self, operator_id: str, *, params: SharedParameters,
                 interval_s: int = pairs.DEFAULT_INTERVAL_S,
                 pair_intervals: Mapping[str, int] | None = None,
                 cap: int = DEFAULT_CAP,
                 peer_caps: Mapping[str, int] | None = None,
                 fallback_to_own_cap: bool = False,
                 authorization: AuthorizationProfile | None = None,
                 scalar_override: Callable[[], bytes] | None = None) -> None:
        self.operator_id = pairs.validate_operator_id(operator_id)
        self.params = params
        # §6.1 — the interval is a per-pair annex row. `interval_s` is the default
        # for every pair this party has no specific row for; `pair_intervals` maps
        # a peer's operator id to that pair's agreed value.
        self.interval_s = pairs.validate_interval(interval_s)
        self.pair_intervals = {peer: pairs.validate_interval(v)
                               for peer, v in (pair_intervals or {}).items()}
        self.authorization = authorization
        # Test-only hook, used by the vector generator so the worked exchange is
        # reproducible and states the scalars it used. A deployment never sets it:
        # `crypto.SCALAR_PER_SESSION` requires a fresh CSPRNG draw per session.
        self._draw_scalar = scalar_override or group.random_scalar
        self.sessions: dict[str, Session] = {}
        self.records: dict[tuple[str, int], AuditRecord] = {}
        self._claimed: set[tuple[str, int]] = set()
        self.craft: list[tuple[str, float]] = []      # (h3 cell, height_m)
        # The sender's own attestation that its fleet ingest ran this cycle. See
        # `declaration` for why the protocol cannot infer it.
        self.fleet_ingest_ok = True
        self.build_id = "reference"
        self.vector_suite_passed: str | None = None
        self._pending: PendingParamChange | None = None
        #: `canary.HEALTH` — per pair, the last verdict and when it was reached.
        self.last_canary: dict[str, tuple[bool, int]] = {}
        #: §5 `size.CAP_PUBLISHED` — what this party published; checked, never derived.
        self.cap = validate_cap(cap)
        self.peer_caps = dict(peer_caps or {})
        #: A two-party-test convenience a deployment MUST NEVER set. When `True`,
        #: `_check_declaration` measures a peer it holds no recorded cap for
        #: against this party's own `cap` instead of refusing -- today's
        #: behaviour, kept reachable only by a caller that asks for it by name.
        self.fallback_to_own_cap = fallback_to_own_cap

    # -- configuration -----------------------------------------------------------

    def schedule_param_change(self, params_digest: str, effective_cycle: int) -> None:
        """`meta.PARAM_CHANGE` — announce a switch before it happens, so the flag
        day is checkable in advance rather than confirmed by the canary failing."""
        self._pending = PendingParamChange(params_digest=params_digest,
                                           effective_cycle=effective_cycle)

    def clear_param_change(self) -> None:
        self._pending = None

    @property
    def profile_active(self) -> bool:
        return self.authorization is not None

    def _profile(self) -> AuthorizationProfile:
        if self.authorization is None:
            raise RuntimeError("the authz-v1 profile is not active for this party")
        return self.authorization

    # -- stage 3 (authz-v1 only) ---------------------------------------------------

    def authorize(self, sender: str, assertion: str | None, now: int, *,
                  key_identity: str) -> Claims:
        """Evaluation stage 3, hoisted above the envelope checks by the adapter."""
        return self._profile().authorize(sender, assertion, now,
                                         key_identity=key_identity)

    # -- declaration ---------------------------------------------------------------

    def open_record(self, peer: str, cycle: int) -> AuditRecord:
        """`fail.UNKNOWN_FLOOR` — at the cycle boundary, before anything is attempted."""
        key = (pairs.pair_id(self.operator_id, peer), cycle)
        return self.records.setdefault(key, AuditRecord(pair_id=key[0], cycle=cycle))

    def canary_for(self, peer: str, cycle: int) -> str:
        """§6.8 — the one element both parties of the pair declare this cycle."""
        return canary_mod.canary_string(pairs.pair_id(self.operator_id, peer), cycle)

    def interval_for(self, peer: str) -> int:
        """§6.1 — this pair's `interval_s`."""
        return self.pair_intervals.get(peer, self.interval_s)

    def buckets(self, cycle: int, peer: str) -> list[int]:
        """`spatial.COVERAGE` — the buckets the window of `cycle` intersects, for
        the pair's own interval."""
        return buckets_for_window(cycle, self.interval_for(peer), self.params.horizon_s,
                                  self.params.bucket_width_s)

    def _elements(self, cycle: int, peer: str) -> list[tuple[str, str]]:
        """`(cell, element)` for every craft in every bucket of the window.

        The covering is the deployment's business (`spatial.COVERAGE` leaves the
        construction free); this mock declares exactly the cells it was given.
        """
        buckets = self.buckets(cycle, peer)
        return [(cell, element(cell, band_index(height, self.params), b, self.params))
                for cell, height in self.craft for b in buckets]

    def declaration(self, peer: str, cycle: int, now: int) -> tuple[
            list[str], ScopeBinding | None, list[tuple[str, str]]]:
        """§6.3 — build, deduplicate, [filter,] cap-check, then append the canary.

        **A declaration is a set** (`flow.DECLARATION_IS_A_SET`): two craft whose
        coverings share a (cell, band, bucket) is ordinary for a clustered fleet
        under 120 km cells, and an undeduplicated pair records
        `FAILED_INCONSISTENT` on precisely the cycles where a real overlap exists.
        """
        # `api.EVAL_ORDER` stage 10. Answered *after* everything else, because a
        # receiver that cannot serve a declaration has not found a fault in the
        # request: `DECLARATION_UNAVAILABLE` is 503 and retryable, and reaching it
        # before the 409s would let a party claim a (pair, cycle) and then decline
        # to use it, after which every retry is refused non-retryably.
        if not self.fleet_ingest_ok:
            raise errors.ProtocolError(
                "DECLARATION_UNAVAILABLE",
                "my fleet ingest has not reported this cycle; I cannot say what I "
                "am flying")

        seen: set[str] = set()
        unique = [(cell, e) for cell, e in self._elements(cycle, peer)
                  if not (e in seen or seen.add(e))]

        if self.authorization is not None:
            kept, withheld, binding = self.authorization.filter(unique, peer, now)
        else:
            kept, withheld, binding = [e for _, e in unique], [], None

        canary = self.canary_for(peer, cycle)
        # `size.NO_TRUNCATION` — over the cap is an incident, never a trim. It is
        # this party's own fault, not the requester's, so on the wire it is
        # `DECLARATION_UNAVAILABLE` (503): the record closes UNKNOWN with the
        # cause, and `DECLARATION_TOO_LARGE` stays what a receiver says about an
        # array it was *sent*.
        if len(kept) + 1 > self.cap:
            raise errors.ProtocolError(
                "DECLARATION_UNAVAILABLE",
                f"my own declaration ({len(kept)} elements plus the canary) exceeds my "
                f"cap of {self.cap}; §5 forbids truncating to fit, so I cannot serve "
                f"this cycle")
        return canary_mod.append_after_filter(kept, canary), binding, withheld

    def _declare(self, record: AuditRecord, peer: str, cycle: int, now: int):
        """`declaration()` with the audit record kept honest: a local abort leaves
        the record `UNKNOWN` **with its cause** (`fail.UNKNOWN_FLOOR`)."""
        try:
            return self.declaration(peer, cycle, now)
        except errors.ProtocolError as exc:
            record.local_cause = f"{exc.code.name}: {exc.message}"
            raise

    def canaries_only(self) -> bool:
        """`size.INGEST_ATTESTED` — a declaration of the canary and nothing else,
        from a party that flies: wire-identical to an empty sky, and the symptom
        of a collapsed fleet pipeline. No receiver can tell the two apart, so the
        sender records it."""
        return not self.craft

    # -- stage 2: parse --------------------------------------------------------------

    @staticmethod
    def validate_body(request: object, *, route: str, signer: str | None = None) -> None:
        """Evaluation stage 2 for a parsed JSON body: every required field of
        §7.1 and Appendix D present, of the right type and grammar, the
        timestamp parseable, and — when the adapter says who signed —
        `sender` bound to that key (`api.SENDER_BOUND`). Anything else is
        `MALFORMED_REQUEST`. Run by the adapter before stage 3 and again by
        `respond`/`finish`, so a direct caller gets the same code the wire would."""
        if not isinstance(request, dict):
            raise errors.ProtocolError("MALFORMED_REQUEST", "body is not a JSON object")
        for name, typ in REQUIRED_FIELDS[route]:
            if name not in request:
                raise errors.ProtocolError("MALFORMED_REQUEST", f"missing field {name!r}")
            value = request[name]
            if isinstance(value, bool) or not isinstance(value, typ):
                raise errors.ProtocolError(
                    "MALFORMED_REQUEST", f"{name!r} must be a {typ.__name__}")
        for name in ("elements", "responder_elements_double_encrypted"):
            if name in request and not all(isinstance(x, str) for x in request[name]):
                raise errors.ProtocolError(
                    "MALFORMED_REQUEST", f"{name!r} must be an array of strings")
        try:
            pairs.validate_operator_id(request["sender"])
        except ValueError as exc:
            raise errors.ProtocolError("MALFORMED_REQUEST", str(exc)) from None
        if not SESSION_ID_RE.match(request["session_id"]):
            raise errors.ProtocolError(
                "MALFORMED_REQUEST", "session_id is not a canonical lowercase UUIDv4")
        if not WIRE_VERSION_RE.match(request["wire_version"]):
            raise errors.ProtocolError(
                "MALFORMED_REQUEST", "wire_version is not of the form major.minor")
        try:
            from_rfc3339(request["timestamp"])
        except ValueError as exc:
            raise errors.ProtocolError("MALFORMED_REQUEST", str(exc)) from None
        if request["cycle"] < 0 or request["intersections_found" if route == "complete" else "cycle"] < 0:
            raise errors.ProtocolError("MALFORMED_REQUEST", "a count or cycle is negative")
        # `api.SENDER_BOUND`: the body names the operator the signing key belongs to.
        if signer is not None and request["sender"] != signer:
            raise errors.ProtocolError(
                "MALFORMED_REQUEST",
                f"sender {request['sender']!r} is not the operator bound to the signing "
                f"key ({signer!r}) [hatm.v1.api.SENDER_BOUND]")

    @staticmethod
    def _parse_elements(raw: list, *, width: int = 32) -> list[bytes]:
        """Stage 2, the array: canonical base64url of the stated width, or
        `MALFORMED_REQUEST`. Size and group validity are stage 9."""
        out: list[bytes] = []
        for i, item in enumerate(raw):
            try:
                out.append(unb64u(item, expect=width))
            except ValueError as exc:
                raise errors.ProtocolError(
                    "MALFORMED_REQUEST", f"element {i}: {exc}") from None
        return out

    # -- stage 9: content ---------------------------------------------------------------

    def _check_declaration(self, points: Sequence[bytes], *, sender: str) -> None:
        """Stage 9 in §7.6's sub-order: `DECLARATION_EMPTY` → `DECLARATION_TOO_LARGE`
        → `ELEMENT_INVALID`, extended here by one precondition the sub-order does
        not name: the cap to measure size against may itself be unrecorded, and
        the code that says so is stage 10's -- see the comment below."""
        if not points:
            raise errors.ProtocolError(
                "DECLARATION_EMPTY", "an empty declaration is always an error (§5)")
        # §5 `size.CAP_PUBLISHED`: the limit is the SENDER's published row, never a
        # number this party derives. A real deployment records every peer's cap
        # from the annex before going live; where it has not -- ahead of a peer's
        # first exchange, or after an index refresh drops a row -- guessing by
        # falling back to this party's own cap is a silent divergence from what
        # §5 actually says to check -- and whenever this party's own cap is the
        # larger of the two it under-refuses: arrays the sender's published cap
        # forbids are accepted, and nothing on either side says so. The answer is
        # retryable (503, not 400): the fault is this party's bookkeeping, not
        # the request, and the receiver's next index refresh may record the row.
        # `fallback_to_own_cap` is the one escape, and it exists for a two-party
        # test that declines to configure both sides' rows -- never a deployment.
        if sender not in self.peer_caps and not self.fallback_to_own_cap:
            raise errors.ProtocolError(
                "DECLARATION_UNAVAILABLE",
                f"I hold no published cap for {sender}; I will not guess one, so I "
                f"cannot evaluate your array")
        limit = self.peer_caps.get(sender, self.cap)
        if len(points) > limit:
            raise errors.ProtocolError(
                "DECLARATION_TOO_LARGE",
                f"{len(points)} elements is above the {limit} recorded for {sender}")
        for i, point in enumerate(points):
            try:
                group.validate_point(point)
            except ValueError as exc:
                raise errors.ProtocolError("ELEMENT_INVALID", f"element {i}: {exc}") from None
        if len(set(points)) != len(points):
            # `flow.DECLARATION_IS_A_SET`, seen from the receiving side.
            raise errors.ProtocolError(
                "ELEMENT_INVALID", "the array contains the same element twice; a "
                "declaration is a set")

    def _session(self, session_id: object, now: int) -> Session:
        """§7.6 — 404 for a session that never existed, 410 for one that has expired.

        `session.STATE`: the distinction is only available to an implementation
        that keeps the record and compares a stored deadline to the clock.
        """
        if not isinstance(session_id, str) or session_id not in self.sessions:
            raise errors.ProtocolError(
                "SESSION_UNKNOWN", f"no session {session_id!r} here")
        session = self.sessions[session_id]
        if now >= session.expires_at():
            raise errors.ProtocolError(
                "SESSION_EXPIRED",
                f"session {session_id} expired at {to_rfc3339(session.expires_at())}")
        return session

    @staticmethod
    def _shuffle(elements: Sequence[str], cycle: int) -> list[str]:
        """§6.4 — shuffle our **own** set before sending. Deterministic here so the
        mock is reproducible; a deployment uses a real shuffle."""
        return sorted(elements, key=lambda e: hashlib.sha256(
            f"{cycle}:{e}".encode()).digest())

    def _blind(self, session_scalar: bytes, shuffled: Sequence[str]) -> list[bytes]:
        return [group.encrypt(group.hash_to_group(e, self.params), session_scalar)
                for e in shuffled]

    def _double(self, session_scalar: bytes, theirs: Sequence[bytes]) -> list[bytes]:
        try:
            return [group.double_encrypted(group.encrypt(p, session_scalar)) for p in theirs]
        except ValueError as exc:
            raise errors.ProtocolError("ELEMENT_INVALID", str(exc)) from None

    def _wire_fields(self, now: int, session: Session, cycle: int) -> dict:
        return {"wire_version": self.params.wire_version,
                "session_id": session.session_id, "cycle": cycle,
                "sender": self.operator_id, "timestamp": to_rfc3339(now)}

    # -- round 1 ---------------------------------------------------------------------

    def initiate(self, peer: str, cycle: int, now: int) -> dict:
        if pairs.designated_initiator(self.operator_id, peer, cycle) != self.operator_id:
            raise errors.ProtocolError(
                "ROLE_CONFLICT", f"{peer} is the designated initiator for cycle {cycle}")
        record = self.open_record(peer, cycle)
        record.role = "initiator"

        declared, binding, withheld = self._declare(record, peer, cycle, now)
        self._record_declaration(record, declared, binding, withheld)

        pair = pairs.pair_id(self.operator_id, peer)
        k = self._draw_scalar()                       # crypto.SCALAR_PER_SESSION
        shuffled = self._shuffle(declared, cycle)
        encrypted = self._blind(k, shuffled)

        # §7.1 — a fresh UUIDv4 per attempt. A deterministic id derived from
        # (pair, cycle) makes `flow.RETRY`'s "retry with a fresh session_id"
        # unimplementable: the retry collides with its own first attempt.
        session = Session(session_id=str(uuid.uuid4()), pair_id=pair, cycle=cycle,
                          role="initiator", own_order=tuple(shuffled),
                          created_at=now, own_encrypted=tuple(encrypted), scalar=k,
                          canary=self.canary_for(peer, cycle),
                          scope_digest=binding.digest() if binding else None)
        self.sessions[session.session_id] = session
        msg = {**self._wire_fields(now, session, cycle),
               "elements": [b64u(e) for e in encrypted]}
        if binding is not None:                       # authz-v1
            msg["authorization"] = self._profile().own_assertion
            msg["scope_digest"] = session.scope_digest
        return msg

    def _record_declaration(self, record: AuditRecord, declared: Sequence[str],
                            binding: ScopeBinding | None,
                            withheld: Sequence[tuple[str, str]]) -> None:
        record.own_declaration = tuple(declared)
        record.canaries_only = self.canaries_only()
        if binding is not None:
            record.mutual, record.mapping_version = binding.mutual, binding.mapping_version
            record.withheld = tuple(withheld)

    # -- round 2 ---------------------------------------------------------------------

    def respond(self, request: dict, now: int, *, claims: Claims | None = None,
                signer: str | None = None) -> dict:
        """Stages 8–10 for `/psi/initiate`.

        Under `authz-v1`, `claims` MUST be the result of stage 3, which precedes
        every check performed here; the keyword is required then, so the
        ordering constraint is a signature the caller cannot satisfy in the wrong
        order rather than a paragraph in a docstring. Under the core profile it
        is ignored. `signer` is the operator the adapter verified the signature
        against (`api.SENDER_BOUND`); a direct caller may omit it.
        """
        if self.authorization is not None and claims is None:
            raise TypeError("respond() needs the stage-3 Claims when authz-v1 is active")
        self.validate_body(request, route="initiate", signer=signer)   # stage 2
        theirs = self._parse_elements(request["elements"])          # stage 2
        sender, cycle = request["sender"], request["cycle"]
        pair = pairs.pair_id(self.operator_id, sender)

        # -- stage 8: role, session identity, session state, then scope ---------
        if pairs.designated_initiator(self.operator_id, sender, cycle) == self.operator_id:
            raise errors.ProtocolError(
                "ROLE_CONFLICT", f"I am the designated initiator for cycle {cycle}")
        if request["session_id"] in self.sessions:
            raise errors.ProtocolError("SESSION_DUPLICATE_ID", "that session_id is in use")
        if (pair, cycle) in self._claimed:
            raise errors.ProtocolError(
                "SESSION_DUPLICATE_CYCLE", f"{pair} already has a session for {cycle}")

        record = self.open_record(sender, cycle)
        record.role = "responder"

        if self.authorization is not None:
            # `authz.DIGEST`: my own M and mapping version, computed fresh, compared
            # before any element is processed — and before I find out whether I can
            # declare at all, which is stage 10.
            m = self.authorization.mutual_set(sender, now)
            expected = ScopeBinding(mutual=m, mapping_version=self.authorization.mapping_version)
            if expected.digest() != request.get("scope_digest"):
                record.local_cause = "SCOPE_MISMATCH"
                raise errors.ProtocolError(
                    "SCOPE_MISMATCH",
                    f"my mutual set digests to {expected.digest()}, theirs to "
                    f"{request.get('scope_digest')!r}")

        # -- stage 9: their array; stage 10: my own declaration --------------------
        self._check_declaration(theirs, sender=sender)
        declared, binding, withheld = self._declare(record, sender, cycle, now)
        self._record_declaration(record, declared, binding, withheld)

        k = self._draw_scalar()                       # crypto.SCALAR_PER_SESSION
        # flow.ORDER_PRESERVED: the peer's array goes back in the order received.
        theirs_double = self._double(k, theirs)
        shuffled = self._shuffle(declared, cycle)
        mine = self._blind(k, shuffled)

        session = Session(session_id=request["session_id"], pair_id=pair, cycle=cycle,
                          role="responder", own_order=tuple(shuffled),
                          created_at=now, own_encrypted=tuple(mine),
                          peer_double=tuple(theirs_double), scalar=k,
                          canary=self.canary_for(sender, cycle),
                          scope_digest=binding.digest() if binding else None)
        self.sessions[session.session_id] = session
        self._claimed.add((pair, cycle))     # flow.ONE_SESSION: claimed only now
        response = {
            "wire_version": self.params.wire_version,
            "session_id": session.session_id, "responder": self.operator_id,
            "initiator_elements_double_encrypted": [b64u(d) for d in theirs_double],
            "elements": [b64u(e) for e in mine],
        }
        if binding is not None:                       # authz-v1
            response["authorization"] = self._profile().own_assertion
            response["scope_digest"] = session.scope_digest
        return response

    # -- round 3 ---------------------------------------------------------------------

    def complete(self, peer: str, response: dict, now: int) -> tuple[dict, list[str]]:
        """Initiator: double-encrypt their array, compute our matches, build the
        third message. The verdict is **not** reached here — see `conclude`."""
        session = self._session(response.get("session_id"), now)
        if session.role != "initiator":
            raise errors.ProtocolError(
                "SESSION_STATE_INVALID", "this session was not initiated by me")
        record = self.records[(session.pair_id, session.cycle)]

        if self.authorization is not None:
            # Round 2 carries the responder's assertion and digest; the initiator's
            # half of `authz.DIGEST`. A disagreement aborts before round 3.
            self.authorization.authorize(peer, response.get("authorization"), now,
                                         key_identity=peer)
            if response.get("scope_digest") != session.scope_digest:
                record.outcome, record.local_cause = "FAILED", "SCOPE_MISMATCH"
                self._destroy(session)
                raise errors.ProtocolError(
                    "SCOPE_MISMATCH", "round 2 digest disagrees; not sending complete")

        assert session.scalar is not None
        # A round-2 body the initiator cannot accept ends the exchange FAILED with
        # the cause (§10); the codes raised here name the fault for the record and
        # the log -- there is no wire to send them on.
        try:
            for name in ("elements", "initiator_elements_double_encrypted"):
                if not isinstance(response.get(name), list) or not all(
                        isinstance(x, str) for x in response[name]):
                    raise errors.ProtocolError(
                        "MALFORMED_REQUEST", f"{name!r} must be an array of strings")
            # Their array, double-encrypted by us, IN THE ORDER RECEIVED.
            theirs = self._parse_elements(response["elements"])
            self._check_declaration(theirs, sender=peer)
            theirs_double = self._double(session.scalar, theirs)
            # Ours, as they double-encrypted it -- positionally aligned with the
            # order we sent, which is what `flow.ORDER_PRESERVED` buys.
            ours_double = self._parse_elements(
                response["initiator_elements_double_encrypted"], width=16)
            if len(ours_double) != len(session.own_order):
                raise errors.ProtocolError(
                    "MALFORMED_REQUEST",
                    f"they returned {len(ours_double)} elements for the "
                    f"{len(session.own_order)} I sent; ordering cannot be relied on")
        except errors.ProtocolError as exc:
            record.outcome, record.local_cause = "FAILED", f"{exc.code.name}: {exc.message}"
            self._destroy(session)
            raise
        shared = set(theirs_double)
        matched = [session.own_order[i] for i, d in enumerate(ours_double) if d in shared]
        session.pending_matched = tuple(matched)

        return ({**self._wire_fields(now, session, session.cycle),
                 "responder_elements_double_encrypted": [b64u(d) for d in theirs_double],
                 "intersections_found": len(matched)}, matched)

    def conclude(self, response: dict, now: int) -> AuditRecord:
        """The initiator's half of the exchange, and the reason there are four steps.

        Everything that decides whether an intersection may be *believed* happens
        here: `flow.CROSS_CHECK` against the responder's count, `canary.VERIFY`,
        `canary.NOT_A_MATCH`, and closing the §11 record.
        """
        session = self._session(response.get("session_id"), now)
        if session.role != "initiator":
            raise errors.ProtocolError(
                "SESSION_STATE_INVALID", "this session was not initiated by me")
        record = self.records[(session.pair_id, session.cycle)]

        theirs = response.get("intersections_found")
        if not isinstance(theirs, int) or isinstance(theirs, bool) or theirs < 0:
            raise errors.ProtocolError(
                "MALFORMED_REQUEST",
                f"intersections_found must be a non-negative integer, got {theirs!r}")
        matched = list(session.pending_matched)
        record.counts = (len(matched), theirs)

        # flow.CROSS_CHECK: a mismatch discards BOTH results, and the verdict is
        # terminal for the session — a later message must not overwrite it.
        if theirs != len(matched):
            session.status = "failed"
            record.outcome, record.local_cause = "FAILED_INCONSISTENT", "count mismatch"
            record.matched = ()
            record.closed_at = now
            self._destroy(session)
            return record
        return self._close(session, record, matched, now)

    def finish(self, request: dict, now: int, *, sender: str) -> dict:
        """Responder side of round 3: compute matches, cross-check, close.

        `sender` is the operator the *verified transport key* belongs to
        (`api.COMPLETE_SENDER`). §7.3's request carries no credential in either
        profile, so this is the only identity round 3 has; without it any
        operator holding a pinned key could complete somebody else's session.
        Required rather than defaulted: a default that disables a check is the
        check being off.
        """
        self.validate_body(request, route="complete", signer=sender)   # stage 2
        session = self._session(request["session_id"], now)
        if session.role != "responder":
            raise errors.ProtocolError(
                "SESSION_STATE_INVALID", "this session was initiated by me")
        if session.pair_id != pairs.pair_id(self.operator_id, sender):
            raise errors.ProtocolError(
                "SESSION_STATE_INVALID",
                f"{sender} is not a party to session {session.session_id}")
        if request["cycle"] != session.cycle:
            # `api.REQUEST_CYCLE_GOVERNS`: round 3 carries the session's cycle and
            # nothing is re-derived from it; a different value is out of sequence.
            raise errors.ProtocolError(
                "SESSION_STATE_INVALID",
                f"cycle {request['cycle']} is not this session's ({session.cycle})")
        if session.status == "failed":
            # §6.6's verdict is terminal. Without this, a second `/psi/complete`
            # carrying an agreeing count is accepted and overwrites the record to
            # OK — erasing the FAILED_INCONSISTENT evidence.
            raise errors.ProtocolError(
                "SESSION_STATE_INVALID",
                "this session already recorded FAILED_INCONSISTENT; it is terminal")

        fingerprint = (request["session_id"],
                       tuple(request["responder_elements_double_encrypted"]))
        if session.status == "complete":
            # flow.IDEMPOTENT_COMPLETE: envelope excluded from the fingerprint.
            if fingerprint != session.completed_fingerprint:
                raise errors.ProtocolError(
                    "SESSION_STATE_INVALID", "a different array for this session")
            return session.completed_response

        # Our own elements come back double-encrypted, positionally aligned with the
        # order we sent them (flow.ORDER_PRESERVED). We cannot compute these
        # ourselves -- they carry the initiator's scalar -- so they arrive here.
        ours_double = self._parse_elements(
            request["responder_elements_double_encrypted"], width=16)
        if len(ours_double) != len(session.own_order):
            raise errors.ProtocolError(
                "MALFORMED_REQUEST",
                f"they returned {len(ours_double)} elements for the "
                f"{len(session.own_order)} I sent; ordering cannot be relied on")
        shared = set(session.peer_double)
        matched = [session.own_order[i] for i, d in enumerate(ours_double)
                   if d in shared]

        record = self.records[(session.pair_id, session.cycle)]
        theirs = request["intersections_found"]
        record.counts = (theirs, len(matched))
        completed = {"wire_version": self.params.wire_version,
                     "session_id": session.session_id, "intersections_found": len(matched)}
        # flow.CROSS_CHECK: a mismatch discards BOTH results, and the responder
        # *answers* with its own count rather than refusing.
        if theirs != len(matched):
            session.status = "failed"
            record.outcome, record.local_cause = "FAILED_INCONSISTENT", "count mismatch"
            record.matched = ()
            record.closed_at = now
            self._destroy(session)
            session.completed_response = completed
            return completed

        self._close(session, record, matched, now)
        session.status = "complete"
        session.completed_fingerprint = fingerprint
        session.completed_response = completed
        return completed

    def _destroy(self, session: Session) -> None:
        """`crypto.SCALAR_PER_SESSION` — the scalar dies with the session."""
        session.scalar = None

    def _close(self, session: Session, record: AuditRecord,
               matched: Sequence[str], now: int) -> AuditRecord:
        """`canary.VERIFY` then `canary.NOT_A_MATCH`, then the §10 outcome.

        The order matters and is the whole mechanism: the canary must be *seen*
        before it is removed. Stripping first removes the one thing `verify`
        looks for, so a healthy exchange would read as CANARY_FAILED; never
        verifying makes the alarm dead code.
        """
        self._destroy(session)
        record.closed_at = now
        try:
            canary_mod.verify(matched, session.canary)
        except canary_mod.CanaryFailed as exc:
            record.canary_ok = False
            self.last_canary[session.pair_id] = (False, now)
            record.outcome, record.local_cause = "CANARY_FAILED", str(exc)
            # §10: the computed matches stay on the record, marked untrustworthy by
            # the outcome; §11 retains matched elements whatever the outcome.
            record.matched = tuple(canary_mod.strip(matched, session.canary))
            return record
        record.canary_ok = True
        self.last_canary[session.pair_id] = (True, now)
        record.matched = tuple(canary_mod.strip(matched, session.canary))
        record.outcome = "OK"
        return record

    # -- health --------------------------------------------------------------------

    def health(self, now: int) -> dict:
        """§7.4 `api.HEALTH` — unauthenticated readiness, conformance and canary readback."""
        out = {
            "status": "ready",
            "wire_version": self.params.wire_version,
            "supported_wire_versions": [self.params.wire_version],
            "server_time": to_rfc3339(now),
            # The ingest attestation, not `bool(self.craft)`: a party with an empty
            # sky is ready and completes a perfectly good exchange on its canary.
            "declaration_ready": self.fleet_ingest_ok,
            "params_digest": self.params.params_digest(),
            "pending_params_change": (
                self._pending.as_json() if self._pending is not None else None),
            "build_id": self.build_id,
            "vector_suite_passed": self.vector_suite_passed,
            "peers": {
                pair: {"last_canary_ok": ok, "last_canary_at": to_rfc3339(at)}
                for pair, (ok, at) in sorted(self.last_canary.items())
            },
        }
        if self.authorization is not None:
            out["authorization"] = self.authorization.own_assertion   # authz.PUBLISH
        return out
