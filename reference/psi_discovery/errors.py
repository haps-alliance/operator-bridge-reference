"""§7.5–§7.6 — the error envelope, the code table, and the evaluation order.

Two design rules from the specification shape everything here.

**Distinct causes get distinct codes, and retryability is explicit per code** —
never inferred from the HTTP status. 400 holds both `MALFORMED_REQUEST` and
`DECLARATION_TOO_LARGE`; 5xx holds two retryable codes and 429 a third. A receiver
that derives retryability from the status gets it wrong.

**The evaluation order is fixed.** Two implementations that evaluate in different
orders return different codes for the same bad request and fail each other's
vectors — and `test.VECTORS`' one-vector-per-row cannot reach the cases that
matter, because those need *two* conditions true at once. `first_failing` below
exists so the order is a function that can be tested rather than a paragraph an
implementer has to internalise.

The non-obvious part, stated in the spec and worth repeating where it will be read:
**the 400 codes are not one stage.** Parsing is stage 2 and content validation is
stage 9, with six stages between them.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Mapping


@dataclass(frozen=True)
class Code:
    name: str
    status: int
    retryable: bool
    stage: int | None       # None = may arise at any point (INTERNAL_ERROR)
    cause: str
    #: None for a core code; the profile name (`"authz-v1"`) for a code that
    #: exists only when that extension is active for the pair. The core error
    #: table has 18 rows; the reference implements both profiles, so all 22
    #: are here and `CORE_TABLE` is the projection a core-only peer sees.
    extension: str | None = None


#: The one extension profile the reference implements. §7.6 stage 3 is
#: reserved for it in the core; its four codes are marked below.
AUTHZ = "authz-v1"

#: §7.6, in the order the table gives them — the core's 18 rows plus the
#: authorization extension's 4, marked `extension=AUTHZ`.
TABLE: tuple[Code, ...] = (
    Code("MALFORMED_REQUEST", 400, False, 2, "Invalid JSON, missing field, bad base64"),
    Code("ELEMENT_INVALID", 400, False, 9, "Well-formed base64, invalid group encoding"),
    Code("CYCLE_INVALID", 400, False, 7, "Cycle is not current or immediately preceding"),
    Code("TIMESTAMP_INVALID", 400, False, 6, "Timestamp outside the freshness window"),
    Code("DECLARATION_EMPTY", 400, False, 9, "Zero elements — always an error (§5)"),
    Code("DECLARATION_TOO_LARGE", 400, False, 9, "Above the annex cap"),
    Code("SIGNATURE_INVALID", 401, False, 1, "Message signature fails verification (§8)"),
    Code("KEY_UNKNOWN", 401, False, 1, "`keyid` not among the peer's pinned keys"),
    Code("AUTHORIZATION_MISSING", 403, False, 3, "No authorization assertion presented (§9)", extension=AUTHZ),
    Code("AUTHORIZATION_INVALID", 403, False, 3, "Assertion signature or claims fail validation", extension=AUTHZ),
    Code("AUTHORIZATION_EXPIRED", 403, True, 3, "Assertion validity window has passed", extension=AUTHZ),
    Code("SESSION_UNKNOWN", 404, False, 8, "No such session"),
    Code("ROLE_CONFLICT", 409, False, 8, "Receiver is the designated initiator this cycle"),
    Code("SESSION_DUPLICATE_ID", 409, False, 8, "`session_id` already used"),
    Code("SESSION_DUPLICATE_CYCLE", 409, False, 8, "This pair and cycle already has a session"),
    Code("SESSION_STATE_INVALID", 409, False, 8,
         "Request out of sequence for the session, or its `cycle` or `sender` does not fit it"),
    Code("SCOPE_MISMATCH", 409, False, 8, "Mutual-jurisdiction digests disagree (§9.3)", extension=AUTHZ),
    Code("SESSION_EXPIRED", 410, False, 8, "Session existed and has expired"),
    Code("UNSUPPORTED_VERSION", 426, False, 4, "`wire_version` not supported"),
    Code("RATE_LIMITED", 429, True, 5, "Annex rate limit exceeded (`Retry-After` mandatory)"),
    Code("INTERNAL_ERROR", 500, True, None, "Receiver fault, unspecified"),
    Code("DECLARATION_UNAVAILABLE", 503, True, 10, "Receiver cannot serve a declaration *yet*"),
)

BY_NAME: Mapping[str, Code] = {c.name: c for c in TABLE}

#: The core profile's table — what a peer that activates no extension sends
#: and accepts. `test_openapi.py` holds Appendix D's enum to exactly this.
CORE_TABLE: tuple[Code, ...] = tuple(c for c in TABLE if c.extension is None)

#: Codes added by each extension profile, by profile name.
EXTENSION_CODES: Mapping[str, tuple[Code, ...]] = {
    AUTHZ: tuple(c for c in TABLE if c.extension == AUTHZ),
}

#: Stage 3 is reserved for the authorization extension: the core profile has no
#: conditions there. Under `authz-v1` this is its sub-order — temporal conditions
#: are evaluated **last**, so the retryable code wins whenever an assertion is
#: merely stale and the peer may already hold a newer one.
AUTHORIZATION_SUBORDER: tuple[str, ...] = (
    "AUTHORIZATION_MISSING",     # presence
    "AUTHORIZATION_INVALID",     # structure, header profile, root signature, binding, scope
    "AUTHORIZATION_EXPIRED",     # temporal — last
)

#: §7.6 — the sub-order inside stage 8: role, then session identity, then session
#: state, then scope. Both ties here are reachable: a replay of a `/psi/initiate`
#: that already returned 200 makes `SESSION_DUPLICATE_ID` and
#: `SESSION_DUPLICATE_CYCLE` true together, and a `/psi/complete` naming an unknown
#: session can also carry a disagreeing `scope_digest`.
STAGE8_SUBORDER: tuple[str, ...] = (
    "ROLE_CONFLICT",             # role
    "SESSION_DUPLICATE_ID",      # identity — the message's own id wins
    "SESSION_DUPLICATE_CYCLE",
    "SESSION_UNKNOWN",
    "SESSION_EXPIRED",
    "SESSION_STATE_INVALID",     # state
    "SCOPE_MISMATCH",            # scope — last
)

#: §7.6 — the sub-order inside stage 9. Size is a property of the array and is
#: decided before its contents are examined, which is both the specified order and
#: the cheaper one: it avoids validating a cap's worth of elements in a request
#: already known to be refused.
STAGE9_SUBORDER: tuple[str, ...] = (
    "DECLARATION_EMPTY",
    "DECLARATION_TOO_LARGE",
    "ELEMENT_INVALID",
)

#: Every stage that defines an explicit sub-order.
SUBORDERS: Mapping[int, tuple[str, ...]] = {
    3: AUTHORIZATION_SUBORDER,
    8: STAGE8_SUBORDER,
    9: STAGE9_SUBORDER,
}


class ProtocolError(Exception):
    """A refusal carrying a §7.6 code."""

    def __init__(self, code: str, message: str, detail: Mapping | None = None) -> None:
        if code not in BY_NAME:
            raise ValueError(f"{code!r} is not a §7.6 code")
        super().__init__(message)
        self.code = BY_NAME[code]
        self.message = message
        self.detail = dict(detail or {})

    def envelope(self) -> dict:
        return envelope(self.code.name, self.message, self.detail)


def envelope(code: str, message: str, detail: Mapping | None = None) -> dict:
    """§7.5 — the error body.

    `retryable` restates the §7.6 column for convenience; the table governs, and it
    is filled from the table here rather than by the caller so the two cannot drift.

    `api.ERROR_ENVELOPE`: the message MUST NOT restate the code. It exists to tell
    a human *which* cycle, field or condition — a message equal to its code carries
    zero information while conforming, so this refuses to build one.
    """
    entry = BY_NAME.get(code)
    if entry is None:
        raise ValueError(f"{code!r} is not a §7.6 code")
    normalised = message.strip().upper().replace(" ", "_")
    if normalised == code or not message.strip():
        raise ValueError(
            f"message must not restate the code [hatm.v1.api.ERROR_ENVELOPE]: "
            f"{message!r} carries no information a receiver does not already have"
        )
    body: dict = {"code": code, "message": message, "retryable": entry.retryable}
    if detail:
        body["detail"] = dict(detail)
    return {"error": body}


def first_failing(conditions: Iterable[str]) -> Code | None:
    """Which code wins when several conditions hold at once.

    `test.VECTORS` requires one vector per table row, but a row-per-code suite
    cannot reach the cases that decide interoperability: those are the ones where
    two conditions are true and the order picks between them. An expired assertion
    on an unparseable body is `MALFORMED_REQUEST`, not `AUTHORIZATION_EXPIRED`, and
    the two answers differ in retryability — so the disagreement is not cosmetic.

    `INTERNAL_ERROR` has no stage: it may arise at any point, so it never competes.

    Stages 3, 8 and 9 each carry an explicit sub-order, and **`TABLE` order is not a
    substitute for any of them.** An earlier revision fell back to declaration order
    for every stage but 3, on the stated reasoning that no other stage could hold two
    true conditions at once. That was false of the protocol it models: it matched
    stage 8 by coincidence and contradicted stage 9 outright, returning
    `ELEMENT_INVALID` for an over-cap array containing an invalid element where §7.6's
    own worked example says `DECLARATION_TOO_LARGE` — and disagreeing with the
    pipeline, which checks length before decoding anything. A model that disagrees
    with the thing it models is worse than no model, because the suite pins it.
    """
    unknown = [c for c in conditions if c not in BY_NAME]
    if unknown:
        raise ValueError(f"not §7.6 codes: {unknown}")
    staged = [BY_NAME[c] for c in conditions if BY_NAME[c].stage is not None]
    if not staged:
        return None
    best = min(c.stage for c in staged)
    in_stage = [c for c in staged if c.stage == best]
    suborder = SUBORDERS.get(best)
    if suborder is not None:
        order = {name: i for i, name in enumerate(suborder)}
        missing = [c.name for c in in_stage if c.name not in order]
        if missing:
            raise ValueError(
                f"stage {best} defines a sub-order that omits {missing}; the "
                f"sub-order and the stage assignment have drifted apart"
            )
        return min(in_stage, key=lambda c: order[c.name])
    # Stages without a sub-order hold at most one condition at a time.
    return min(in_stage, key=lambda c: TABLE.index(c))


def retryable(code: str) -> bool:
    """§7.6 — explicit per code, **never** derived from the HTTP status."""
    return BY_NAME[code].retryable
