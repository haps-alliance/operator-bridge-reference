"""§6.8 — the canary: the only check for a wrong *empty* result.

Every other safeguard catches a failure. None catches a structurally valid
exchange that returns zero matches for the wrong reason — two parties whose
parameters or encodings diverge produce agreeing counts and two clean audit
records. Matching correctness can only be proven by matching something whose
answer is known in advance, which is what this is.

One derived element, `k:<pair_id>:<cycle>`, declared by both parties of a pair
every cycle and hashed under the same domain-separation tag as everything else.
It exercises the tag, the hash-to-group, blinding, commutativity, order
preservation, serialisation and transport. It cannot see a collapsed fleet
ingest (`size.INGEST_ATTESTED` is the sender-side answer to that) or a
divergence in how a *position* becomes a cell and band — those are what the
spatial vectors of §13.1 are for.
"""
from __future__ import annotations

from typing import Iterable, Sequence

from .element import CANARY_RE, KIND_CANARY
from .pairs import validate_operator_id


class CanaryFailed(Exception):
    """§10 — `CANARY_FAILED`.

    Every "no overlap" in the exchange is untrustworthy, and the party MUST alert.
    Raised rather than returned because a boolean invites being ignored, and a
    canary miss that nobody acts on is worse than no canary: it is a green light
    with no bulb behind it.
    """


def canary_string(pair_id: str, cycle: int) -> str:
    """[hatm.v1.canary.CELL] — `k:<pair_id>:<cycle>`, the request's cycle."""
    a, sep, b = pair_id.partition("~")
    if not sep or validate_operator_id(a) >= validate_operator_id(b):
        raise ValueError(f"not a pair id: {pair_id!r}")
    if isinstance(cycle, bool) or not isinstance(cycle, int) or cycle < 0:
        raise ValueError(f"cycle must be a non-negative int, got {cycle!r}")
    out = f"{KIND_CANARY}:{pair_id}:{cycle}"
    assert CANARY_RE.match(out)
    return out


def append_after_filter(declaration: Sequence[str], canary: str) -> list[str]:
    """[hatm.v1.canary.FAIL_CLOSED] — appended after cap-checking and after any
    extension's filter, before shuffling.

    The ordering is the whole point: inserting the canary before a filter lets
    a configuration prune it — a permanent `CANARY_FAILED` on a pair whose
    crypto layer is correct. Shuffling happens after this returns, so the canary
    is not identifiable by position.
    """
    return [*declaration, canary]


def verify(intersection: Iterable[str], canary: str) -> None:
    """[hatm.v1.canary.VERIFY] — the canary MUST appear in the intersection."""
    if canary not in frozenset(intersection):
        raise CanaryFailed(
            f"canary {canary!r} is absent from the intersection. Every 'no overlap' "
            f"in this exchange is untrustworthy; record CANARY_FAILED (§10) and alert."
        )


def strip(matches: Iterable[str], canary: str) -> list[str]:
    """[hatm.v1.canary.NOT_A_MATCH] — the canary never reaches a report or a record.

    Called only after `verify`. The order is the mechanism: stripping first
    removes the one thing `verify` looks for, so a healthy exchange would then
    read as `CANARY_FAILED`; skipping `verify` makes the alarm dead code.
    """
    return [m for m in matches if m != canary]
