"""§6.1–§6.3 — intervals, pairs, roles and the send offset.

Everything here is derivable from the clock and the annex alone
[hatm.v1.flow.INITIATOR]. Nothing depends on a runtime quantity, which is what
lets both parties agree on who initiates without exchanging anything.

The cycle is a **scheduling and deduplication index** (§6.1): it decides roles,
bounds sessions, keys the audit record and names the canary. It is in no hash of
a declared element and in no key, which is why its length can be a per-pair
annex value rather than a shared parameter.
"""
from __future__ import annotations

import hashlib
import re

#: §6.1 — the exchange interval is a per-pair Appendix B row. 300 s unless
#: agreed otherwise, and never less: `send_offset_s` reaches 60 + 119 s.
DEFAULT_INTERVAL_S = 300
MIN_INTERVAL_S = 300

#: §6.3 [hatm.v1.flow.CALL_OFFSET] — the floor, for clock skew, and the spread,
#: for load. See `send_offset_s`.
CALL_OFFSET_FLOOR_S = 60
CALL_OFFSET_SPREAD_S = 120

#: §6.3 — the literal prefix is part of the formula. It domain-separates this
#: derivation from anything else that might hash the same pair and cycle.
OFFSET_PREFIX = "hatm-offset-v1:"

#: §6.2 [hatm.v1.flow.OPERATOR_ID].
OPERATOR_ID_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{1,30}[a-z0-9])\Z")


def validate_operator_id(operator_id: object) -> str:
    """Refuse rather than normalise: the identifier is a hash input in the
    canary and the send offset, so two parties disagreeing about case or an
    underscore derive different values from the same registry row."""
    if not isinstance(operator_id, str) or not OPERATOR_ID_RE.match(operator_id):
        raise ValueError(
            f"{operator_id!r} is not an operator identifier "
            f"[hatm.v1.flow.OPERATOR_ID]: lowercase ASCII letters, digits and "
            f"hyphens, 3 to 32 characters, not starting or ending with a hyphen"
        )
    return operator_id


def validate_interval(interval_s: object) -> int:
    if isinstance(interval_s, bool) or not isinstance(interval_s, int):
        raise ValueError(f"interval_s must be an int, got {interval_s!r}")
    if interval_s < MIN_INTERVAL_S:
        raise ValueError(
            f"interval_s must be at least {MIN_INTERVAL_S} s so the §6.3 send "
            f"offset fits inside it, got {interval_s}"
        )
    return interval_s


def pair_id(a: str, b: str) -> str:
    """§6.2 — the two operator identifiers sorted by code point, joined by `~`."""
    validate_operator_id(a)
    validate_operator_id(b)
    if a == b:
        raise ValueError(f"a pair needs two distinct operators, got {a!r} twice")
    x, y = sorted((a, b))
    return f"{x}~{y}"


def cycle_of(unix_time: float, interval_s: int = DEFAULT_INTERVAL_S) -> int:
    """§6.1 — `cycle = floor(unix_time / interval_s)`."""
    return int(unix_time // validate_interval(interval_s))


def cycle_start(cycle: int, interval_s: int = DEFAULT_INTERVAL_S) -> int:
    return cycle * validate_interval(interval_s)


def designated_initiator(a: str, b: str, cycle: int) -> str:
    """§6.2 [hatm.v1.flow.INITIATOR] — X first lexicographically initiates on even cycles.

    A `/psi/initiate` arriving for a cycle where the *receiver* is the
    designated initiator is refused `ROLE_CONFLICT`. Because the rule is total
    and derivable, the stored cycle partitions sessions by role exactly, with no
    persisted role field to drift.
    """
    x, y = sorted((validate_operator_id(a), validate_operator_id(b)))
    return x if cycle % 2 == 0 else y


def send_offset_s(pair: str, cycle: int) -> int:
    """§6.3 [hatm.v1.flow.CALL_OFFSET] — when this pair's initiator may send.

    `60 s + (SHA-256("hatm-offset-v1:" || pair_id || ":" || cycle)[0..4] mod 120)`

    The floor is for clock skew: `api.CYCLE_WINDOW` accepts the receiver's
    current or immediately *preceding* cycle and never its next, so a request
    sent at the boundary by a slightly fast clock is refused `CYCLE_INVALID`.
    The spread is for load: without it every initiator in a deployment fires at
    one instant. Binding `cycle` as well as `pair_id` means two pairs colliding
    this cycle do not collide next. Deterministic rather than jittered, so the
    schedule has a stated worst case and can be tested.
    """
    material = f"{OFFSET_PREFIX}{pair}:{cycle}".encode("utf-8")
    n = int.from_bytes(hashlib.sha256(material).digest()[:4], "big")
    return CALL_OFFSET_FLOOR_S + (n % CALL_OFFSET_SPREAD_S)
