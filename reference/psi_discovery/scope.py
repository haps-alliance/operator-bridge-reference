"""§9.3 — the mutual jurisdiction set, its encoding, and the scope digest.

This digest is the earliest check in the protocol. `api.EVAL_ORDER` places
`SCOPE_MISMATCH` (409) before any element is processed, so a pair whose
jurisdiction view differs is refused with nothing decrypted and nothing compared.
That ordering is deliberate: asymmetric filtering is a silent-empty-intersection
fault, and this digest is what makes it loud.

Two rules here are load-bearing beyond their size.

`authz.SET_ENCODING` pins the rendering completely — uppercase, sorted, comma
joined, no spaces, no trailing separator — because "canonical" without a procedure
was the defect class the counterparty review found across this document, and this
is the last place it could have hidden.

`authz.FILTER_BINDING` is the keystone. The digest a party sends must cover
*exactly* the `M` its transmitted elements were filtered against — not the `M` it
can compute at send time. `ScopeBinding` below exists so a prepared declaration
carries that pair as one object rather than as two values a caller must remember
to keep together; the failure it prevents is the only silent one in §9.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from .params import digest16

#: §9.3 — the high seas as a jurisdiction, in every mutual set unconditionally.
#: Not a default and not "otherwise": a cell over open ocean maps to {INTL}, and a
#: cell touching both territory and high seas maps to both.
INTL = "INTL"

#: §9.4 [hatm.v1.authz.CODE_ALPHABET] — an assigned ISO 3166-1 alpha-2 code, or INTL.
_CODE_RE = re.compile(r"\A(?:[A-Z]{2}|INTL)\Z")

#: §9.3 — byte concatenation of the UTF-8 encodings, separated by a literal pipe.
_DIGEST_SEP = b"|"


def validate_codes(codes: Iterable[str], *, assigned: frozenset[str] | None = None) -> None:
    """Refuse anything outside the alphabet [hatm.v1.authz.CODE_ALPHABET].

    Shape is always checked: uppercase, two letters or the literal INTL. **Whether
    a two-letter code is actually *assigned* can only be checked against a list**,
    and this module deliberately does not carry one written from memory — a wrong
    entry would be exactly the silent defect this protocol is built to avoid.
    Pass `assigned` to enable the stronger check; the practical source for a
    deployment is the code set of its own jurisdiction artifact (§9.4), which by
    construction contains every code any cell can require.

    An unassigned code is not a harmless typo. A cell whose only code is one no
    authority will ever issue is undeclarable by *every* party — symmetric, so
    both sides agree perfectly, both digests match, and neither canary is
    affected. It is a permanent hole in the sky that nothing on the wire can see.
    """
    seen: set[str] = set()
    for code in codes:
        if not isinstance(code, str) or not _CODE_RE.match(code):
            raise ValueError(
                f"{code!r} is not an uppercase ISO 3166-1 alpha-2 code or {INTL!r} "
                f"[hatm.v1.authz.CODE_ALPHABET]"
            )
        if code in seen:
            raise ValueError(f"duplicate jurisdiction code {code!r}")
        seen.add(code)
        if assigned is not None and code != INTL and code not in assigned:
            raise ValueError(
                f"{code!r} is well-formed but not an assigned code in this "
                f"deployment's artifact — cells carrying it are undeclarable by "
                f"every party, silently"
            )


def mutual_set(jur_a: Iterable[str], jur_b: Iterable[str],
               *, assigned: frozenset[str] | None = None) -> frozenset[str]:
    """§9.3 — `M = jur(A) ∩ jur(B)`, always including `INTL`.

    "Always including INTL" is unambiguous however it is read: adding INTL to both
    operands before intersecting and adding it to the result afterwards give the
    same set, since `(A ∪ {I}) ∩ (B ∪ {I}) == (A ∩ B) ∪ {I}`. The equivalence is
    asserted in the tests rather than assumed, because the phrasing invites the
    question and two implementations should not have to discover the answer
    against each other.
    """
    a, b = list(jur_a), list(jur_b)
    validate_codes(a, assigned=assigned)
    validate_codes(b, assigned=assigned)
    return frozenset(set(a) & set(b)) | {INTL}


def set_encoding(mutual: Iterable[str]) -> str:
    """§9.3 [hatm.v1.authz.SET_ENCODING] — the one permitted rendering of `M`.

    Uppercased, sorted lexicographically by Unicode code point, joined with a
    single comma, no spaces and no trailing separator: `DE,FR,INTL,US`.

    Under `authz.CODE_ALPHABET` the uppercase step is a no-op, which is the
    intended state — it is kept because the requirement says so, not because any
    conforming input needs it. Note that sorting by code point puts `INTL` between
    `IN` and `IQ`, which is correct and looks wrong; do not "fix" it.
    """
    codes = list(mutual)
    validate_codes(codes)
    return ",".join(sorted(c.upper() for c in codes))


def scope_digest(mutual: Iterable[str], mapping_version: str) -> str:
    """§9.3 [hatm.v1.authz.DIGEST].

    `hex( SHA-256(encoded_M || "|" || mapping_version)[0..8] )`

    `mapping_version` MUST be the value **computed** from the loaded artifact's
    bytes under `authz.MAPPING_PIN`, never the string copied from the annex. The
    annex string is what a party *expects*; the computed value is what it is
    actually filtering with, and only the second is worth attesting to.
    """
    if not isinstance(mapping_version, str) or not re.match(r"\A[0-9a-f]{16}\Z", mapping_version):
        raise ValueError(
            f"mapping_version must be 16 lowercase hex characters computed from the "
            f"artifact's bytes [hatm.v1.authz.MAPPING_PIN], got {mapping_version!r}"
        )
    payload = set_encoding(mutual).encode("utf-8") + _DIGEST_SEP + mapping_version.encode("utf-8")
    return digest16(payload)


@dataclass(frozen=True)
class ScopeBinding:
    """§9.3 [hatm.v1.authz.FILTER_BINDING] — what a prepared declaration must record.

    A declaration is filtered before the cycle boundary (`flow.PREPARE`) while `M`
    is derived from assertions exchanged *during* it. The natural implementation —
    reuse the expensive prepared array, recompute the cheap digest at request time
    — ships elements filtered under one `M` beneath a digest attesting another.
    Both parties compute the newer `M`, so the digests agree and `SCOPE_MISMATCH`
    never fires; the canaries are filter-exempt and match; the counts agree; both
    records close `OK` with a short or empty intersection.

    Holding the two values together is the cheapest defence: a caller cannot send
    the digest without the `M` it belongs to, because they are one object.
    """

    mutual: frozenset[str]
    mapping_version: str

    def digest(self) -> str:
        return scope_digest(self.mutual, self.mapping_version)

    def still_current(self, mutual: Iterable[str], mapping_version: str) -> bool:
        """Whether a prepared declaration may still be sent as-is."""
        return (frozenset(mutual) == self.mutual
                and mapping_version == self.mapping_version)
