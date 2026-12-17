"""§9.4 — the jurisdiction artifact, its pin, and the border rule.

This is the one shared artifact whose *contents* no wire field carries. Both
parties exchange a digest of it (§9.3) and nothing else, so everything about
whether they agree rests on the file being byte-identical and completely
validated at load time.

Three rules here exist because of failures that are otherwise silent:

`authz.MAPPING_PIN` — the digest is computed from the loaded bytes and used in
place of the annex string, everywhere. The annex records what a party *expects*;
the computed value is what it is actually filtering with. Only the second is
worth attesting to, and because it feeds `params_digest`, publishing it on
`/health` becomes a continuous attestation of the loaded bytes at no extra cost.

`authz.MAPPING_FORMAT` — totality and non-emptiness are checked on load, and a
lookup miss raises rather than resolving. A digest proves both parties hold the
*same* bytes; it never proves the bytes are complete. Two implementations
resolving a miss in opposite directions — one declaring, one pruning — filter
asymmetrically under identical digests, which is invisible on the wire.

`authz.BORDER_RULE` — stated as a total function with both halves. A looser
wording admits two faithful readings that disagree on precisely the border cells
the strict knob exists for, under identical `M`, identical bytes, identical
digests, green canaries and agreeing counts.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Iterable, Iterator

from .params import DIGEST_BYTES
from .scope import INTL, validate_codes

#: H3 resolution-3 cell count: `2 + 120 × 7³`. Verified against the library
#: rather than trusted, because a wrong constant would make totality vacuous.
H3_RES3_CELL_COUNT = 41_162

MAGIC = "hatm-jurisdiction-artifact/1"
SECTION = "--"
STRICT = "strict"

#: §4.2 — the reason code for an element the filter withheld. Element-scoped:
#: it never removes a craft from the declaration [hatm.v1.authz.FILTER].
OUT_OF_SCOPE_JURISDICTION = "OUT_OF_SCOPE_JURISDICTION"

_CELL_RE = re.compile(r"\A[0-9a-f]{15,16}\Z")


class ArtifactInvalid(Exception):
    """The artifact failed validation. A startup failure, never a degraded mode."""


class MappingIncomplete(Exception):
    """A cell was not found in the mapping.

    Raised rather than resolved. §9.4 is explicit that a miss MUST NOT be settled
    by declaring and MUST NOT be settled by pruning — the caller's obligation is
    to abort the cycle, record `UNKNOWN` (§11) and alert. Returning a bool here
    would let a caller pick a side, which is exactly the asymmetry the totality
    check exists to make impossible.
    """


@dataclass(frozen=True)
class JurisdictionArtifact:
    """A loaded, validated artifact. Immutable, as the published bytes are."""

    mapping: dict[str, frozenset[str]]
    strict: frozenset[str]
    digest: str
    resolution: int
    is_fragment: bool = False

    # -- the pin -------------------------------------------------------------

    def verify_pin(self, expected: str) -> None:
        """[hatm.v1.authz.MAPPING_PIN] — refuse to prepare unless the bytes match."""
        if self.digest != expected:
            raise ArtifactInvalid(
                f"loaded artifact digests to {self.digest!r} but Appendix B records "
                f"{expected!r}. The URI is a locator; this digest is the "
                f"authenticator. Refusing to prepare a declaration."
            )

    @property
    def codes(self) -> frozenset[str]:
        """Every code the artifact can require — the practical assigned set (§9.3)."""
        return frozenset().union(*self.mapping.values()) if self.mapping else frozenset()

    # -- the filter ----------------------------------------------------------

    def jurisdictions(self, cell: str) -> frozenset[str]:
        try:
            return self.mapping[cell]
        except KeyError:
            raise MappingIncomplete(
                f"cell {cell!r} is absent from the mapping. Abort the cycle, record "
                f"UNKNOWN and alert — do not declare it and do not prune it."
            ) from None

    def declarable(self, cell: str, mutual: Iterable[str]) -> bool:
        """[hatm.v1.authz.BORDER_RULE], as a total function.

        `C` is declarable **iff** `J(C) ∩ M ≠ ∅` **and** `J(C) ∩ S ⊆ M`.

        The first clause is the permissive default: any jurisdiction the cell
        touches being authorized is enough. The second is the strict knob, and it
        is evaluated whether or not the overriding jurisdiction is itself in `M` —
        that is the point of it. A state choosing strict is preventing disclosure
        of presence in its territory to a pair it has not authorized.

        Worked: `J(C) = {DE, FR, INTL}`, `S = {FR}`, `M = {DE, INTL}` → the first
        clause passes, the second does not, so `C` is not declarable.
        """
        j = self.jurisdictions(cell)
        m = frozenset(mutual)
        return bool(j & m) and (j & self.strict) <= m

    def partition(self, elements: Iterable[tuple[str, str]], mutual: Iterable[str],
                  ) -> tuple[list[str], list[tuple[str, str]]]:
        """Split `(cell, element_string)` pairs into kept and withheld.

        Returns `(kept, withheld)` where each withheld entry is
        `(element_string, OUT_OF_SCOPE_JURISDICTION)`.

        The filter operates on **elements, never on craft**: a craft whose
        occupancy volume spans declarable and non-declarable cells is declared in
        the declarable ones and is never dropped [hatm.v1.authz.FILTER]. This
        signature takes elements rather than craft so that the craft-dropping
        implementation is not expressible through it.
        """
        m = frozenset(mutual)
        kept: list[str] = []
        withheld: list[tuple[str, str]] = []
        for cell, element_string in elements:
            (kept.append(element_string) if self.declarable(cell, m)
             else withheld.append((element_string, OUT_OF_SCOPE_JURISDICTION)))
        return kept, withheld


def _sections(text: str) -> Iterator[list[str]]:
    current: list[str] = []
    for line in text.split("\n"):
        if line == SECTION:
            yield current
            current = []
        else:
            current.append(line)
    yield current


def load(data: bytes, *, expected_digest: str | None = None,
         allow_fragment: bool = False) -> JurisdictionArtifact:
    """Parse and fully validate an artifact from its published bytes.

    `allow_fragment=True` skips only the totality check, for §14.1's
    mapping-artifact *fragment* vector. **A deployment must never pass it**: the
    fragment is a conformance fixture, and an incomplete mapping in production is
    the asymmetric-filtering fault this loader exists to prevent.
    """
    digest = hashlib.sha256(data).digest()[:DIGEST_BYTES].hex()

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ArtifactInvalid(f"artifact is not valid UTF-8: {exc}") from None
    if not text.endswith("\n") or text.endswith("\n\n"):
        raise ArtifactInvalid("artifact must end with exactly one newline")
    text = text[:-1]

    parts = list(_sections(text))
    if len(parts) != 3:
        raise ArtifactInvalid(
            f"expected 3 sections separated by {SECTION!r} lines, got {len(parts)}"
        )
    head, records, overrides = parts

    # -- header ----------------------------------------------------------------
    if not head or head[0] != MAGIC:
        raise ArtifactInvalid(f"first line must be {MAGIC!r}")
    fields: dict[str, str] = {}
    for line in head[1:]:
        if line.count("=") != 1:
            raise ArtifactInvalid(f"malformed header line {line!r}")
        k, v = line.split("=")
        fields[k] = v
    for key in ("resolution", "records", "overrides"):
        if key not in fields:
            raise ArtifactInvalid(f"header is missing {key!r}")
    resolution, n_records, n_overrides = (
        int(fields["resolution"]), int(fields["records"]), int(fields["overrides"])
    )
    if resolution != 3:
        raise ArtifactInvalid(f"resolution must be 3, got {resolution}")

    # -- mapping records -------------------------------------------------------
    if len(records) != n_records:
        raise ArtifactInvalid(
            f"header states {n_records} records, section holds {len(records)}"
        )
    mapping: dict[str, frozenset[str]] = {}
    previous = ""
    for line in records:
        if line.count(",") != 1:
            raise ArtifactInvalid(f"malformed record {line!r}")
        cell, codes_field = line.split(",")
        if not _CELL_RE.match(cell):
            raise ArtifactInvalid(f"not a lowercase hex H3 index: {cell!r}")
        if cell <= previous:
            raise ArtifactInvalid(
                f"records must be sorted ascending as hex strings; {cell!r} follows "
                f"{previous!r}"
            )
        previous = cell
        codes = codes_field.split(";")
        if not codes_field:
            raise ArtifactInvalid(f"cell {cell!r} has an empty image")
        validate_codes(codes)
        if list(codes) != sorted(codes):
            raise ArtifactInvalid(f"codes for {cell!r} are not sorted: {codes_field!r}")
        mapping[cell] = frozenset(codes)

    # -- override records ------------------------------------------------------
    if len(overrides) != n_overrides:
        raise ArtifactInvalid(
            f"header states {n_overrides} overrides, section holds {len(overrides)}"
        )
    strict: set[str] = set()
    previous = ""
    for line in overrides:
        if line.count(",") != 1:
            raise ArtifactInvalid(f"malformed override {line!r}")
        code, rule = line.split(",")
        validate_codes([code])
        if code == INTL:
            raise ArtifactInvalid(f"{INTL} MUST NOT carry a border-rule override (§9.4)")
        if rule != STRICT:
            raise ArtifactInvalid(f"the only override in v1.0 is {STRICT!r}, got {rule!r}")
        if code <= previous:
            raise ArtifactInvalid(f"overrides must be sorted; {code!r} follows {previous!r}")
        previous = code
        strict.add(code)

    # -- totality --------------------------------------------------------------
    if not allow_fragment:
        if n_records != H3_RES3_CELL_COUNT:
            raise ArtifactInvalid(
                f"mapping must be total over the resolution-3 index space: expected "
                f"{H3_RES3_CELL_COUNT} records, got {n_records}"
            )
        _verify_totality(mapping)

    artifact = JurisdictionArtifact(
        mapping=mapping, strict=frozenset(strict), digest=digest,
        resolution=resolution, is_fragment=allow_fragment,
    )
    if expected_digest is not None:
        artifact.verify_pin(expected_digest)
    return artifact


def _verify_totality(mapping: dict[str, frozenset[str]]) -> None:
    """Compare against the index space generated independently, not against a count.

    A count check catches a truncated file; only a set comparison catches a file
    with the right number of the wrong cells.
    """
    import h3

    expected: set[str] = set()
    for res0 in h3.get_res0_cells():
        expected |= set(h3.cell_to_children(res0, 3))
    missing = expected - mapping.keys()
    extra = mapping.keys() - expected
    if missing or extra:
        raise ArtifactInvalid(
            f"mapping is not total: {len(missing)} cells missing, {len(extra)} not "
            f"in the resolution-3 index space"
        )
