"""The `authz-v1` extension profile, as one object a `Party` holds or does not.

The core protocol has no authorization step: §7.6 stage 3 is reserved, the
round-1 and round-2 messages carry no credential, and the detection guarantee
is unconditional. This profile is what a pair activates by recording
`profiles: authz-v1` in its Appendix B pair row (`api.EXTENSIONS`) — both
parties, or it is not active.

Holding the whole profile in one object rather than as five constructor
arguments is what makes "is the extension on?" a single `is not None` check in
`party.py`, with no partial state: a party either has an artifact, a registry,
an assertion and a jurisdiction list, or it runs the core profile. The one
silent failure the extension document names — a declaration filtered under one
`M` and sent under the digest of another (`authz.FILTER_BINDING`) — is prevented
by `scope.ScopeBinding`, which this module hands out and `party.py` carries with
the elements it was computed for.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .assertion import (
    Claims, PeerAssertions, Registry, validate,
)
from .jurisdiction import JurisdictionArtifact
from .scope import ScopeBinding, mutual_set, validate_codes

#: The extension annex's negotiated ceiling on an assertion's validity window,
#: well inside the profile's 30-day maximum. Two different numbers on purpose:
#: the maximum is what any conforming party must refuse beyond, the annex value
#: is what this deployment agreed.
ANNEX_ASSERTION_MAX_VALIDITY_S = 7 * 24 * 3600

PROFILE = "authz-v1"


@dataclass(frozen=True)
class AuthorizationProfile:
    """Everything the `authz-v1` profile needs, and nothing the core needs."""

    artifact: JurisdictionArtifact
    registry: Registry
    own_assertion: str
    own_jur: frozenset[str]
    assertion_max_validity_s: int = ANNEX_ASSERTION_MAX_VALIDITY_S
    #: `authz.PEER_RETAIN` — mutable state inside a frozen profile: the profile's
    #: configuration does not change, the assertions it has seen do.
    peers: PeerAssertions = field(default_factory=PeerAssertions)

    def __post_init__(self) -> None:
        validate_codes(sorted(self.own_jur))
        object.__setattr__(self, "own_jur", frozenset(self.own_jur))

    @property
    def mapping_version(self) -> str:
        """`authz.MAPPING_PIN` — the digest *computed* from the loaded bytes."""
        return self.artifact.digest

    # -- stage 3 -----------------------------------------------------------------

    def authorize(self, sender: str, assertion: str | None, now: int, *,
                  key_identity: str) -> Claims:
        """Evaluation stage 3, run by the HTTP adapter before stages 4–10.

        `key_identity` is the operator the *verified signing key* belongs to,
        which gives `authz.SUBJECT_BINDING` its second, independent leg.
        Recorded before any later stage can refuse (`authz.PEER_RETAIN`).
        """
        claims = validate(assertion, sender=sender, key_identity=key_identity,
                          registry=self.registry, now=now,
                          max_validity_s=self.assertion_max_validity_s)
        self.peers.record(sender, claims)
        return claims

    # -- the mutual set and the filter -------------------------------------------

    def mutual_set(self, peer: str, now: int) -> frozenset[str]:
        return mutual_set(self.own_jur, self.peers.jurisdictions(peer, now))

    def filter(self, elements: Iterable[tuple[str, str]], peer: str, now: int
               ) -> tuple[list[str], list[tuple[str, str]], ScopeBinding]:
        """`authz.FILTER` over `(cell, element)` pairs, returning the kept
        elements, the withheld ones with their reason, and the `ScopeBinding`
        the kept elements were filtered under — as one result, so a caller
        cannot send the elements under a digest computed for a different `M`."""
        m = self.mutual_set(peer, now)
        kept, withheld = self.artifact.partition(elements, m)
        return kept, withheld, ScopeBinding(mutual=m, mapping_version=self.mapping_version)
