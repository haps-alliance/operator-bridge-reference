"""Authorization extension (`authz-v1`) — assertions: the sovereignty hook's credential.

Not part of the core profile. A state controls participation without operating
anything: it signs, and it revokes by declining to sign again. There is no
authorization server, no runtime dependency and no third party watching the
exchange — `authz.OFFLINE_FETCH` forbids fetching an assertion while handling a
request, so the authority's availability may gate *renewal* and never an
*exchange*.

The validation order below is not incidental. The extension fixes the sub-order
inside the 403 bucket and puts **temporal conditions last**, so that when an
assertion is merely stale the retryable code wins and the peer — which may already
hold a newer one — is told to come back rather than turned away for good.

`authz.SUBJECT_BINDING` is the security-critical rule here and it is easy to miss.
Without it, an operator whose own authorization has lapsed can present a *peer's*
still-valid assertion — which the extension hands it in every response it has
ever received — signed with its own correctly pinned key. Every check passes, `M`
is computed from the wrong operator's jurisdictions, and the profile is bypassed
with no error code, no log line and no audit anomaly.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Callable, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import signing
from .scope import INTL, validate_codes

#: matched as an exact string, never as list membership.
SCOPE = "hatm-psi-exchange"

#: `authz.ASSERTION_PROFILE` — the same primitive as §8's `ecdsa-p256-sha256`
#: under its JOSE name (RFC 7518 §3.4). JWS ES256 already fixes the signature as
#: `R || S`, 64 bytes; this profile additionally requires low-`s`, as §8 does.
ALG = signing.JWS_ALG
TYP = "JWT"

#: the same ±60 s allowance §7.1 and §8 grant `timestamp` and `created`.
CLOCK_ALLOWANCE_S = 60

#: the annex value MUST NOT exceed this.
MAX_ASSERTION_VALIDITY_S = 30 * 24 * 3600


class AuthorizationMissing(Exception):
    """`AUTHORIZATION_MISSING` (403, not retryable)."""


class AuthorizationInvalid(Exception):
    """`AUTHORIZATION_INVALID` (403, not retryable)."""


class AuthorizationExpired(Exception):
    """`AUTHORIZATION_EXPIRED` (403, **retryable**).

    Retryable because the peer may hold a newer assertion. Temporal checks run
    last inside the 403 bucket precisely so this code wins over
    `AUTHORIZATION_INVALID` whenever an assertion is merely stale.
    """


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass(frozen=True)
class AuthorityRoot:
    """One row of the extension annex's authority registry."""

    iss: str
    kid: str
    public_key: ec.EllipticCurvePublicKey
    in_overlap: bool = False


@dataclass(frozen=True)
class Registry:
    """The recorded authority roots [hatm.v1.authz.ROOT_OVERLAP].

    A receiver accepts an assertion signed by any root recorded as current **or in
    overlap**. Without the overlap a root rotation is a full validity window of
    `AUTHORIZATION_INVALID` — 403, non-retryable, so peers do not even retry —
    across every pair at once, and long enough to trip `SUSPENDED`.
    """

    roots: tuple[AuthorityRoot, ...]

    def select(self, kid: str) -> AuthorityRoot:
        """`kid` selects the root, **not** `iss` [hatm.v1.authz.ASSERTION_PROFILE]."""
        for root in self.roots:
            if root.kid == kid:
                return root
        raise AuthorizationInvalid(f"no recorded authority root with kid {kid!r}")

    @property
    def issuers(self) -> frozenset[str]:
        return frozenset(r.iss for r in self.roots)


@dataclass(frozen=True)
class Claims:
    iss: str
    sub: str
    jur: frozenset[str]
    scope: str
    nbf: int
    exp: int


def _json(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


#: A function from the JWS signing input to a 64-byte low-s `R || S` signature.
#: The default signs with `cryptography` (random nonce, which satisfies core
#: `auth.NONCE`); the vector generator injects an RFC 6979 signer so its
#: published assertions are byte-stable.
Signer = Callable[[bytes], bytes]


def sign_segments(private_key: ec.EllipticCurvePrivateKey, segments: str,
                  signer: Signer | None = None) -> str:
    """ES256 over the signing input, low-`s`, as the JWS's third segment."""
    data = segments.encode("ascii")
    if signer is not None:
        raw = signing.normalise_low_s(signer(data))
    else:
        raw = signing.der_to_raw(private_key.sign(data, ec.ECDSA(hashes.SHA256())))
    return _b64url(raw)


def issue(private_key: ec.EllipticCurvePrivateKey, *, iss: str, kid: str, sub: str,
          jur: Iterable[str], nbf: int, exp: int, signer: Signer | None = None) -> str:
    """Mint a compact JWS. This is the whole of an authority's signing step.

    The authority is "a keypair, a signing script and a static file"; this
    function is the script. Issuance is running it, publication is uploading
    the result, and revocation is ceasing to do either.
    """
    codes = sorted(set(jur))
    validate_codes(codes)
    if exp <= nbf:
        raise ValueError("exp must be after nbf")
    header = {"typ": TYP, "alg": ALG, "kid": kid}
    payload = {"iss": iss, "sub": sub, "jur": codes, "scope": SCOPE,
               "nbf": nbf, "exp": exp}
    segments = f"{_b64url(_json(header))}.{_b64url(_json(payload))}"
    return f"{segments}.{sign_segments(private_key, segments, signer)}"


def validate(compact: str | None, *, sender: str, key_identity: str,
             registry: Registry, now: int,
             max_validity_s: int = MAX_ASSERTION_VALIDITY_S) -> Claims:
    """Validate a presented assertion in the extension's stage-3 sub-order.

    presence → JWS structure, header profile and root signature → `iss`/`sub`
    binding → `scope` → temporal `nbf`/`exp`.

    `key_identity` is the operator bound to the `keyid` that signed the *message*
    (§8.1). `authz.SUBJECT_BINDING` requires `sub` to equal both it and `sender`;
    checking only one leaves the presented-peer-assertion path open.
    """
    # 1. presence
    if not compact:
        raise AuthorizationMissing("no authorization assertion presented")

    # 2. structure, header profile, root signature
    parts = compact.split(".")
    if len(parts) != 3:
        raise AuthorizationInvalid("assertion is not a three-segment compact JWS")
    try:
        header = json.loads(_unb64url(parts[0]))
        payload = json.loads(_unb64url(parts[1]))
        signature = _unb64url(parts[2])
    except Exception:
        raise AuthorizationInvalid("assertion segments are not valid base64url JSON") from None

    if header.get("typ") != TYP:
        raise AuthorizationInvalid(f"typ must be {TYP!r}, got {header.get('typ')!r}")
    if header.get("alg") != ALG:
        raise AuthorizationInvalid(
            f"alg must be {ALG!r} (JOSE's name for §8's {signing.ALG!r}), got "
            f"{header.get('alg')!r}"
        )
    if "crit" in header:
        raise AuthorizationInvalid("crit MUST NOT be present")
    if "kid" not in header:
        raise AuthorizationInvalid("kid is REQUIRED and selects the authority root")

    root = registry.select(header["kid"])
    try:
        der = signing.raw_to_der(signature)          # 64 bytes, low-s, or refused
        root.public_key.verify(der, f"{parts[0]}.{parts[1]}".encode("ascii"),
                               ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, signing.SignatureInvalid) as exc:
        raise AuthorizationInvalid(
            f"assertion does not verify against the root selected by kid "
            f"{header['kid']!r} — never against whichever recorded root happens to "
            f"fit ({exc})"
        ) from None

    # 3. iss / sub binding
    for claim in ("iss", "sub", "jur", "scope", "nbf", "exp"):
        if claim not in payload:
            raise AuthorizationInvalid(f"assertion is missing the {claim!r} claim")
    if payload["iss"] != root.iss:
        raise AuthorizationInvalid(
            f"iss {payload['iss']!r} does not name the authority whose root signed it"
        )
    if payload["sub"] != sender:
        raise AuthorizationInvalid(
            f"sub {payload['sub']!r} is not the message sender {sender!r} "
            f"[hatm.v1.authz.SUBJECT_BINDING]"
        )
    if payload["sub"] != key_identity:
        raise AuthorizationInvalid(
            f"sub {payload['sub']!r} is not the operator bound to the signing key "
            f"({key_identity!r}) — this is the path a lapsed operator takes when it "
            f"presents a peer's still-valid assertion [hatm.v1.authz.SUBJECT_BINDING]"
        )

    if not isinstance(payload["jur"], list):
        raise AuthorizationInvalid(
            "jur MUST be a JSON array of strings, never a delimited string — a "
            "space-joined value yields two codes on one implementation and one "
            "unusable code on another"
        )
    validate_codes(payload["jur"])

    # 4. scope
    if payload["scope"] != SCOPE:
        raise AuthorizationInvalid(
            f"scope must be exactly {SCOPE!r}, matched as a string and not as list "
            f"membership; got {payload['scope']!r}"
        )

    # 5. temporal — last, so the retryable code wins for a merely stale assertion
    nbf, exp = int(payload["nbf"]), int(payload["exp"])
    if exp - nbf > max_validity_s:
        raise AuthorizationInvalid(
            f"validity window {exp - nbf}s exceeds the annex maximum {max_validity_s}s"
        )
    if now + CLOCK_ALLOWANCE_S < nbf:
        raise AuthorizationExpired(
            f"assertion is not yet valid (nbf={nbf}, now={now}); retryable, because "
            f"waiting is guaranteed to resolve it"
        )
    if now - CLOCK_ALLOWANCE_S >= exp:
        raise AuthorizationExpired(
            f"assertion expired at {exp} (now={now}); the peer may hold a newer one"
        )

    return Claims(iss=payload["iss"], sub=payload["sub"],
                  jur=frozenset(payload["jur"]), scope=payload["scope"],
                  nbf=nbf, exp=exp)


class PeerAssertions:
    """[hatm.v1.authz.PEER_RETAIN] — the peer assertions a party holds.

    Retention is not a cache, it is a correctness requirement. The round-1
    message carries the sender's assertion, the scope digest and the filtered
    elements *together*, while `M` needs **both** parties' assertions — and the
    peer's arrives only in round 2. Roles alternate every cycle, so every party
    is the initiator every other cycle and depends on having kept the peer's.

    `record()` is called even for a request the party then refuses: the
    evaluation order validates the assertion at the 403 stage *before* the 409
    that carries `SCOPE_MISMATCH`, so a refusing party has already validated it.
    """

    def __init__(self) -> None:
        self._held: dict[str, Claims] = {}

    def record(self, peer: str, claims: Claims) -> None:
        """Supersede by **issuance**, not by expiry.

        An authority narrows an operator's scope by issuing a *replacement*; under
        an expiry comparison that replacement always loses to the assertion it was
        issued to supersede. Ties go to the newly presented assertion.
        """
        held = self._held.get(peer)
        if held is None or claims.nbf >= held.nbf:
            self._held[peer] = claims

    def jurisdictions(self, peer: str, now: int) -> frozenset[str]:
        """The peer's `jur`, or raise. Never computed from an expired assertion."""
        claims = self._held.get(peer)
        if claims is None:
            raise AuthorizationMissing(
                f"no retained assertion for {peer!r}: M cannot be computed, so this "
                f"party MUST NOT initiate. Fetch it from the peer's assertion_url "
                f"out of band [hatm.v1.authz.PUBLISH]."
            )
        if now - CLOCK_ALLOWANCE_S >= claims.exp:
            raise AuthorizationExpired(
                f"retained assertion for {peer!r} expired at {claims.exp}"
            )
        return claims.jur
