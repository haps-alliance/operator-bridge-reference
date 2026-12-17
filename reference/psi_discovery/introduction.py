"""§8.1 [hatm.v1.auth.INTRODUCTION] — the second accepted source of a pin.

`auth.PINNING` allows exactly one: the bilateral annex, handed over directly. That
rule is right and it does not scale. At twenty operators a joiner must reach every
existing party out of band before it can exchange with any of them, and the
protocol's claim — that it works with a counterparty you have never met — stops
being true at the one step that precedes every exchange.

A **sponsored introduction** adds a second source without adding an authority. An
operator that a party already pins signs a two-line statement naming another
operator and one of its keys; a party that pins **two distinct such sponsors**
accepts the key. Nobody is trusted more than before: every signature is checked
against a key the accepting party pinned bilaterally, and no single sponsor can
introduce anyone. The index carries the signatures and endorses nothing — it is
still a locator, and a party that pins neither of the sponsors learns nothing from
it, which is the property the original rule was protecting.

Three things keep it from becoming an authority by accident:

- **The count is two, and the sponsors must be distinct operators.** One sponsor
  would make any pinned peer a registrar for the whole set; a repeated sponsor
  under two entries is one sponsor, so `INTRODUCERS_MIN` is a count of *parties*,
  never of signatures.
- **A pin obtained this way lives only as long as the introduction does.** There is
  no revocation list, because removing the introduction from the index is the
  revocation, and a party that re-reads the index sees the key stop being accepted.
- **An operator cannot introduce itself** — except along the one path where doing so
  proves something: `sponsor == X` signed with a key the accepting party *already*
  pins for X is a rotation, and it is accepted on its own because it is exactly the
  continuity `auth.ROTATION` describes, with the confirmation carried in the index
  rather than in an email.

The statement is signed with the same primitive as every message on the wire —
ECDSA P-256, low-`s`, 64-byte `r || s`, unpadded base64url — so an implementer
reuses §8's signer and verifier and there is no second encoding to get wrong.
"""
from __future__ import annotations

from collections.abc import Mapping as _Mapping, Sequence as _Sequence
from dataclasses import dataclass
from typing import Callable, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import signing
from .pairs import validate_operator_id
from .wire import unb64u

#: The statement's first line. Part of the signed bytes, so it domain-separates an
#: introduction from anything else that party's key ever signs — a §8 signature
#: base, an extension assertion — and a signature lifted from one cannot be
#: replayed as the other.
STATEMENT_PREFIX = "hatm-psi-v1.0 introduction"

#: How many **distinct** sponsors a party must already pin before it accepts a key
#: it learned from the index. Two, not one: one makes every pinned peer a registrar.
INTRODUCERS_MIN = 2

#: An RFC 7638 thumbprint is a SHA-256, and a §8 signature is `r || s`.
THUMBPRINT_BYTES = 32
SIGNATURE_BYTES = signing.SIGNATURE_BYTES

#: The injection hook the vector generator uses, mirroring `assertion.Signer`: a
#: function from the signing key and the statement bytes to a 64-byte `r || s`.
#: The default draws a random nonce (`auth.NONCE`); a generator injects RFC 6979
#: so its published fragments are byte-stable.
Signer = Callable[[ec.EllipticCurvePrivateKey, bytes], bytes]

#: `(sponsor, keyid) -> public key`, from the sponsor's JWKS the party already
#: holds. Returning `None` (or raising `LookupError`) refuses that introduction
#: with a stated reason rather than accepting it unverified.
KeyResolver = Callable[[str, str], "ec.EllipticCurvePublicKey | None"]


class IntroductionInvalid(Exception):
    """An introduction that establishes nothing, with the reason stated.

    Every refusal here is a *silent* failure elsewhere: a key not accepted is a
    pair that never exchanges, and "no overlap" and "we never spoke" look
    identical from the outside. So the reason is an explicit string naming the
    sponsor and the condition, never a bare False.
    """


@dataclass(frozen=True)
class AcceptedKey:
    """A key the §8.1 rule accepts, and who vouched for it.

    `introducers` is retained rather than discarded because the pin is only as
    durable as they are: when one of them leaves the index the key stops being
    accepted, and a party that recorded only the thumbprint cannot tell which of
    its pins that affects.
    """

    thumbprint: str
    introducers: tuple[str, ...]


# -- the signed statement ----------------------------------------------------

def _operator(operator_id: object, *, field: str = "operator_id") -> str:
    try:
        return validate_operator_id(operator_id)
    except ValueError as exc:
        raise IntroductionInvalid(f"{field}: {exc}") from None


def _id_set(value: object, field: str) -> frozenset[str]:
    """A set of identifiers, refusing a bare string.

    `frozenset("alpha")` is five single letters and no error. Passing one
    operator id where a collection is expected is an easy mistake and its
    consequence is a quorum computed against characters — refused loudly here
    rather than discovered as a pair that never forms.
    """
    if isinstance(value, (str, bytes)):
        raise IntroductionInvalid(
            f"{field} must be a collection of operator ids, not the single string "
            f"{value!r}")
    return frozenset(value)  # type: ignore[arg-type]


def validate_thumbprint(value: object, *, field: str = "thumbprint") -> str:
    """An RFC 7638 thumbprint, in the one spelling `auth.KEYID` emits.

    Refused rather than normalised, for the reason `flow.OPERATOR_ID` gives: the
    thumbprint is a line of the signed statement, so a party that accepted a
    padded or non-canonical spelling would verify a signature over bytes no other
    party produces.
    """
    try:
        unb64u(value, expect=THUMBPRINT_BYTES)
    except ValueError as exc:
        raise IntroductionInvalid(
            f"{field} {value!r} is not an RFC 7638 thumbprint "
            f"[hatm.v1.auth.KEYID]: {exc}") from None
    return value  # type: ignore[return-value]


def statement(operator_id: str, thumbprint: str) -> bytes:
    """The exact bytes an introduction signs.

        hatm-psi-v1.0 introduction
        operator_id=<introduced operator id>
        thumbprint=<RFC 7638 thumbprint, base64url unpadded>

    UTF-8, lines joined by a single `\\n`, **no trailing newline** — the same
    rendering rule as §3.2.1's digest input, so there is one convention in the
    protocol and not two. Both values are validated here rather than at the
    caller: a statement over an unvalidated identifier is a signature over bytes
    that cannot be reproduced.
    """
    return "\n".join((
        STATEMENT_PREFIX,
        f"operator_id={_operator(operator_id)}",
        f"thumbprint={validate_thumbprint(thumbprint)}",
    )).encode("utf-8")


def sign_introduction(private_key: ec.EllipticCurvePrivateKey, operator_id: str,
                      thumbprint: str, *, signer: Signer | None = None) -> str:
    """Sign the statement, encoded exactly as a §8 message signature is."""
    data = statement(operator_id, thumbprint)
    if signer is not None:
        raw = signing.normalise_low_s(signer(private_key, data))
    else:
        raw = signing.der_to_raw(private_key.sign(data, ec.ECDSA(hashes.SHA256())))
    return signing._b64u(raw)


def introduction_fragment(private_key: ec.EllipticCurvePrivateKey, operator_id: str,
                          thumbprint: str, *, sponsor: str,
                          signer: Signer | None = None) -> dict:
    """One `introductions[]` entry, ready to paste into the index.

    `keyid` is derived from the signing key here and never accepted as an
    argument: a fragment naming a key other than the one that signed it is
    refused by every verifier, and the only place that mistake can be prevented
    is the place that holds the key.
    """
    return {"sponsor": _operator(sponsor, field="sponsor"),
            "keyid": signing.jwk_thumbprint(private_key.public_key()),
            "sig": sign_introduction(private_key, operator_id, thumbprint,
                                     signer=signer)}


def verify_signature(statement_bytes: bytes, sig_b64u: object,
                     public_key: ec.EllipticCurvePublicKey) -> None:
    """Verify one introduction signature, or raise with the reason.

    Low-`s` is checked before the curve arithmetic so a high-`s` signature is
    refused as the profile violation it is, and not as a generic "does not
    verify" that sends an implementer looking at the statement bytes.
    """
    try:
        raw = unb64u(sig_b64u, expect=SIGNATURE_BYTES)
    except ValueError as exc:
        raise IntroductionInvalid(
            f"signature is not 86 characters of unpadded base64url over 64 bytes "
            f"r||s [hatm.v1.auth.SIGNING]: {exc}") from None
    if not signing.is_low_s(raw):
        raise IntroductionInvalid(
            "signature is not low-s: s is in the upper half of the group order, "
            "which most libraries emit about half the time unless normalised "
            "[hatm.v1.auth.LOW_S]")
    try:
        der = signing.raw_to_der(raw)
    except signing.SignatureInvalid as exc:
        raise IntroductionInvalid(f"signature is not the §8 encoding: {exc}") from None
    try:
        public_key.verify(der, statement_bytes, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise IntroductionInvalid(
            "signature does not verify over the introduction statement — the "
            "sponsor signed a different operator id, a different thumbprint, or "
            "signed with a different key") from None


def require_in_jwks(operator_id: str, thumbprint: str,
                    jwks_thumbprints: Iterable[str]) -> str:
    """`auth.PINNING`, unchanged: a fetched key MUST match the pin before first use.

    An introduction says *which* key to accept; it does not deliver one. This is
    the step that ties the accepted thumbprint back to a key the operator itself
    publishes, so an index entry naming a key that operator never had is a
    refusal at first use rather than a pair that fails to verify every message.
    """
    published = _id_set(jwks_thumbprints, "jwks_thumbprints")
    if thumbprint not in published:
        raise IntroductionInvalid(
            f"thumbprint {thumbprint} is not among the {len(published)} key(s) "
            f"{operator_id} publishes at its jwks_url; an introduction names a key, "
            f"it does not supply one [hatm.v1.auth.PINNING]")
    return thumbprint


# -- the acceptance rule -----------------------------------------------------

def _entry_fields(entry: object, index: int) -> tuple[str, str, object]:
    if not isinstance(entry, _Mapping):
        raise IntroductionInvalid(
            f"introduction {index} is {type(entry).__name__}, not an object with "
            f"sponsor, keyid and sig")
    missing = [k for k in ("sponsor", "keyid", "sig") if k not in entry]
    if missing:
        raise IntroductionInvalid(
            f"introduction {index} is missing {', '.join(missing)}")
    sponsor = _operator(entry["sponsor"], field=f"introduction {index} sponsor")
    keyid = validate_thumbprint(entry["keyid"], field=f"introduction {index} keyid")
    return sponsor, keyid, entry["sig"]


def _resolve(resolve_sponsor_key: KeyResolver, sponsor: str,
             keyid: str) -> ec.EllipticCurvePublicKey:
    try:
        key = resolve_sponsor_key(sponsor, keyid)
    except LookupError:
        key = None
    if key is None:
        raise IntroductionInvalid(
            f"sponsor {sponsor}: no public key for {keyid} — this party pins the "
            f"thumbprint but does not hold the key it names, so the signature "
            f"cannot be checked and MUST NOT be assumed good")
    return key


def accept_key(operator_id: str, key_entry: object, *,
               pinned: _Mapping,
               live: Iterable[str],
               resolve_sponsor_key: KeyResolver,
               jwks_thumbprints: Iterable[str] | None = None) -> AcceptedKey:
    """§8.1 — decide whether this party may pin `key_entry` for `operator_id`.

    `pinned` is this party's own pins (`operator_id -> thumbprints`), `live` the
    operator ids the index records as `live`, and `resolve_sponsor_key` supplies
    a sponsor's public key from the JWKS this party already holds for it. All
    three come from the caller: nothing in this module fetches anything, for the
    same reason `authz.OFFLINE_FETCH` forbids it — a pin that depends on a
    network call is a pin that disappears when the network does.

    Returns the accepted key with its introducers; raises `IntroductionInvalid`
    naming every introduction it discarded and why.
    """
    operator_id = _operator(operator_id)
    if not isinstance(key_entry, _Mapping):
        raise IntroductionInvalid(
            f"{operator_id}: a key entry must be an object with thumbprint and "
            f"introductions, got {type(key_entry).__name__}")
    thumbprint = validate_thumbprint(key_entry.get("thumbprint"))
    if jwks_thumbprints is not None:
        require_in_jwks(operator_id, thumbprint, jwks_thumbprints)

    live_set = _id_set(live, "live")
    pins = {op: _id_set(tps, f"pinned[{op!r}]") for op, tps in dict(pinned).items()}
    own_pins = pins.get(operator_id, frozenset())
    data = statement(operator_id, thumbprint)

    entries = key_entry.get("introductions", ())
    if isinstance(entries, (str, bytes)) or not isinstance(entries, _Sequence):
        raise IntroductionInvalid(
            f"{operator_id}: introductions must be an array, got "
            f"{type(entries).__name__}")

    valid: dict[str, str] = {}
    continuity: str | None = None
    reasons: list[str] = []
    for index, entry in enumerate(entries):
        try:
            sponsor, keyid, sig = _entry_fields(entry, index)
            if sponsor == operator_id:
                # Rotation by continuity. Deliberately **not** conditioned on the
                # operator's own index status: the pin already exists, the key
                # that signs is one this party chose bilaterally, and an operator
                # that is `qualified` and not yet `live` must still be able to
                # rotate a key without its first pair having to be re-established
                # by hand.
                if not own_pins:
                    raise IntroductionInvalid(
                        f"sponsor {sponsor} is the operator being introduced and "
                        f"this party pins no key of {operator_id}, so there is no "
                        f"continuity to rotate from; an operator cannot introduce "
                        f"itself into a set that has never seen it")
                if keyid not in own_pins:
                    raise IntroductionInvalid(
                        f"sponsor {sponsor} signed with {keyid}, which is not a key "
                        f"this party pins for {operator_id}; a rotation is signed by "
                        f"the key being replaced [hatm.v1.auth.ROTATION]")
            else:
                if sponsor not in live_set:
                    raise IntroductionInvalid(f"sponsor {sponsor} is not live")
                if keyid not in pins.get(sponsor, frozenset()):
                    raise IntroductionInvalid(
                        f"sponsor {sponsor}'s key {keyid} is not pinned by this "
                        f"party; an introduction is only worth what the pin under "
                        f"it is worth")
            verify_signature(data, sig, _resolve(resolve_sponsor_key, sponsor, keyid))
        except IntroductionInvalid as exc:
            reasons.append(str(exc))
            continue
        if sponsor == operator_id:
            continuity = keyid
        elif sponsor in valid:
            reasons.append(
                f"sponsor {sponsor} appears more than once; sponsors must be "
                f"distinct operators, so the repeat is not a second introducer")
        else:
            valid[sponsor] = keyid

    if len(valid) >= INTRODUCERS_MIN:
        # The quorum is reported in preference to a rotation that also holds:
        # two independent sponsors is the stronger evidence, and naming them is
        # what makes the pin's dependency visible.
        return AcceptedKey(thumbprint, tuple(sorted(valid)))
    if continuity is not None:
        return AcceptedKey(thumbprint, (operator_id,))

    n = len(valid)
    detail = "; ".join(reasons) if reasons else "the entry carries no introductions"
    raise IntroductionInvalid(
        f"{operator_id} key {thumbprint} is not accepted: only {n} valid "
        f"introduction{'' if n == 1 else 's'}, {INTRODUCERS_MIN} required "
        f"[hatm.v1.auth.INTRODUCTION] ({detail})")
