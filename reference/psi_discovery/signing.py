"""§8 — RFC 9421 HTTP message signatures, one fixed profile, ECDSA P-256.

RFC 9421 is deliberately general; this profile is deliberately not, because
generality is where two implementations diverge and there is nothing here worth
negotiating. The spec promises "roughly a hundred and fifty lines against the
fixed profile, so no party need adopt or version-match an RFC 9421 library" —
this is that.

Three rules are ours rather than the RFC's, and each exists to delete a failure
mode whose symptom is a blanket `SIGNATURE_INVALID` with nothing in the message
to explain it:

`auth.AUTHORITY_FROM_ANNEX` takes `@authority` from the annex row of the operator
the request is **addressed to**, never from the `Host` header or request line.
Both parties may run behind load balancers that rewrite host and scheme.

`auth.LOW_S` fixes the signature encoding to 64 bytes `r || s` with `s` in the
lower half of the group order. Most libraries emit DER and a high `s` about half
the time unless told otherwise, so an omission fails against this reference on
the first message rather than intermittently in production.

`auth.KEYID` makes `keyid` the RFC 7638 thumbprint of the key, so the value on
the wire is the value in the annex and nothing needs a lookup table.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature,
)

LABEL = "hatm"
ALG = "ecdsa-p256-sha256"
JWS_ALG = "ES256"           # the same primitive under its JOSE name (RFC 7518 §3.4)

#: §8 — the P-256 group order and the low-`s` bound [hatm.v1.auth.LOW_S].
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
HALF_ORDER = (P256_ORDER - 1) // 2
COORD_BYTES = 32
SIGNATURE_BYTES = 2 * COORD_BYTES

#: §8 — requests and responses cover different component lists. A response
#: signature cannot repeat the request's components bare: `;req` is what refers
#: them to the related request, and `@status` is the response's own component.
REQUEST_COMPONENTS = ("@method", "@authority", "@path", "content-digest")
RESPONSE_COMPONENTS = ("@status", "@method;req", "@authority;req", "@path;req",
                       "content-digest")

#: §8 `auth.VERIFY` — `created` MUST be within this window. It is a property of
#: the signature, checked in the 401 step, and a violation is SIGNATURE_INVALID
#: rather than TIMESTAMP_INVALID, which is a body field checked after parsing.
CREATED_WINDOW_S = 60

_SIG_INPUT_RE = re.compile(
    r'\A' + LABEL + r'=\((?P<components>[^)]*)\)'
    r'(?P<params>(?:;[a-z]+=(?:"[^"]*"|\d+))*)\Z'
)


class SignatureInvalid(Exception):
    """§7.6 — `SIGNATURE_INVALID` (401)."""


class KeyUnknown(Exception):
    """§7.6 — `KEY_UNKNOWN` (401): the `keyid` is not among the peer's pinned keys."""


# -- keys ---------------------------------------------------------------------

def generate_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def private_key_from_scalar(scalar: int) -> ec.EllipticCurvePrivateKey:
    """A P-256 key from its private scalar. Used for the published test keys,
    which must be reproducible from a number in the vector file."""
    if not 1 <= scalar < P256_ORDER:
        raise ValueError("private scalar must be in [1, n-1]")
    return ec.derive_private_key(scalar, ec.SECP256R1())


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def jwk(public_key: ec.EllipticCurvePublicKey) -> dict:
    """The RFC 7518 §6.2 representation of a P-256 public key: `x` and `y` as
    unpadded base64url of the 32-byte big-endian coordinates."""
    if not isinstance(public_key.curve, ec.SECP256R1):
        raise ValueError("this profile signs with P-256 only")
    numbers = public_key.public_numbers()
    return {"kty": "EC", "crv": "P-256",
            "x": _b64u(numbers.x.to_bytes(COORD_BYTES, "big")),
            "y": _b64u(numbers.y.to_bytes(COORD_BYTES, "big"))}


def jwk_thumbprint(public_key: ec.EllipticCurvePublicKey) -> str:
    """§8 [hatm.v1.auth.KEYID] — the RFC 7638 thumbprint.

    SHA-256 over the UTF-8 bytes of the JSON object holding exactly the required
    members `crv`, `kty`, `x`, `y` in lexicographic order with no whitespace,
    rendered as unpadded base64url. `json.dumps(..., sort_keys=True,
    separators=(",", ":"))` produces precisely that serialisation.
    """
    k = jwk(public_key)
    canonical = json.dumps({"crv": k["crv"], "kty": k["kty"], "x": k["x"], "y": k["y"]},
                           sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _b64u(hashlib.sha256(canonical).digest())


def jwks_entry(public_key: ec.EllipticCurvePublicKey, *,
               x5c: list[str] | None = None) -> dict:
    """§8.1 [hatm.v1.auth.PINNING] — one JWKS entry, `kid` = the thumbprint."""
    entry = {**jwk(public_key), "kid": jwk_thumbprint(public_key),
             "use": "sig", "alg": JWS_ALG}
    if x5c:
        entry["x5c"] = list(x5c)
    return entry


# -- signature encoding ---------------------------------------------------------

def is_low_s(raw: bytes) -> bool:
    return int.from_bytes(raw[COORD_BYTES:], "big") <= HALF_ORDER


def normalise_low_s(raw: bytes) -> bytes:
    """[hatm.v1.auth.LOW_S] — `s ← n − s` when `s` is in the upper half."""
    if len(raw) != SIGNATURE_BYTES:
        raise ValueError(f"expected {SIGNATURE_BYTES} bytes r||s, got {len(raw)}")
    r, s = raw[:COORD_BYTES], int.from_bytes(raw[COORD_BYTES:], "big")
    if s > HALF_ORDER:
        s = P256_ORDER - s
    return r + s.to_bytes(COORD_BYTES, "big")


def der_to_raw(der: bytes) -> bytes:
    """DER (what `cryptography` emits) → the profile's 64-byte `r || s`, low-`s`."""
    r, s = decode_dss_signature(der)
    return normalise_low_s(r.to_bytes(COORD_BYTES, "big") + s.to_bytes(COORD_BYTES, "big"))


def raw_to_der(raw: bytes) -> bytes:
    """The profile's `r || s` → DER, for the library's verifier. Refuses a
    signature that is not exactly 64 bytes or is not low-`s`, so the refusal is
    attributed to the profile rule and not to a decoding accident downstream."""
    if len(raw) != SIGNATURE_BYTES:
        raise SignatureInvalid(
            f"signature is {len(raw)} bytes; this profile carries the fixed-length "
            f"64-byte r||s encoding, never DER [hatm.v1.auth.SIGNING]")
    r = int.from_bytes(raw[:COORD_BYTES], "big")
    s = int.from_bytes(raw[COORD_BYTES:], "big")
    if not (1 <= r < P256_ORDER and 1 <= s < P256_ORDER):
        raise SignatureInvalid("r or s is outside [1, n-1]")
    if s > HALF_ORDER:
        raise SignatureInvalid(
            "s is in the upper half of the group order; the signer must "
            "normalise to low-s [hatm.v1.auth.LOW_S]")
    return encode_dss_signature(r, s)


def content_digest(body: bytes) -> str:
    """RFC 9530, `sha-256` only, over the exact body bytes.

    Digesting the literal bytes is why §8 needs no JSON canonicalisation anywhere:
    there is no re-serialisation to disagree about.
    """
    b64 = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
    return f"sha-256=:{b64}:"


@dataclass(frozen=True)
class Message:
    """The parts of a request or response the profile covers.

    `authority` is the annex value for the **addressee** — for a response, the
    same value as the request it answers, which `;req` makes structural.
    """

    method: str
    authority: str
    path: str
    body: bytes
    status: int | None = None       # set for a response, None for a request

    @property
    def is_response(self) -> bool:
        return self.status is not None

    def component_value(self, identifier: str) -> str:
        bare = identifier.removesuffix(";req")
        if bare == "@method":
            return self.method
        if bare == "@authority":
            return self.authority
        if bare == "@path":
            return self.path
        if bare == "@status":
            return str(self.status)
        if bare == "content-digest":
            return content_digest(self.body)
        raise ValueError(f"component {identifier!r} is not in this profile")


def _params(created: int, keyid: str) -> str:
    return f';created={created};keyid="{keyid}";alg="{ALG}"'


def _inner(components: tuple[str, ...]) -> str:
    return " ".join(
        f'"{c.removesuffix(";req")}";req' if c.endswith(";req") else f'"{c}"'
        for c in components)


def signature_base(message: Message, created: int, keyid: str) -> str:
    """RFC 9421 §2.5 — the exact bytes that get signed.

    Every covered component becomes one line, then `@signature-params` closes it.
    Omitting any component makes a valid signature replayable across endpoints,
    peers or time; `@authority` and `@path` together bind it to one peer and one
    operation, and `@status` plus `;req` bind a response to its own request.
    """
    components = RESPONSE_COMPONENTS if message.is_response else REQUEST_COMPONENTS
    lines = []
    for identifier in components:
        if identifier.endswith(";req"):
            name = identifier.removesuffix(";req")
            lines.append(f'"{name}";req: {message.component_value(identifier)}')
        else:
            lines.append(f'"{identifier}": {message.component_value(identifier)}')
    lines.append(f'"@signature-params": ({_inner(components)}){_params(created, keyid)}')
    return "\n".join(lines)


def signature_header(raw: bytes) -> str:
    """The `Signature` header value: the 64 bytes as an RFC 8941 byte sequence."""
    return f"{LABEL}=:{base64.b64encode(raw).decode('ascii')}:"


def sign(message: Message, private_key: ec.EllipticCurvePrivateKey, *, created: int,
         keyid: str) -> tuple[str, str]:
    """Return the `Signature-Input` and `Signature` header values.

    `cryptography` draws the nonce from the OS CSPRNG, which satisfies
    `auth.NONCE`; it does not offer RFC 6979, so two signatures over one base
    differ. The vector generator signs deterministically with a separate
    library so Appendix A's positive case is byte-comparable.
    """
    base = signature_base(message, created, keyid)
    der = private_key.sign(base.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    components = RESPONSE_COMPONENTS if message.is_response else REQUEST_COMPONENTS
    return (f"{LABEL}=({_inner(components)}){_params(created, keyid)}",
            signature_header(der_to_raw(der)))


def verify(message: Message, signature_input: str, signature: str, *,
           now: int, pinned: dict[str, ec.EllipticCurvePublicKey]) -> str:
    """§8 `auth.VERIFY` — verify before processing. Returns the `keyid` used.

    Order matters: an unknown `keyid` is `KEY_UNKNOWN`, everything else is
    `SIGNATURE_INVALID`. `pinned` is keyed by thumbprint and comes from the
    peer's Appendix B row — never from a published index or from the JWKS
    itself, either of which could supply both a key and the pin that endorses it.
    """
    m = _SIG_INPUT_RE.match(signature_input.strip())
    if not m:
        raise SignatureInvalid(f"unparseable Signature-Input: {signature_input!r}")

    raw = {k: v or n for k, v, n in
           re.findall(r';([a-z]+)=(?:"([^"]*)"|(\d+))', m.group("params"))}
    for forbidden in ("expires", "nonce", "tag"):
        if forbidden in raw:
            raise SignatureInvalid(f"{forbidden!r} is not permitted by this profile")
    if raw.get("alg") != ALG:
        raise SignatureInvalid(f"alg must be {ALG!r}, got {raw.get('alg')!r}")
    if "created" not in raw or "keyid" not in raw:
        raise SignatureInvalid("created and keyid are required parameters")

    created = int(raw["created"])
    keyid = raw["keyid"]
    if keyid not in pinned:
        raise KeyUnknown(f"keyid {keyid!r} is not among this peer's pinned keys")
    if abs(now - created) > CREATED_WINDOW_S:
        raise SignatureInvalid(
            f"created={created} is outside ±{CREATED_WINDOW_S}s of {now}. This is a "
            f"property of the signature, so it is SIGNATURE_INVALID and not "
            f"TIMESTAMP_INVALID (§7.6)."
        )

    expected_input, _ = sign_input_only(message, created, keyid)
    if m.group("components") != expected_input:
        raise SignatureInvalid(
            "covered components do not match this profile's fixed list — the "
            "profile is not negotiable (§8)"
        )

    body = signature.strip()
    if not body.startswith(f"{LABEL}=:") or not body.endswith(":"):
        raise SignatureInvalid(f"unparseable Signature header: {signature!r}")
    try:
        raw_sig = base64.b64decode(body[len(LABEL) + 2:-1], validate=True)
    except Exception:
        raise SignatureInvalid("signature is not valid base64") from None

    # `auth.PARAMS_FROM_WIRE` (folded into auth.VERIFY): the @signature-params
    # line is rebuilt from the *received* parameter serialisation, so a signer
    # that ordered `keyid` before `created` still verifies.
    components = RESPONSE_COMPONENTS if message.is_response else REQUEST_COMPONENTS
    base_lines = signature_base(message, created, keyid).split("\n")[:-1]
    base_lines.append(f'"@signature-params": ({_inner(components)}){m.group("params")}')
    base = "\n".join(base_lines)
    try:
        pinned[keyid].verify(raw_to_der(raw_sig), base.encode("utf-8"),
                             ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise SignatureInvalid("signature does not verify against the pinned key") from None
    return keyid


def sign_input_only(message: Message, created: int, keyid: str) -> tuple[str, str]:
    """The inner component list, for comparing a received Signature-Input."""
    components = RESPONSE_COMPONENTS if message.is_response else REQUEST_COMPONENTS
    return _inner(components), _params(created, keyid)
