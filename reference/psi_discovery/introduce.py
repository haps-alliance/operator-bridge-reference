"""`python -m psi_discovery.introduce` — sign one §8.1 introduction.

A sponsor's whole part in bringing a new operator into the network: verify the
thumbprint with them out of band, run this once, paste the object it prints into
their entry of the participant index. There is no service to call and no state to
keep, which is the point — an introduction is a signature over three lines, and a
sponsor that needed to run anything continuously would be an authority.

Two safeguards, both cheap:

- `keyid` is derived from the signing key, never taken from an argument. A
  fragment naming a key other than the one that signed it verifies nowhere, and
  this is the only place that mistake can be caught.
- Nothing private is ever printed. The output is the fragment and nothing else,
  so it is safe to pipe, paste and archive.

RFC 6979 is used when the `ecdsa` package is importable, as the vector generator
does, so two sponsors running this on the same statement produce the same bytes
and a diff between two index entries means a real difference. Without it the
signature is drawn from a random nonce, normalised to low-`s`, and is equally
valid — the fallback says so on stderr rather than leaving the difference to be
discovered by comparing two files that should have matched.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import introduction, signing


def _rfc6979_signer(private_key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    """Deterministic P-256, low-`s`, 64 bytes — the generator's signer, reused."""
    from ecdsa import NIST256p, SigningKey
    from ecdsa.util import sigencode_string

    sk = SigningKey.from_secret_exponent(
        private_key.private_numbers().private_value, curve=NIST256p,
        hashfunc=hashlib.sha256)
    return signing.normalise_low_s(
        sk.sign_deterministic(data, hashfunc=hashlib.sha256,
                              sigencode=sigencode_string))


def load_key(pem_path: pathlib.Path) -> ec.EllipticCurvePrivateKey:
    """A PEM-encoded P-256 signing key. Refuses anything else by name, so an
    Ed25519 or RSA file is a clear message and not a later signature failure."""
    key = serialization.load_pem_private_key(pem_path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or \
            not isinstance(key.curve, ec.SECP256R1):
        raise SystemExit(f"{pem_path}: this profile signs with P-256 only, "
                         f"got {type(key).__name__}")
    return key


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Sign a sponsored introduction (§8.1 hatm.v1.auth.INTRODUCTION) "
                    "and print the index fragment.")
    source = ap.add_mutually_exclusive_group(required=True)
    source.add_argument("--key", type=pathlib.Path,
                        help="path to your PEM-encoded P-256 signing key")
    source.add_argument("--scalar-hex",
                        help="the signing key as a 64-hex-character private scalar "
                             "(the published test keys are given this way)")
    ap.add_argument("--sponsor", required=True,
                    help="your own operator id — the sponsor of this introduction")
    ap.add_argument("--operator", required=True,
                    help="the operator being introduced")
    ap.add_argument("--thumbprint", required=True,
                    help="the RFC 7638 thumbprint of the key being introduced, "
                         "verified with that operator out of band")
    ap.add_argument("--random-nonce", action="store_true",
                    help="sign with a random nonce even if RFC 6979 is available")
    args = ap.parse_args(argv)

    if args.key is not None:
        private_key = load_key(args.key)
    else:
        try:
            scalar = int(args.scalar_hex, 16)
        except ValueError:
            raise SystemExit("--scalar-hex must be hexadecimal") from None
        try:
            private_key = signing.private_key_from_scalar(scalar)
        except ValueError as exc:
            raise SystemExit(str(exc)) from None

    signer = None
    if not args.random_nonce:
        try:
            import ecdsa  # noqa: F401
        except ImportError:
            print("note: the `ecdsa` package is not installed, so this signature uses "
                  "a random nonce. It is equally valid; it is simply not byte-comparable "
                  "with another sponsor's signature over the same statement.",
                  file=sys.stderr)
        else:
            signer = _rfc6979_signer

    try:
        fragment = introduction.introduction_fragment(
            private_key, args.operator, args.thumbprint,
            sponsor=args.sponsor, signer=signer)
    except introduction.IntroductionInvalid as exc:
        raise SystemExit(str(exc)) from None

    if fragment["sponsor"] == args.operator:
        print("note: sponsor and operator are the same, so this is a rotation by "
              "continuity (§8.2). It is accepted only by a party that already pins "
              f"{fragment['keyid']} for {args.operator}, and it counts toward no "
              "quorum.", file=sys.stderr)

    print(json.dumps(fragment, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
