"""§8.1 `auth.INTRODUCTION` — a pin that arrives through the index, safely.

Every test here is one way the rule can be got wrong, and each of them fails
*open* rather than closed if it is: a party that accepted one sponsor, or a
self-introduction, or a signature over a different operator's statement, would
pin a key nobody vouched for and never notice, because the exchange that follows
succeeds. So the assertions are about what is **refused**, and about the reason
being a sentence someone can act on rather than a bare False.

The keys are derived from small fixed scalars: nothing here needs entropy, and a
reproducible failure is worth more than a realistic one.
"""
from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from psi_discovery import introduce, introduction, signing, wire

B64U_ALPHABET = ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                 "0123456789-_")


def _key(scalar: int):
    return signing.private_key_from_scalar(scalar)


ALPHA, BRAVO, DELTA = _key(0x11), _key(0x22), _key(0x44)
#: charlie is the operator being introduced, and rotates to a second key.
CHARLIE, CHARLIE_NEXT = _key(0x33), _key(0x34)

#: Every key any resolver in this file could be asked for.
KNOWN = {"alpha": (ALPHA,), "bravo": (BRAVO,), "delta": (DELTA,),
         "charlie": (CHARLIE, CHARLIE_NEXT)}


def tp(key) -> str:
    return signing.jwk_thumbprint(key.public_key())


def resolve(sponsor: str, keyid: str):
    for key in KNOWN.get(sponsor, ()):
        if tp(key) == keyid:
            return key.public_key()
    return None


#: What the accepting party holds before charlie exists.
PINNED = {"alpha": {tp(ALPHA)}, "bravo": {tp(BRAVO)}}
LIVE = ("alpha", "bravo")


def frag(sponsor: str, key, operator: str, thumbprint: str) -> dict:
    return introduction.introduction_fragment(key, operator, thumbprint,
                                              sponsor=sponsor)


def entry(thumbprint: str, *introductions: dict) -> dict:
    return {"thumbprint": thumbprint, "introductions": list(introductions)}


def accept(operator: str, key_entry: dict, *, pinned=None, live=LIVE,
           jwks=None) -> introduction.AcceptedKey:
    return introduction.accept_key(
        operator, key_entry, pinned=PINNED if pinned is None else pinned,
        live=live, resolve_sponsor_key=resolve, jwks_thumbprints=jwks)


# -- the signed statement ----------------------------------------------------

def test_the_statement_is_exactly_three_lines_with_no_trailing_newline() -> None:
    """The bytes are the interoperability surface: a trailing newline, CRLF, or a
    reordered line is a signature no other party can reproduce or verify."""
    thumbprint = tp(CHARLIE)
    data = introduction.statement("charlie", thumbprint)
    assert data == (
        b"hatm-psi-v1.0 introduction\n"
        b"operator_id=charlie\n"
        b"thumbprint=" + thumbprint.encode("ascii"))
    assert data.count(b"\n") == 2
    assert not data.endswith(b"\n")
    assert data.decode("utf-8").split("\n")[0] == introduction.STATEMENT_PREFIX


def test_the_statement_refuses_an_identifier_or_thumbprint_it_cannot_reproduce() -> None:
    with pytest.raises(introduction.IntroductionInvalid, match="operator_id"):
        introduction.statement("Charlie", tp(CHARLIE))
    with pytest.raises(introduction.IntroductionInvalid, match="thumbprint"):
        introduction.statement("charlie", "not-a-thumbprint")


def test_sign_and_verify_round_trip() -> None:
    thumbprint = tp(CHARLIE)
    sig = introduction.sign_introduction(ALPHA, "charlie", thumbprint)
    data = introduction.statement("charlie", thumbprint)
    introduction.verify_signature(data, sig, ALPHA.public_key())
    with pytest.raises(introduction.IntroductionInvalid, match="does not verify"):
        introduction.verify_signature(data, sig, BRAVO.public_key())


def test_the_fragment_names_the_key_that_signed_it() -> None:
    f = frag("alpha", ALPHA, "charlie", tp(CHARLIE))
    assert f == {"sponsor": "alpha", "keyid": tp(ALPHA), "sig": f["sig"]}
    introduction.verify_signature(introduction.statement("charlie", tp(CHARLIE)),
                                  f["sig"], ALPHA.public_key())


def test_the_signer_hook_takes_the_key_as_well_as_the_bytes() -> None:
    """The injection point the vector generator uses. One deterministic signer
    serves every sponsor, rather than one closure per private scalar."""
    seen = []

    def signer(private_key, data: bytes) -> bytes:
        seen.append((private_key, data))
        return signing.der_to_raw(
            private_key.sign(data, ec.ECDSA(hashes.SHA256())))

    sig = introduction.sign_introduction(ALPHA, "charlie", tp(CHARLIE), signer=signer)
    assert seen and seen[0][0] is ALPHA
    assert seen[0][1] == introduction.statement("charlie", tp(CHARLIE))
    introduction.verify_signature(seen[0][1], sig, ALPHA.public_key())


# -- the quorum --------------------------------------------------------------

def test_two_pinned_live_sponsors_accept_the_key() -> None:
    thumbprint = tp(CHARLIE)
    accepted = accept("charlie", entry(thumbprint,
                                       frag("bravo", BRAVO, "charlie", thumbprint),
                                       frag("alpha", ALPHA, "charlie", thumbprint)))
    assert accepted.thumbprint == thumbprint
    # Sorted, not "in the order the index happened to list them": the introducers
    # are recorded with the pin, and two spellings of one set is one too many.
    assert accepted.introducers == ("alpha", "bravo")


def test_one_sponsor_is_refused_and_says_so() -> None:
    thumbprint = tp(CHARLIE)
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        accept("charlie", entry(thumbprint, frag("alpha", ALPHA, "charlie", thumbprint)))
    assert "only 1 valid introduction, 2 required" in str(exc.value)
    assert introduction.INTRODUCERS_MIN == 2


def test_no_introductions_at_all_is_refused_with_a_reason() -> None:
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        accept("charlie", entry(tp(CHARLIE)))
    assert "only 0 valid introductions, 2 required" in str(exc.value)
    assert "carries no introductions" in str(exc.value)


def test_a_new_operator_cannot_introduce_itself() -> None:
    """Self-sponsorship counts for nothing when the party pins no key of X.
    Otherwise the index alone would be enough to establish a pin."""
    thumbprint = tp(CHARLIE)
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        accept("charlie", entry(thumbprint,
                                frag("charlie", CHARLIE, "charlie", thumbprint),
                                frag("alpha", ALPHA, "charlie", thumbprint)))
    assert "only 1 valid introduction, 2 required" in str(exc.value)
    assert "no continuity to rotate from" in str(exc.value)


def test_an_unpinned_sponsor_does_not_count() -> None:
    thumbprint = tp(CHARLIE)
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        accept("charlie", entry(thumbprint,
                                frag("alpha", ALPHA, "charlie", thumbprint),
                                frag("delta", DELTA, "charlie", thumbprint)),
               live=("alpha", "bravo", "delta"))
    assert "only 1 valid introduction, 2 required" in str(exc.value)
    assert f"sponsor delta's key {tp(DELTA)} is not pinned" in str(exc.value)


def test_a_sponsor_that_is_not_live_does_not_count() -> None:
    thumbprint = tp(CHARLIE)
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        accept("charlie", entry(thumbprint,
                                frag("alpha", ALPHA, "charlie", thumbprint),
                                frag("bravo", BRAVO, "charlie", thumbprint)),
               live=("alpha",))
    assert "sponsor bravo is not live" in str(exc.value)
    assert "only 1 valid introduction, 2 required" in str(exc.value)


def test_one_sponsor_twice_is_one_sponsor() -> None:
    """`INTRODUCERS_MIN` counts parties, not signatures."""
    thumbprint = tp(CHARLIE)
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        accept("charlie", entry(thumbprint,
                                frag("alpha", ALPHA, "charlie", thumbprint),
                                frag("alpha", ALPHA, "charlie", thumbprint)))
    assert "only 1 valid introduction, 2 required" in str(exc.value)
    assert "must be distinct operators" in str(exc.value)


def test_a_sponsor_whose_key_is_pinned_but_not_held_is_refused() -> None:
    """A pin is a thumbprint; verifying needs the key itself. Missing it must be
    a refusal and never an assumption that the signature would have verified."""
    thumbprint = tp(CHARLIE)
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        introduction.accept_key(
            "charlie",
            entry(thumbprint,
                  frag("alpha", ALPHA, "charlie", thumbprint),
                  frag("bravo", BRAVO, "charlie", thumbprint)),
            pinned=PINNED, live=LIVE, resolve_sponsor_key=lambda s, k: None)
    assert "no public key for" in str(exc.value)


# -- what the signature is over ----------------------------------------------

def test_the_signature_is_bound_to_the_operator_id() -> None:
    thumbprint = tp(CHARLIE)
    good = entry(thumbprint,
                 frag("alpha", ALPHA, "charlie", thumbprint),
                 frag("bravo", BRAVO, "charlie", thumbprint))
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        accept("delta", good)
    assert "does not verify over the introduction statement" in str(exc.value)


def test_the_signature_is_bound_to_the_thumbprint() -> None:
    tampered = entry(tp(CHARLIE_NEXT),
                     frag("alpha", ALPHA, "charlie", tp(CHARLIE)),
                     frag("bravo", BRAVO, "charlie", tp(CHARLIE)))
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        accept("charlie", tampered)
    assert "does not verify over the introduction statement" in str(exc.value)


# -- the signature encoding is §8's, unchanged --------------------------------

def _high_s(sig_b64u: str) -> str:
    raw = wire.unb64u(sig_b64u, expect=64)
    s = int.from_bytes(raw[32:], "big")
    return wire.b64u(raw[:32] + (signing.P256_ORDER - s).to_bytes(32, "big"))


def test_a_high_s_signature_is_refused() -> None:
    thumbprint = tp(CHARLIE)
    good = frag("bravo", BRAVO, "charlie", thumbprint)
    high = dict(good, sig=_high_s(good["sig"]))
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        accept("charlie", entry(thumbprint,
                                frag("alpha", ALPHA, "charlie", thumbprint), high))
    assert "signature is not low-s" in str(exc.value)


def test_padded_base64url_is_refused() -> None:
    data = introduction.statement("charlie", tp(CHARLIE))
    sig = introduction.sign_introduction(ALPHA, "charlie", tp(CHARLIE))
    with pytest.raises(introduction.IntroductionInvalid, match="base64url"):
        introduction.verify_signature(data, sig + "==", ALPHA.public_key())


def test_non_canonical_base64url_is_refused() -> None:
    """A spelling whose final character carries non-zero trailing bits decodes to
    the same 64 bytes. Two spellings of one signature is one too many where an
    index entry is compared across parties."""
    data = introduction.statement("charlie", tp(CHARLIE))
    sig = introduction.sign_introduction(ALPHA, "charlie", tp(CHARLIE))
    raw = wire.unb64u(sig, expect=64)
    alt = next(sig[:-1] + c for c in B64U_ALPHABET
               if c != sig[-1]
               and base64.urlsafe_b64decode(sig[:-1] + c + "==") == raw)
    with pytest.raises(introduction.IntroductionInvalid, match="non-canonical"):
        introduction.verify_signature(data, alt, ALPHA.public_key())


def test_a_signature_of_the_wrong_length_is_refused() -> None:
    data = introduction.statement("charlie", tp(CHARLIE))
    with pytest.raises(introduction.IntroductionInvalid, match="86 characters"):
        introduction.verify_signature(data, wire.b64u(b"\x01" * 32), ALPHA.public_key())


# -- rotation by continuity (§8.2) -------------------------------------------

def test_rotation_by_continuity_needs_one_self_signature() -> None:
    pinned = {**PINNED, "charlie": {tp(CHARLIE)}}
    accepted = accept("charlie",
                      entry(tp(CHARLIE_NEXT),
                            frag("charlie", CHARLIE, "charlie", tp(CHARLIE_NEXT))),
                      pinned=pinned)
    assert accepted.thumbprint == tp(CHARLIE_NEXT)
    assert accepted.introducers == ("charlie",)


def test_rotation_is_refused_when_the_signing_key_is_not_one_we_pin() -> None:
    """The new key signing for itself proves nothing: that is the key in question."""
    pinned = {**PINNED, "charlie": {tp(CHARLIE)}}
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        accept("charlie",
               entry(tp(CHARLIE_NEXT),
                     frag("charlie", CHARLIE_NEXT, "charlie", tp(CHARLIE_NEXT))),
               pinned=pinned)
    assert "not a key this party pins for charlie" in str(exc.value)
    assert "only 0 valid introductions, 2 required" in str(exc.value)


def test_continuity_does_not_depend_on_the_operators_index_status() -> None:
    """An operator that is `qualified` and not yet `live` must still be able to
    rotate: the pin already exists and was made bilaterally."""
    pinned = {**PINNED, "charlie": {tp(CHARLIE)}}
    accepted = accept("charlie",
                      entry(tp(CHARLIE_NEXT),
                            frag("charlie", CHARLIE, "charlie", tp(CHARLIE_NEXT))),
                      pinned=pinned, live=())
    assert accepted.introducers == ("charlie",)


def test_a_quorum_is_reported_in_preference_to_a_rotation_that_also_holds() -> None:
    pinned = {**PINNED, "charlie": {tp(CHARLIE)}}
    accepted = accept("charlie",
                      entry(tp(CHARLIE_NEXT),
                            frag("charlie", CHARLIE, "charlie", tp(CHARLIE_NEXT)),
                            frag("alpha", ALPHA, "charlie", tp(CHARLIE_NEXT)),
                            frag("bravo", BRAVO, "charlie", tp(CHARLIE_NEXT))),
                      pinned=pinned)
    assert accepted.introducers == ("alpha", "bravo")


# -- the JWKS gate stays where it was ----------------------------------------

def test_a_key_absent_from_the_operators_jwks_is_refused() -> None:
    thumbprint = tp(CHARLIE)
    good = entry(thumbprint,
                 frag("alpha", ALPHA, "charlie", thumbprint),
                 frag("bravo", BRAVO, "charlie", thumbprint))
    accept("charlie", good, jwks=[thumbprint])          # the same entry, accepted
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        accept("charlie", good, jwks=[tp(DELTA)])
    assert "is not among the 1 key(s) charlie publishes" in str(exc.value)


def test_require_in_jwks_is_usable_on_its_own() -> None:
    assert introduction.require_in_jwks("charlie", tp(CHARLIE), [tp(CHARLIE)]) \
        == tp(CHARLIE)
    with pytest.raises(introduction.IntroductionInvalid, match="jwks_url"):
        introduction.require_in_jwks("charlie", tp(CHARLIE), [])


# -- shape --------------------------------------------------------------------

def test_a_malformed_entry_is_refused_by_shape_not_by_exception() -> None:
    with pytest.raises(introduction.IntroductionInvalid, match="thumbprint"):
        accept("charlie", {"introductions": []})
    with pytest.raises(introduction.IntroductionInvalid, match="must be an array"):
        accept("charlie", {"thumbprint": tp(CHARLIE), "introductions": "alpha"})
    with pytest.raises(introduction.IntroductionInvalid) as exc:
        accept("charlie", entry(tp(CHARLIE), {"sponsor": "alpha"}))
    assert "missing keyid, sig" in str(exc.value)


def test_a_bare_string_where_a_set_of_ids_belongs_is_refused() -> None:
    """`frozenset("alpha")` is five letters and no error."""
    thumbprint = tp(CHARLIE)
    good = entry(thumbprint,
                 frag("alpha", ALPHA, "charlie", thumbprint),
                 frag("bravo", BRAVO, "charlie", thumbprint))
    with pytest.raises(introduction.IntroductionInvalid, match="live must be a collection"):
        accept("charlie", good, live="alpha")
    with pytest.raises(introduction.IntroductionInvalid, match="jwks_thumbprints must be"):
        accept("charlie", good, jwks=thumbprint)
    with pytest.raises(introduction.IntroductionInvalid, match="pinned"):
        accept("charlie", good, pinned={"alpha": tp(ALPHA)})


# -- the sponsor's command line ----------------------------------------------

ALPHA_SCALAR_HEX = f"{0x11:064x}"


def run_introduce(capsys, *args) -> dict:
    assert introduce.main(list(args)) == 0
    return json.loads(capsys.readouterr().out)


def test_the_cli_prints_a_fragment_that_verifies(capsys) -> None:
    fragment = run_introduce(capsys, "--scalar-hex", ALPHA_SCALAR_HEX,
                             "--sponsor", "alpha", "--operator", "charlie",
                             "--thumbprint", tp(CHARLIE))
    assert fragment["sponsor"] == "alpha"
    # Derived from the signing key, never echoed from --thumbprint.
    assert fragment["keyid"] == tp(ALPHA) != tp(CHARLIE)
    introduction.verify_signature(introduction.statement("charlie", tp(CHARLIE)),
                                  fragment["sig"], ALPHA.public_key())


def test_the_cli_is_deterministic_and_prints_nothing_private(capsys) -> None:
    """RFC 6979 while `ecdsa` is installed: two sponsors' files can be diffed."""
    pytest.importorskip("ecdsa")
    args = ("--scalar-hex", ALPHA_SCALAR_HEX, "--sponsor", "alpha",
            "--operator", "charlie", "--thumbprint", tp(CHARLIE))
    assert introduce.main(list(args)) == 0
    first = capsys.readouterr().out
    assert introduce.main(list(args)) == 0
    assert capsys.readouterr().out == first
    assert ALPHA_SCALAR_HEX not in first and "11" != first.strip()


def test_the_cli_reads_a_pem_key_and_agrees_with_the_scalar(tmp_path, capsys) -> None:
    pytest.importorskip("ecdsa")
    pem = tmp_path / "sponsor.pem"
    pem.write_bytes(ALPHA.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    common = ("--sponsor", "alpha", "--operator", "charlie", "--thumbprint", tp(CHARLIE))
    from_pem = run_introduce(capsys, "--key", str(pem), *common)
    from_scalar = run_introduce(capsys, "--scalar-hex", ALPHA_SCALAR_HEX, *common)
    assert from_pem == from_scalar


def test_the_cli_refuses_what_it_cannot_sign(capsys) -> None:
    with pytest.raises(SystemExit):
        introduce.main(["--scalar-hex", ALPHA_SCALAR_HEX, "--sponsor", "alpha",
                        "--operator", "charlie", "--thumbprint", "not-a-thumbprint"])
    assert capsys.readouterr().out == ""
    with pytest.raises(SystemExit):
        introduce.main(["--scalar-hex", "zz", "--sponsor", "alpha",
                        "--operator", "charlie", "--thumbprint", tp(CHARLIE)])
    with pytest.raises(SystemExit):        # neither --key nor --scalar-hex
        introduce.main(["--sponsor", "alpha", "--operator", "charlie",
                        "--thumbprint", tp(CHARLIE)])


def test_a_random_nonce_signature_is_equally_valid(capsys) -> None:
    fragment = run_introduce(capsys, "--scalar-hex", ALPHA_SCALAR_HEX, "--random-nonce",
                             "--sponsor", "alpha", "--operator", "charlie",
                             "--thumbprint", tp(CHARLIE))
    introduction.verify_signature(introduction.statement("charlie", tp(CHARLIE)),
                                  fragment["sig"], ALPHA.public_key())
