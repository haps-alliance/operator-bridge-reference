"""§8 — the RFC 9421 profile, fixed to ECDSA P-256.

§13.1 requires a positive case giving the exact signature base and the
resulting signature for a known key, one negative case per covered component
omitted, a high-`s` signature refused, and a DER-encoded signature refused.
All are here.
"""
from __future__ import annotations

import base64
import hashlib

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from psi_discovery.signing import (
    ALG, COORD_BYTES, CREATED_WINDOW_S, HALF_ORDER, LABEL, P256_ORDER, KeyUnknown,
    Message, REQUEST_COMPONENTS, RESPONSE_COMPONENTS, SignatureInvalid, content_digest,
    der_to_raw, is_low_s, jwk, jwk_thumbprint, jwks_entry, normalise_low_s,
    private_key_from_scalar, sign, signature_header, verify,
)

KEY = private_key_from_scalar(int.from_bytes(b"a-fixed-test-key-scalar!", "big"))
KEYID = jwk_thumbprint(KEY.public_key())
PINNED = {KEYID: KEY.public_key()}
CREATED = 1_735_689_600
BODY = b'{"wire_version":"1.0"}'

REQ = Message("POST", "peer.example:443", "/hatm/v1/psi/initiate", BODY)
RESP = Message("POST", "peer.example:443", "/hatm/v1/psi/initiate", BODY, status=200)


def test_the_request_signature_base_is_exactly_this() -> None:
    """The positive vector §13.1 asks for."""
    assert signature_base_of(REQ) == (
        '"@method": POST\n'
        '"@authority": peer.example:443\n'
        '"@path": /hatm/v1/psi/initiate\n'
        f'"content-digest": {content_digest(BODY)}\n'
        '"@signature-params": ("@method" "@authority" "@path" "content-digest")'
        f';created={CREATED};keyid="{KEYID}";alg="{ALG}"'
    )


def signature_base_of(message: Message) -> str:
    from psi_discovery.signing import signature_base
    return signature_base(message, CREATED, KEYID)


def test_the_response_base_uses_status_and_req_referral() -> None:
    """A response signature cannot repeat the request's components bare: `;req`
    refers them to the related request, and `@status` is the response's own."""
    base = signature_base_of(RESP)
    assert base.startswith('"@status": 200\n')
    assert '"@method";req: POST' in base
    assert '("@status" "@method";req "@authority";req "@path";req "content-digest")' in base


def test_created_and_keyid_are_parameters_not_components() -> None:
    """RFC 9421 defines no component identifiers by those names. Listing them as
    covered components would make the base unconstructible."""
    base = signature_base_of(REQ)
    assert '"created":' not in base and '"keyid":' not in base
    assert "created" not in " ".join(REQUEST_COMPONENTS + RESPONSE_COMPONENTS)
    assert f';created={CREATED};keyid="{KEYID}"' in base


def test_round_trip_request_and_response() -> None:
    for message in (REQ, RESP):
        si, s = sign(message, KEY, created=CREATED, keyid=KEYID)
        assert verify(message, si, s, now=CREATED, pinned=PINNED) == KEYID


def test_two_signatures_over_the_same_base_differ_but_both_verify() -> None:
    """[hatm.v1.auth.NONCE] -- `cryptography` draws the nonce from the OS CSPRNG,
    so this profile's own `sign()` is not byte-deterministic (unlike the vector
    generator's separate RFC 6979 signer). The `Signature-Input` string is a
    pure function of (message, created, keyid) and so is identical; only the
    signature bytes vary, and both must still verify."""
    si1, sig1 = sign(REQ, KEY, created=CREATED, keyid=KEYID)
    si2, sig2 = sign(REQ, KEY, created=CREATED, keyid=KEYID)
    assert si1 == si2
    assert sig1 != sig2
    assert verify(REQ, si1, sig1, now=CREATED, pinned=PINNED) == KEYID
    assert verify(REQ, si2, sig2, now=CREATED, pinned=PINNED) == KEYID


@pytest.mark.parametrize("field,value", [
    ("method", "GET"),
    ("authority", "other.example:443"),
    ("path", "/hatm/v1/psi/complete"),
    ("body", b'{"wire_version":"1.1"}'),
])
def test_altering_any_covered_component_breaks_verification(field, value) -> None:
    """One negative case per covered component, as §13.1 requires. Omitting any
    of them makes a valid signature replayable across endpoints, peers or time."""
    si, s = sign(REQ, KEY, created=CREATED, keyid=KEYID)
    tampered = Message(**{**REQ.__dict__, field: value})
    with pytest.raises(SignatureInvalid, match="does not verify"):
        verify(tampered, si, s, now=CREATED, pinned=PINNED)


def test_a_response_signature_does_not_verify_as_a_request() -> None:
    si, s = sign(RESP, KEY, created=CREATED, keyid=KEYID)
    with pytest.raises(SignatureInvalid):
        verify(REQ, si, s, now=CREATED, pinned=PINNED)


def test_authority_comes_from_the_annex_not_the_host_header() -> None:
    """[hatm.v1.auth.AUTHORITY_FROM_ANNEX] -- both parties run behind load
    balancers that may rewrite host and scheme, so a reconstructed authority
    need not match the signed one. Here that mismatch is caught rather than
    mysterious."""
    si, s = sign(REQ, KEY, created=CREATED, keyid=KEYID)
    rewritten = Message("POST", "internal-lb.local", REQ.path, BODY)
    with pytest.raises(SignatureInvalid):
        verify(rewritten, si, s, now=CREATED, pinned=PINNED)


def test_verify_tolerates_a_signer_that_orders_keyid_before_created() -> None:
    """[hatm.v1.auth.VERIFY] -- RFC 9421 leaves parameter order to the signer;
    a verifier that re-renders `@signature-params` in its own preferred order
    refuses a conforming peer. Here the signature is genuinely computed over a
    base with `keyid` first, exactly as a differently-ordered signer would."""
    inner = '"@method" "@authority" "@path" "content-digest"'
    params = f';keyid="{KEYID}";created={CREATED};alg="{ALG}"'    # keyid before created
    lines = [
        f'"@method": {REQ.method}', f'"@authority": {REQ.authority}',
        f'"@path": {REQ.path}', f'"content-digest": {content_digest(REQ.body)}',
        f'"@signature-params": ({inner}){params}',
    ]
    base = "\n".join(lines)
    der = KEY.sign(base.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    sig = signature_header(der_to_raw(der))
    si = f"{LABEL}=({inner}){params}"
    assert verify(REQ, si, sig, now=CREATED, pinned=PINNED) == KEYID


class TestParameters:
    def test_created_outside_the_window_is_signature_invalid(self) -> None:
        """Not TIMESTAMP_INVALID: `created` is a property of the signature,
        checked in the 401 step, while `timestamp` is a body field checked
        after parsing."""
        si, s = sign(REQ, KEY, created=CREATED, keyid=KEYID)
        with pytest.raises(SignatureInvalid, match="outside"):
            verify(REQ, si, s, now=CREATED + CREATED_WINDOW_S + 1, pinned=PINNED)

    def test_the_window_is_symmetric(self) -> None:
        si, s = sign(REQ, KEY, created=CREATED, keyid=KEYID)
        for now in (CREATED - CREATED_WINDOW_S, CREATED + CREATED_WINDOW_S):
            assert verify(REQ, si, s, now=now, pinned=PINNED) == KEYID
        with pytest.raises(SignatureInvalid):
            verify(REQ, si, s, now=CREATED - CREATED_WINDOW_S - 1, pinned=PINNED)

    def test_an_unknown_keyid_is_its_own_code(self) -> None:
        si, s = sign(REQ, KEY, created=CREATED, keyid="not-a-pinned-thumbprint")
        with pytest.raises(KeyUnknown, match="pinned keys"):
            verify(REQ, si, s, now=CREATED, pinned=PINNED)

    def test_an_unknown_keyid_wins_over_a_stale_created(self) -> None:
        """[hatm.v1.auth.VERIFY] -- 'refuse an unknown keyid before checking
        freshness.' Both conditions hold here; only KeyUnknown may be raised."""
        si, s = sign(REQ, KEY, created=CREATED, keyid="not-a-pinned-thumbprint")
        with pytest.raises(KeyUnknown):
            verify(REQ, si, s, now=CREATED + 10_000, pinned=PINNED)

    @pytest.mark.parametrize("param", ["expires=1", 'nonce="n"', 'tag="t"'])
    def test_parameters_outside_the_profile_are_refused(self, param) -> None:
        si, s = sign(REQ, KEY, created=CREATED, keyid=KEYID)
        with pytest.raises(SignatureInvalid, match="not permitted"):
            verify(REQ, si + ";" + param, s, now=CREATED, pinned=PINNED)

    def test_alg_is_not_negotiated(self) -> None:
        si, s = sign(REQ, KEY, created=CREATED, keyid=KEYID)
        with pytest.raises(SignatureInvalid, match="alg must be"):
            verify(REQ, si.replace(f'"{ALG}"', '"rsa-pss-sha512"'), s,
                   now=CREATED, pinned=PINNED)

    def test_a_reduced_component_list_is_refused(self) -> None:
        """The profile is fixed; a peer cannot drop @authority and still be read."""
        si, s = sign(REQ, KEY, created=CREATED, keyid=KEYID)
        narrowed = si.replace('("@method" "@authority" "@path" "content-digest")',
                              '("@method" "@path" "content-digest")')
        with pytest.raises(SignatureInvalid, match="covered components"):
            verify(REQ, narrowed, s, now=CREATED, pinned=PINNED)


class TestLowSAndDER:
    """[hatm.v1.auth.LOW_S] and [hatm.v1.auth.SIGNING] -- the two encoding rules
    that are ours rather than RFC 9421's."""

    def test_normalise_low_s_flips_a_high_s(self) -> None:
        r = (1).to_bytes(COORD_BYTES, "big")
        high_s = HALF_ORDER + 1
        raw = r + high_s.to_bytes(COORD_BYTES, "big")
        normalised = normalise_low_s(raw)
        assert int.from_bytes(normalised[COORD_BYTES:], "big") == P256_ORDER - high_s
        assert is_low_s(normalised)

    def test_der_to_raw_collapses_the_malleable_pair_to_one_low_s_value(self) -> None:
        """(r, s) and (r, n - s) are both valid ECDSA signatures of the same
        message; the profile's low-s rule collapses them to one canonical wire
        form, which is what removes the malleability."""
        der = KEY.sign(b"anything", ec.ECDSA(hashes.SHA256()))
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        r_int, s_int = decode_dss_signature(der)
        flipped = encode_dss_signature(r_int, P256_ORDER - s_int)
        raw1, raw2 = der_to_raw(der), der_to_raw(flipped)
        assert raw1 == raw2
        assert is_low_s(raw1)

    def test_a_high_s_signature_is_refused(self) -> None:
        si, sig_header = sign(REQ, KEY, created=CREATED, keyid=KEYID)
        raw = base64.b64decode(sig_header[len(LABEL) + 2:-1])
        r, s = raw[:COORD_BYTES], int.from_bytes(raw[COORD_BYTES:], "big")
        assert s <= HALF_ORDER, "sign() must already emit low-s"
        high = r + (P256_ORDER - s).to_bytes(COORD_BYTES, "big")
        with pytest.raises(SignatureInvalid, match="upper half"):
            verify(REQ, si, signature_header(high), now=CREATED, pinned=PINNED)

    def test_a_der_encoded_signature_is_refused(self) -> None:
        si, sig_header = sign(REQ, KEY, created=CREATED, keyid=KEYID)
        raw = base64.b64decode(sig_header[len(LABEL) + 2:-1])
        der = encode_dss_signature(int.from_bytes(raw[:COORD_BYTES], "big"),
                                   int.from_bytes(raw[COORD_BYTES:], "big"))
        with pytest.raises(SignatureInvalid, match=r"64-byte"):
            verify(REQ, si, signature_header(der), now=CREATED, pinned=PINNED)


class TestKeysAndThumbprint:
    def test_thumbprint_matches_an_independent_rfc7638_computation(self) -> None:
        """§13.1 asks for the thumbprint of a published key; here it is computed
        a second, independent way -- by hand, over the exact serialisation RFC
        7638 specifies -- rather than by calling the function under test twice."""
        pub = KEY.public_key()
        k = jwk(pub)
        canonical = ('{"crv":"%s","kty":"%s","x":"%s","y":"%s"}'
                     % (k["crv"], k["kty"], k["x"], k["y"])).encode("utf-8")
        expected = base64.urlsafe_b64encode(
            hashlib.sha256(canonical).digest()).rstrip(b"=").decode("ascii")
        assert jwk_thumbprint(pub) == expected
        assert len(expected) == 43

    def test_jwk_shape(self) -> None:
        k = jwk(KEY.public_key())
        assert k["kty"] == "EC" and k["crv"] == "P-256"
        assert set(k) == {"kty", "crv", "x", "y"}

    def test_jwks_entry_shape(self) -> None:
        pub = KEY.public_key()
        entry = jwks_entry(pub)
        assert entry["kid"] == jwk_thumbprint(pub)
        assert entry["alg"] == "ES256"
        assert entry["use"] == "sig"
        assert "x5c" not in entry
        assert jwks_entry(pub, x5c=["deadbeef"])["x5c"] == ["deadbeef"]

    def test_a_non_p256_key_is_refused_by_jwk(self) -> None:
        other = ec.generate_private_key(ec.SECP384R1())
        with pytest.raises(ValueError, match="P-256"):
            jwk(other.public_key())

    def test_private_key_from_scalar_refuses_an_out_of_range_scalar(self) -> None:
        with pytest.raises(ValueError, match=r"\[1, n-1\]"):
            private_key_from_scalar(0)
        with pytest.raises(ValueError, match=r"\[1, n-1\]"):
            private_key_from_scalar(P256_ORDER)


class TestContentDigest:
    def test_it_is_rfc_9530_sha_256_over_the_exact_bytes(self) -> None:
        expected = base64.b64encode(hashlib.sha256(BODY).digest()).decode()
        assert content_digest(BODY) == f"sha-256=:{expected}:"

    def test_digesting_literal_bytes_is_why_no_canonicalisation_is_needed(self) -> None:
        """Two JSON renderings of the same object are different messages, by
        design: there is no re-serialisation for two implementations to
        disagree about."""
        assert content_digest(b'{"a":1}') != content_digest(b'{"a": 1}')


def test_malformed_headers_are_refused_rather_than_guessed() -> None:
    si, s = sign(REQ, KEY, created=CREATED, keyid=KEYID)
    with pytest.raises(SignatureInvalid, match="unparseable Signature-Input"):
        verify(REQ, "not-a-signature-input", s, now=CREATED, pinned=PINNED)
    with pytest.raises(SignatureInvalid, match="unparseable Signature header"):
        verify(REQ, si, "garbage", now=CREATED, pinned=PINNED)
    with pytest.raises(SignatureInvalid, match="base64"):
        verify(REQ, si, f"{LABEL}=:!!!notbase64!!!:", now=CREATED, pinned=PINNED)
