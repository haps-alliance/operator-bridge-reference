"""§4.2 of the authorization extension — the assertion profile, the subject
binding, and the 403 sub-order's temporal-last rule."""
from __future__ import annotations

import base64
import json

import pytest

from psi_discovery import signing
from psi_discovery.assertion import (
    ALG, CLOCK_ALLOWANCE_S, SCOPE, AuthorityRoot, AuthorizationExpired,
    AuthorizationInvalid, AuthorizationMissing, Claims, PeerAssertions, Registry,
    issue, sign_segments, validate,
)

ROOT_KEY = signing.private_key_from_scalar(int.from_bytes(b"a-root-authority-key!!!", "big"))
OTHER_KEY = signing.private_key_from_scalar(int.from_bytes(b"a-different-authoritykey", "big"))
ISS = "demo-authority"
REG = Registry(roots=(AuthorityRoot(iss=ISS, kid="r1", public_key=ROOT_KEY.public_key()),))
NOW = 1_735_689_600
WEEK = 7 * 24 * 3600


def mint(key=ROOT_KEY, *, iss=ISS, kid="r1", sub="alpha", jur=("FR", "INTL"),
         nbf=None, exp=None) -> str:
    return issue(key, iss=iss, kid=kid, sub=sub, jur=jur,
                 nbf=NOW - 10 if nbf is None else nbf,
                 exp=NOW + WEEK if exp is None else exp)


def check(compact, *, sender="alpha", key_identity="alpha", now=NOW, **kw) -> Claims:
    return validate(compact, sender=sender, key_identity=key_identity,
                    registry=REG, now=now, **kw)


def repack(compact: str, *, header=None, payload=None) -> str:
    """Re-sign a modified assertion, so tests probe validation and not the
    signature. Uses the module's own ES256 signer (low-s, 64-byte R||S), the
    same one `issue()` uses, rather than a hand-rolled signature."""
    h, p, _ = compact.split(".")

    def dec(s):
        return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))

    def enc(o):
        return base64.urlsafe_b64encode(
            json.dumps(o, separators=(",", ":"), sort_keys=True).encode()).rstrip(b"=").decode()

    nh, np_ = {**dec(h), **(header or {})}, {**dec(p), **(payload or {})}
    seg = f"{enc(nh)}.{enc(np_)}"
    return f"{seg}.{sign_segments(ROOT_KEY, seg)}"


def test_a_valid_assertion_round_trips() -> None:
    c = check(mint())
    assert c.sub == "alpha" and c.jur == {"FR", "INTL"} and c.scope == SCOPE


class TestProfile:
    def test_the_jose_spelling_is_required_not_the_rfc_9421_one(self) -> None:
        """The same primitive, two names. Copying §8's `ecdsa-p256-sha256` into a
        JOSE header produces a header every library rejects."""
        with pytest.raises(AuthorizationInvalid, match="alg must be"):
            check(repack(mint(), header={"alg": signing.ALG}))

    def test_crit_is_forbidden(self) -> None:
        with pytest.raises(AuthorizationInvalid, match="crit"):
            check(repack(mint(), header={"crit": ["exp"]}))

    def test_kid_selects_the_root_not_iss(self) -> None:
        with pytest.raises(AuthorizationInvalid, match="no recorded authority root"):
            check(repack(mint(), header={"kid": "unknown"}))

    def test_jur_must_be_an_array_never_a_delimited_string(self) -> None:
        """A space-joined value yields two codes on one implementation and one
        unusable code on another — and an unusable code is undeclarable by all."""
        with pytest.raises(AuthorizationInvalid, match="JSON array"):
            check(repack(mint(), payload={"jur": "FR INTL"}))

    def test_scope_is_matched_exactly_not_as_membership(self) -> None:
        with pytest.raises(AuthorizationInvalid, match="exactly"):
            check(repack(mint(), payload={"scope": f"{SCOPE} other-scope"}))

    def test_a_signature_from_an_unrecorded_key_is_refused(self) -> None:
        with pytest.raises(AuthorizationInvalid, match="does not verify"):
            check(mint(OTHER_KEY))

    def test_malformed_input_is_refused_rather_than_guessed(self) -> None:
        for bad in ("not.a.jws", "onlyonepart", "a.b", "a.b.c.d"):
            with pytest.raises(AuthorizationInvalid):
                check(bad)

    def test_a_high_s_signature_is_refused(self) -> None:
        """[hatm.v1.authz.ASSERTION_PROFILE]: 's MUST be in the lower half of
        the group order, as core auth.LOW_S requires, and a high-s signature is
        refused AUTHORIZATION_INVALID.'"""
        compact = mint()
        head, body, sig = compact.split(".")
        raw = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
        r, s = raw[:32], int.from_bytes(raw[32:], "big")
        assert s <= signing.HALF_ORDER, "issue() must already emit low-s"
        high = r + (signing.P256_ORDER - s).to_bytes(32, "big")
        high_sig = base64.urlsafe_b64encode(high).rstrip(b"=").decode()
        with pytest.raises(AuthorizationInvalid, match="does not verify"):
            check(f"{head}.{body}.{high_sig}")

    def test_a_der_encoded_signature_is_refused(self) -> None:
        """§4.2's serialization is fixed to the 64-byte R||S form; DER is a
        different byte length and is refused the same way a malformed
        signature would be."""
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
        compact = mint()
        head, body, sig = compact.split(".")
        raw = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"),
                                   int.from_bytes(raw[32:], "big"))
        der_sig = base64.urlsafe_b64encode(der).rstrip(b"=").decode()
        with pytest.raises(AuthorizationInvalid, match="does not verify"):
            check(f"{head}.{body}.{der_sig}")


class TestSubjectBinding:
    """[hatm.v1.authz.SUBJECT_BINDING] — the path that bypasses this profile in
    silence."""

    def test_a_peers_assertion_presented_by_someone_else_is_refused(self) -> None:
        """§4.3 hands every operator its peers' assertions, in every response it
        has ever received. Without this check a lapsed operator presents one,
        signs with its own correctly pinned key, and every other check passes."""
        peers = mint(sub="bravo")
        with pytest.raises(AuthorizationInvalid, match="SUBJECT_BINDING"):
            check(peers, sender="bravo", key_identity="alpha")

    def test_sub_must_equal_the_message_sender(self) -> None:
        with pytest.raises(AuthorizationInvalid, match="not the message sender"):
            check(mint(sub="alpha"), sender="bravo", key_identity="bravo")

    def test_sub_must_equal_the_identity_bound_to_the_signing_key(self) -> None:
        """Checking only the sender leaves the presented-peer path open."""
        with pytest.raises(AuthorizationInvalid, match="bound to the signing key"):
            check(mint(sub="alpha"), sender="alpha", key_identity="bravo")

    def test_iss_must_name_the_authority_that_signed_it(self) -> None:
        with pytest.raises(AuthorizationInvalid, match="does not name the authority"):
            check(repack(mint(), payload={"iss": "some-other-authority"}))


class TestTemporal:
    """Evaluated last, so the retryable code wins for a merely stale assertion."""

    def test_an_expired_assertion_is_retryable_not_invalid(self) -> None:
        with pytest.raises(AuthorizationExpired, match="may hold a newer"):
            check(mint(nbf=NOW - 2 * WEEK, exp=NOW - WEEK))

    def test_a_not_yet_valid_assertion_is_also_retryable(self) -> None:
        """The one case where a retry is guaranteed to succeed must not be final."""
        with pytest.raises(AuthorizationExpired, match="not yet valid"):
            check(mint(nbf=NOW + 3600, exp=NOW + WEEK))

    def test_the_same_sixty_second_allowance_as_timestamp_and_created(self) -> None:
        just_expired = mint(nbf=NOW - WEEK, exp=NOW - CLOCK_ALLOWANCE_S + 1)
        check(just_expired)                                   # inside the allowance
        with pytest.raises(AuthorizationExpired):
            check(mint(nbf=NOW - WEEK, exp=NOW - CLOCK_ALLOWANCE_S))

    def test_an_overlong_window_is_invalid_not_expired(self) -> None:
        """A structural fault, not a stale one — retrying cannot fix it."""
        with pytest.raises(AuthorizationInvalid, match="exceeds the annex maximum"):
            check(mint(nbf=NOW - 10, exp=NOW + 40 * 24 * 3600))

    def test_expiry_is_checked_after_binding(self) -> None:
        """The sub-order: an expired assertion for the WRONG subject is INVALID,
        because binding is evaluated first and its failure is not retryable."""
        with pytest.raises(AuthorizationInvalid):
            check(mint(sub="bravo", nbf=NOW - 2 * WEEK, exp=NOW - WEEK),
                  sender="bravo", key_identity="alpha")


def test_a_missing_assertion_has_its_own_code() -> None:
    for absent in (None, ""):
        with pytest.raises(AuthorizationMissing):
            check(absent)


class TestPeerRetention:
    """[hatm.v1.authz.PEER_RETAIN] — why the round-1 circularity does not deadlock."""

    def test_a_cold_pair_cannot_initiate(self) -> None:
        with pytest.raises(AuthorizationMissing, match="MUST NOT initiate"):
            PeerAssertions().jurisdictions("bravo", NOW)

    def test_a_retained_assertion_supplies_the_peer_half_of_m(self) -> None:
        store = PeerAssertions()
        store.record("bravo", check(mint(sub="bravo"), sender="bravo", key_identity="bravo"))
        assert store.jurisdictions("bravo", NOW) == {"FR", "INTL"}

    def test_retention_survives_a_refused_request(self) -> None:
        """Stage 3 validates the assertion before stage 8's SCOPE_MISMATCH, so a
        refusing party already holds it. Discarding it makes the pair alternate
        SCOPE_MISMATCH forever: roles swap and the refuser is the next initiator."""
        store = PeerAssertions()
        claims = check(mint(sub="bravo"), sender="bravo", key_identity="bravo")
        store.record("bravo", claims)          # recorded, then the request is refused
        assert store.jurisdictions("bravo", NOW) == {"FR", "INTL"}

    def test_a_newer_assertion_supersedes_an_older_one(self) -> None:
        store = PeerAssertions()
        old = check(mint(sub="bravo", jur=("FR", "INTL")), sender="bravo", key_identity="bravo")
        new = check(mint(sub="bravo", jur=("DE", "INTL"), exp=NOW + 2 * WEEK),
                    sender="bravo", key_identity="bravo")
        store.record("bravo", old)
        store.record("bravo", new)
        assert store.jurisdictions("bravo", NOW) == {"DE", "INTL"}

    def test_m_is_never_computed_from_an_expired_assertion(self) -> None:
        store = PeerAssertions()
        store.record("bravo", Claims(iss=ISS, sub="bravo", jur=frozenset({"FR"}),
                                     scope=SCOPE, nbf=NOW - 2 * WEEK, exp=NOW - WEEK))
        with pytest.raises(AuthorizationExpired):
            store.jurisdictions("bravo", NOW)


class TestSupersessionIsByIssuance:
    """`authz.PEER_RETAIN` holds the *current* assertion, and revocation is a
    narrower reissue. Choosing between them by `exp` makes the revocation lose
    to the thing it revokes."""

    def _claims(self, *, nbf, exp, jur):
        return Claims(iss="a", sub="peer", jur=frozenset(jur), scope="hatm-psi-exchange",
                      nbf=nbf, exp=exp)

    def test_a_narrower_reissue_supersedes_a_longer_predecessor(self) -> None:
        held = PeerAssertions()
        wide = self._claims(nbf=1000, exp=1000 + 30 * 86400, jur=("INTL", "US"))
        # §4.2's own worked revocation: a deliberately brief replacement.
        narrow = self._claims(nbf=2000, exp=2000 + 3600, jur=("INTL",))
        held.record("peer", wide)
        held.record("peer", narrow)
        assert held.jurisdictions("peer", 2500) == frozenset({"INTL"})

    def test_a_replayed_predecessor_does_not_widen_the_scope_again(self) -> None:
        held = PeerAssertions()
        wide = self._claims(nbf=1000, exp=1000 + 30 * 86400, jur=("INTL", "US"))
        narrow = self._claims(nbf=2000, exp=2000 + 3600, jur=("INTL",))
        held.record("peer", narrow)
        held.record("peer", wide)          # presented again, still validly signed
        assert held.jurisdictions("peer", 2500) == frozenset({"INTL"})
