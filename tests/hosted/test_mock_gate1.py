"""`testkit/mock_gate1.py`: the client published to whoever is joining.

Two concerns, and they do not overlap. The first is that the file itself carries
nothing a stranger should not be reading, checked here as text. The second is that
`verify_attestation` and `call` actually enforce what the module docstring claims —
authority, thumbprint and route checked out of band, never trusted from the document
being verified — which is proven here by trying each way of getting past them.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import pathlib
import re
import threading
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from psi_discovery import pairs, signing
from psi_discovery.mock import MockPeer
from psi_discovery.params import SharedParameters
from psi_discovery.party import Party
from psi_discovery.wire import from_rfc3339, to_rfc3339

import mock_server
from testkit import mock_gate1
from testkit.hosted import mock_client

ROOT = pathlib.Path(__file__).resolve().parents[2]


# -- naming, checked as text: no server needed ----------------------------------------

#: Straight from the hard rule this file exists to hold: none of these substrings, and
#: no `M0` through `M6`, anywhere in the published client -- case, comments and
#: docstrings included, because a stranger reads all three.
FORBIDDEN_SUBSTRINGS = (
    "psi-state", "psi_results", "resultstore", "hatm_psi/", "archive/v0",
    # Files and services an outside reader has never seen: a docstring that points at
    # one is a dangling reference for them and a small map of this repository for anyone.
    "gate1_negatives", "mock_gate1_kms", "kms", "serve_mock", "mock_client", "web.app",
    "mock_conformance", "mock_index", "fake_joiner", "gate1_cases",
)
#: Names, held as SHA-256 digests of the lower-cased word so that this file, which a
#: stranger can read as well, does not name them either. Matched as whole words.
FORBIDDEN_WORD_DIGESTS = frozenset({
    "b2b213c164044658d7e9ec9cf97cbbeb2f9e9ca9867b5092c3daa2d868830fe6",
    "6225d72125f42319d0611b7e5dc21272277299dc1038f51ff0d39cf36982ac84",
    "45611969da37f2b98cb5dd240cef9451eb5abaacb2f8e1896a8d776e3cc2386e",
    "b76aefa8fe4304f650962fb4af77b4db4b13d34ac9615391126027232ec16822",
    "f2f40ed74d5ca6c42916c38dc13ec23703253982d228572e2137b5c46ad46716",
    "8be402e550d72c69964ea33f486c04ba351be12a91eea32848ace22ac245db78",
    "b7c75032c320bb020d04f8837de76e62edc3ac9c869d2c02f89aa3035c411283",
})
_MILESTONE_RE = re.compile(r"\bM[0-6]\b")


def test_the_published_client_names_nothing_internal() -> None:
    """A name, a milestone number or an internal collection leaking into this file is
    not a style problem: it tells a stranger about infrastructure they have no reason
    to see. Checked as text so a comment or a docstring is covered as much as code."""
    source = (ROOT / "testkit" / "mock_gate1.py").read_text(encoding="utf-8")
    offenders = [s for s in FORBIDDEN_SUBSTRINGS if s in source.lower()]
    assert not offenders, f"testkit/mock_gate1.py names internal terms: {offenders}"
    named = sorted(word for word in set(re.findall(r"[a-z0-9]+", source.lower()))
                   if hashlib.sha256(word.encode()).hexdigest() in FORBIDDEN_WORD_DIGESTS)
    assert not named, f"testkit/mock_gate1.py names someone it must not: {named}"
    milestones = _MILESTONE_RE.findall(source)
    assert not milestones, f"testkit/mock_gate1.py names a milestone: {milestones}"


# -- _print_record: the suffix a joiner actually sees, pure -----------------------------

def test_the_published_client_prints_timings_when_present(capsys) -> None:
    mock_gate1._print_record({"cycle": 1, "mock_role": "initiator", "outcome": "OK",
                              "count_mock": 3, "count_subject": 3, "canary_ok": True,
                              "mock_declared": 7, "round1_ms": 120, "round3_ms": 80})
    printed = capsys.readouterr().out
    assert "declared=7" in printed
    assert "round1=120ms round3=80ms" in printed

    mock_gate1._print_record({"cycle": 2, "mock_role": "initiator", "outcome": "UNKNOWN",
                              "count_mock": None, "count_subject": None, "canary_ok": None,
                              "mock_declared": None})
    printed = capsys.readouterr().out
    assert "declared=" not in printed
    assert "round1=" not in printed and "round3=" not in printed


# -- verify_attestation: constructed documents, no server needed ----------------------

def _peer(authority: str = "mock.test:443") -> MockPeer:
    party = Party("refmock", params=SharedParameters(), cap=400)
    return MockPeer(party=party, signing_key=ec.generate_private_key(ec.SECP256R1()),
                    authority=authority, clock=lambda: int(time.time()))


def _valid_document(peer: MockPeer, *, subject: str = "joiner",
                    subject_keyid: str = "placeholder-subject-keyid",
                    now: int | None = None) -> tuple[bytes, dict]:
    """A signed attestation body and headers, built exactly the way `serve_mock.py`
    builds one, without a socket -- these tests are about what `verify_attestation`
    does with the bytes, not about the routing that produces them."""
    now = int(time.time()) if now is None else now
    body = mock_client.attestation_body(peer, route=mock_client.ATTESTATION_PATH,
                                        subject=subject, subject_keyid=subject_keyid,
                                        records=[], now=now)
    headers = mock_client.signed_response(peer, method="POST", path=mock_client.ATTESTATION_PATH,
                                          body=body, status=200, created=now)
    return body, headers


def test_verify_refuses_a_flipped_byte() -> None:
    """The signature covers every byte of the body; changing one byte must be
    indistinguishable from forging the whole thing. Flipped inside `mock.operator_id`,
    which no other check in `verify_attestation` inspects, so only a missing
    signature check -- not some earlier, unrelated one -- could let this through.
    """
    peer = _peer()
    body, headers = _valid_document(peer)
    marker = b"refmock"
    assert marker in body, "the fixture no longer names the operator id this way"
    index = body.index(marker)
    flipped = bytearray(body)
    flipped[index] ^= 0x20                      # 'r' <-> 'R': still valid JSON
    assert json.loads(bytes(flipped)), "the flip must not break JSON syntax"

    with pytest.raises(mock_gate1.VerificationFailed):
        mock_gate1.verify_attestation(bytes(flipped), headers, mock_authority=peer.authority,
                                      thumbprint=peer.keyid, jwks=peer.jwks())


def test_verify_refuses_another_thumbprint() -> None:
    """A JWKS containing a key matching the *wrong* thumbprint must not be enough on
    its own. `mock.keyid` is tampered to also claim the other key's thumbprint (still
    genuinely signed by the mock's real key), so step (4) agrees with the wrong
    thumbprint and only the signature's own claimed `keyid` is left to catch it.
    """
    peer = _peer()
    other_key = ec.generate_private_key(ec.SECP256R1())
    other_thumbprint = signing.jwk_thumbprint(other_key.public_key())
    now = int(time.time())
    body, _headers = _valid_document(peer, now=now)

    tampered = json.loads(body)
    tampered["mock"]["keyid"] = other_thumbprint
    tampered_body = json.dumps(tampered, separators=(",", ":"), sort_keys=True).encode()
    headers = mock_client.signed_response(peer, method="POST", path=mock_client.ATTESTATION_PATH,
                                          body=tampered_body, status=200, created=now)

    jwks = peer.jwks()
    jwks["keys"].append(signing.jwks_entry(other_key.public_key()))

    with pytest.raises(mock_gate1.VerificationFailed):
        mock_gate1.verify_attestation(tampered_body, headers, mock_authority=peer.authority,
                                      thumbprint=other_thumbprint, jwks=jwks)


def test_verify_refuses_a_body_naming_another_authority_or_route() -> None:
    """Both are checked against a value supplied by the caller, verified out of band
    -- never against what the document under test says about itself."""
    peer = _peer(authority="a.test:443")
    body, headers = _valid_document(peer)
    with pytest.raises(mock_gate1.VerificationFailed):
        mock_gate1.verify_attestation(body, headers, mock_authority="b.test:443",
                                      thumbprint=peer.keyid, jwks=peer.jwks())

    # A body naming a route this tool does not know, re-signed with the mock's own
    # key so only the route -- never the signature -- is what fails here.
    now = int(time.time())
    bad = json.loads(body)
    bad["route"] = "/hatm-mock/v1/unknown-route"
    bad_body = json.dumps(bad, separators=(",", ":"), sort_keys=True).encode()
    bad_headers = mock_client.signed_response(peer, method="POST", path=bad["route"],
                                              body=bad_body, status=200, created=now)
    with pytest.raises(mock_gate1.VerificationFailed):
        mock_gate1.verify_attestation(bad_body, bad_headers, mock_authority=peer.authority,
                                      thumbprint=peer.keyid, jwks=peer.jwks())


# -- the CLI end to end: a real socket -------------------------------------------------

def _write_jwks(tmp_path, peer: MockPeer, name: str = "jwks.json") -> str:
    path = tmp_path / name
    path.write_text(json.dumps(peer.jwks()))
    return str(path)


def test_the_saved_body_is_the_bytes_received(tmp_path, monkeypatch) -> None:
    """`--save` writes what came back over the wire. A CLI that saved
    `json.dumps(json.loads(raw.body))` instead would still *look* right printed out --
    same keys, same values -- while changing whitespace and key order, which is
    already enough to make the saved copy fail its own later `verify`."""
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    key_path = tmp_path / "joiner.pem"
    key_path.write_text(mock_server.pem(joiner_key))

    captured: dict = {}
    real_call = mock_gate1.call

    def spy(*args, **kwargs):
        raw = real_call(*args, **kwargs)
        captured["raw"] = raw
        return raw

    monkeypatch.setattr(mock_gate1, "call", spy)

    prefix = str(tmp_path / "evidence")
    with mock_server.running(tmp_path, joiners={"joiner": joiner_key}) as (peer, port):
        exit_code = mock_gate1.main([
            "attestation", "--mock-url", f"http://127.0.0.1:{port}",
            "--mock-authority", peer.authority, "--operator-id", "joiner",
            "--signing-key-file", str(key_path), "--save", prefix,
            "--allow-loopback-http"])

    assert exit_code == 0
    assert captured["raw"].status == 200
    saved_body = pathlib.Path(f"{prefix}.body").read_bytes()
    assert saved_body == captured["raw"].body

    saved_headers = json.loads(pathlib.Path(f"{prefix}.headers.json").read_text())
    assert saved_headers["signature-input"] == captured["raw"].headers["signature-input"]
    assert saved_headers["signature"] == captured["raw"].headers["signature"]

    exit_code = mock_gate1.main([
        "verify", "--body", f"{prefix}.body", "--headers", f"{prefix}.headers.json",
        "--mock-authority", peer.authority, f"--thumbprint={peer.keyid}",
        "--jwks-file", _write_jwks(tmp_path, peer)])
    assert exit_code == 0


def test_the_client_refuses_plain_http_off_loopback_and_any_redirect(tmp_path) -> None:
    """`api.TLS`-style discipline for a tool that runs on someone's laptop rather than
    behind this repository's own outbound checks: nothing here enforces https except
    this function, so it has to refuse both an insecure endpoint and a redirect that
    could quietly send the request somewhere else entirely."""
    signer = mock_gate1.PemSigner(ec.generate_private_key(ec.SECP256R1()))

    with pytest.raises(mock_gate1.VerificationFailed):
        mock_gate1.call(signer, mock_url="http://example.test", mock_authority="example.test:80",
                        path=mock_client.ATTESTATION_PATH, body=b"", now=int(time.time()))

    import http.server

    class Redirecting(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
            self.end_headers()

        def log_message(self, *_args) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Redirecting)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(mock_gate1.VerificationFailed):
            mock_gate1.call(signer, mock_url=f"http://127.0.0.1:{port}", mock_authority="whatever:1",
                            path="/anything", body=b"", now=int(time.time()),
                            allow_loopback_http=True)
    finally:
        server.shutdown()
        server.server_close()


def test_the_client_waits_longer_than_the_hosting_ceiling() -> None:
    """The mock's own address cuts any request at 60 s, so this client must wait
    longer than that: an answer arriving at 60 s is then the mock's own, never this
    client giving up first."""
    default = inspect.signature(mock_gate1.call).parameters["timeout_s"].default
    assert default > 60


# -- two copies of one fact ------------------------------------------------------------

def test_the_client_and_the_mock_agree_on_the_format_and_the_routes() -> None:
    """The published client cannot import the mock's constants — its readers do not
    have that file — so the format tag and the routes are written down twice. Two
    copies of a fact drift unless something compares them."""
    assert mock_gate1.ATTESTATION_FORMAT == mock_client.ATTESTATION_FORMAT
    assert mock_gate1.KEYID_DIGEST_PREFIX == mock_client.KEYID_DIGEST_PREFIX
    assert mock_gate1.ATTESTATION_PATH == mock_client.ATTESTATION_PATH
    assert set(mock_gate1.KNOWN_ROUTES) == set(mock_client.TEST_ROUTES)
    assert mock_gate1.OUTCOMES == mock_client.OUTCOMES


@pytest.mark.parametrize("bad", ["headers", "jwks"])
def test_unreadable_evidence_is_refused_not_a_traceback(tmp_path, capsys, bad) -> None:
    """Whoever runs `verify` on a join request is checking somebody else's files, and
    a garbled JWKS file must be refused exactly like garbled evidence -- not raise
    where the other case already returns cleanly.
    """
    body = tmp_path / "evidence.body"
    body.write_bytes(b"{}")
    headers = tmp_path / "evidence.headers.json"
    headers.write_text("this is not json" if bad == "headers" else json.dumps({}))
    jwks_file = tmp_path / "jwks.json"
    if bad == "jwks":
        jwks_file.write_text("this is not json either")
    jwks_arg = str(jwks_file) if bad == "jwks" else str(tmp_path / "absent.json")

    code = mock_gate1.main(["verify", "--body", str(body), "--headers", str(headers),
                            "--mock-authority", "mock.test:443", "--thumbprint=abc",
                            "--jwks-file", jwks_arg])
    assert code == 1
    assert capsys.readouterr().err.startswith("REFUSED:")


def test_a_bad_signing_key_is_reported_not_raised(tmp_path, capsys) -> None:
    """`load_pem_signer` raises `ValueError` -- it is library code a wrapper may call
    with its own key source -- and the CLI edge is what turns that into a reported
    error and exit code 1, never a raised exception out of `main`."""
    bad_key = tmp_path / "not-a-key.pem"
    bad_key.write_text("this is not a PEM file")
    code = mock_gate1.main(["attestation", "--mock-url", "https://mock.test",
                            "--mock-authority", "mock.test:443", "--operator-id", "joiner",
                            "--signing-key-file", str(bad_key)])
    assert code == 1
    assert capsys.readouterr().err.startswith("error:")


def test_a_sponsor_can_tie_the_evidence_to_the_key_it_verified(tmp_path, capsys) -> None:
    """The attestation names its subject by digest, so a join request never carries a
    thumbprint; a sponsor, who holds the thumbprint, checks the two agree. The digest is
    computed on both sides of a publication boundary, so the two copies are compared."""
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    joiner_thumbprint = signing.jwk_thumbprint(joiner_key.public_key())
    assert mock_gate1.keyid_digest(joiner_thumbprint) == mock_client.keyid_digest(joiner_thumbprint)

    key_path = tmp_path / "joiner.pem"
    key_path.write_text(mock_server.pem(joiner_key))
    prefix = str(tmp_path / "evidence")
    with mock_server.running(tmp_path, joiners={"joiner": joiner_key}) as (peer, port):
        assert mock_gate1.main([
            "attestation", "--mock-url", f"http://127.0.0.1:{port}",
            "--mock-authority", peer.authority, "--operator-id", "joiner",
            "--signing-key-file", str(key_path), "--save", prefix, "--allow-loopback-http"]) == 0
        jwks = tmp_path / "jwks.json"
        jwks.write_text(json.dumps(peer.jwks()))
    verify = ["verify", "--body", f"{prefix}.body", "--headers", f"{prefix}.headers.json",
              "--mock-authority", peer.authority, f"--thumbprint={peer.keyid}",
              "--jwks-file", str(jwks)]
    assert mock_gate1.main(verify + [f"--subject-thumbprint={joiner_thumbprint}"]) == 0
    capsys.readouterr()
    assert mock_gate1.main(verify + [f"--subject-thumbprint={peer.keyid}"]) == 1
    assert "another key" in capsys.readouterr().err


# -- request-exchange, over two real sockets -------------------------------------------

class _SharedClock:
    """One clock for `mock_gate1`'s own `time.time`/`time.sleep` and both served
    peers, so `--wait`'s jump to `send_at` never drifts from what the peers see."""

    def __init__(self, now: int) -> None:
        self.now = float(now)

    def time(self) -> float:
        return self.now

    def int_now(self) -> int:
        return int(self.now)

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def test_request_exchange_waits_for_the_send_time_then_saves_the_answer(
        tmp_path, monkeypatch) -> None:
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    mock_key = ec.generate_private_key(ec.SECP256R1())
    mock_keyid = signing.jwk_thumbprint(mock_key.public_key())
    clock = _SharedClock(1_735_689_600)

    joiner_peer = MockPeer(party=Party("joiner", params=SharedParameters(), cap=400,
                                       peer_caps={"refmock": 400}),
                           signing_key=joiner_key, authority="", clock=clock.int_now)
    joiner_peer.pinned[mock_keyid] = mock_key.public_key()
    joiner_peer.key_owner[mock_keyid] = "refmock"

    with mock_server.serving(joiner_peer) as joiner_port:
        joiner_endpoint = f"http://127.0.0.1:{joiner_port}/hatm/v1/"
        key_path = tmp_path / "joiner.pem"
        key_path.write_text(mock_server.pem(joiner_key))

        with mock_server.running(
                tmp_path, joiners={"joiner": joiner_key}, endpoints={"joiner": joiner_endpoint},
                clock=clock.int_now, transport=mock_client.requests_transport) as (peer, port):
            peer.party.craft = joiner_peer.party.craft = [("830800fffffffff", 20_000.0)]
            cycle, send_at, _closes = mock_client.choose_cycle(
                clock.int_now(), "refmock", "joiner", pairs.DEFAULT_INTERVAL_S)
            assert clock.int_now() < send_at, "the wait below would not be exercised otherwise"
            monkeypatch.setattr(mock_gate1.time, "time", clock.time)
            monkeypatch.setattr(mock_gate1.time, "sleep", clock.sleep)

            prefix = str(tmp_path / "evidence")
            exit_code = mock_gate1.main([
                "request-exchange", "--mock-url", f"http://127.0.0.1:{port}",
                "--mock-authority", peer.authority, "--operator-id", "joiner",
                "--signing-key-file", str(key_path), "--wait", "--save", prefix,
                "--allow-loopback-http"])

    assert exit_code == 0
    assert clock.int_now() >= send_at
    saved = json.loads(pathlib.Path(f"{prefix}.body").read_text())
    assert saved["status"] == "completed"
    assert saved["records"][0]["cycle"] == cycle

    exit_code = mock_gate1.main([
        "verify", "--body", f"{prefix}.body", "--headers", f"{prefix}.headers.json",
        "--mock-authority", peer.authority, f"--thumbprint={peer.keyid}",
        "--jwks-file", _write_jwks(tmp_path, peer)])
    assert exit_code == 0


# -- format /2 and the four checks: constructed evidence, no server needed ----------------

def _signed(peer: MockPeer, document: dict) -> tuple[bytes, dict]:
    """`document` signed as the mock signs one: its route as `@path`, `issued_at` as
    the signature's `created`."""
    now = int(time.time())
    body = json.dumps({**document, "issued_at": to_rfc3339(now)}, separators=(",", ":"),
                      sort_keys=True).encode()
    return body, mock_client.signed_response(peer, method="POST", path=document["route"],
                                             body=body, status=200, created=now)


def _evidence(peer: MockPeer, subject: str = "alpha", *, health: str = "pass",
              responder: str | None = "pass", roles=("initiator", "responder"), reported=(1, 2),
              late=(), legacy: bool = False) -> dict:
    """One operator's evidence in one document: an `OK` record in each of `roles` (cycles
    1, 2, ...), a health run, a responder run (`None`: none), and an agreeing report for
    each cycle in `reported` -- blind, except for the cycles in `late`, reported after an
    attestation of them."""
    document = mock_client.attestation_document(peer, route=mock_client.ATTESTATION_PATH,
                                                subject=subject, subject_keyid="k", records=[],
                                                now=0)
    document["records"] = [{"pair_id": f"{subject}~refmock", "cycle": cycle, "outcome": "OK",
                            "mock_role": role} for cycle, role in enumerate(roles, start=1)]
    document["health"] = {"verdict": health, "checked_at": "2026-09-23T00:00:00Z", "rows": []}
    if responder is not None:
        document["responder"] = {"verdict": responder, "completed_at": "2026-09-23T01:00:00Z",
                                 "rows": []}
    document["reports"] = [{"cycle": cycle, "agrees": True,
                            "reported_after_attestation": cycle in late} for cycle in reported]
    if legacy:
        for section in ("health", "responder", "faults", "reports"):
            del document[section]
        document["attestation"] = "hatm-mock-gate1/1"
    return document


def _gate1(tmp_path, peer: MockPeer, operator: str, *documents: dict, extra=()) -> int:
    folder = tmp_path / operator
    folder.mkdir()
    for number, document in enumerate(documents):
        body, headers = _signed(peer, document)
        (folder / f"evidence{number}.body").write_bytes(body)
        (folder / f"evidence{number}.headers.json").write_text(json.dumps(headers))
    return mock_gate1.main(["gate1", "--dir", str(folder), "--mock-authority", peer.authority,
                            f"--thumbprint={peer.keyid}", "--jwks-file",
                            _write_jwks(tmp_path, peer), *extra])


@pytest.mark.parametrize("attestation,accepted", [
    ("hatm-mock-gate1/1", True), ("hatm-mock-gate1/2", True),
    ("hatm-mock-gate1/3", False), ("hatm-mock-gate1/", False)])
def test_verify_accepts_both_formats_and_refuses_a_third(attestation, accepted) -> None:
    peer = _peer()
    body, headers = _signed(peer, {**_evidence(peer), "attestation": attestation})

    def verify() -> dict:
        return mock_gate1.verify_attestation(body, headers, mock_authority=peer.authority,
                                             thumbprint=peer.keyid, jwks=peer.jwks())

    if accepted:
        assert verify()["attestation"] == attestation
    else:
        with pytest.raises(mock_gate1.VerificationFailed):
            verify()


def test_verify_refuses_a_malformed_section() -> None:
    peer = _peer()
    body, headers = _signed(peer, {**_evidence(peer), "reports": {"cycle": 1}})
    with pytest.raises(mock_gate1.VerificationFailed, match="reports"):
        mock_gate1.verify_attestation(body, headers, mock_authority=peer.authority,
                                      thumbprint=peer.keyid, jwks=peer.jwks())


def test_gate1_refuses_evidence_from_another_operators_directory(tmp_path, capsys) -> None:
    """Evidence that passes every check still belongs to the operator it names, and CI
    reads the operator off the directory: `reports/gate1/<operator_id>/`."""
    peer = _peer()
    assert _gate1(tmp_path, peer, "alpha", _evidence(peer, "alpha")) == 0
    capsys.readouterr()
    assert _gate1(tmp_path, peer, "bravo", _evidence(peer, "alpha")) == 1
    assert "another operator" in capsys.readouterr().err


LEGACY = ("--accept-format", "hatm-mock-gate1/1")


@pytest.mark.parametrize("change,extra,exit_code", [
    ({}, (), 0),
    ({"health": "fail"}, (), 1),                              # check 1
    ({"roles": ("initiator",)}, (), 1),                       # check 2
    ({"roles": ("responder",)}, (), 1),
    ({"reported": (1,)}, (), 1),                              # check 4
    ({"late": (2,)}, (), 0),                                  # one blind report is enough
    ({"late": (1, 2)}, (), 1),                                # but one there must be
    ({"legacy": True}, LEGACY, 0),                            # check 2 alone, for /1
    ({"legacy": True, "roles": ("initiator",)}, LEGACY, 1),
    ({"legacy": True}, (), 1),                                # /1 only when accepted
])
def test_gate1_needs_checks_one_two_four_in_this_release_and_two_alone_for_legacy(
        tmp_path, capsys, change, extra, exit_code) -> None:
    peer = _peer()
    assert _gate1(tmp_path, peer, "alpha", _evidence(peer, **change), extra=extra) == exit_code
    if not change:
        assert capsys.readouterr().out.splitlines() == [
            "check 1 health: satisfied", "check 2 exchange: satisfied",
            "check 3 responder: satisfied", "check 4 reports: satisfied"]


@pytest.mark.parametrize("responder,shown", [("fail", "not satisfied"), (None, "not attested")])
def test_gate1_needs_check_three_now(tmp_path, capsys, responder, shown) -> None:
    """The responder run is Gate 1's third item: a directory without a passing one does
    not pass, whether its run failed or it never had one."""
    peer = _peer()
    assert _gate1(tmp_path, peer, "alpha", _evidence(peer, responder=responder)) == 1
    assert f"check 3 responder: {shown}" in capsys.readouterr().out.splitlines()


def test_conformance_wait_follows_next_at_and_echoes_the_run_id(tmp_path, monkeypatch,
                                                                capsys) -> None:
    """`--wait` calls again at each `next_at` -- never sooner -- with the `run_id` the first
    answer gave, prints each cycle to report, and saves the completed document only."""
    import fake_joiner

    fake = fake_joiner.world()
    key_path = tmp_path / "joiner.pem"
    key_path.write_text(mock_server.pem(fake.key))
    bodies, called_at = [], []

    def in_process(signer, *, mock_url, mock_authority, path, body, now, **_kwargs):
        bodies.append(json.loads(body))
        called_at.append(fake.clock())
        headers = mock_server.signed_headers(fake.key, method="POST", path=path, body=body,
                                             authority=mock_authority, now=fake.clock())
        answer = fake.interface.handle("POST", path, headers, body)
        return mock_gate1.Raw(answer.status, {k.lower(): v for k, v in answer.headers.items()},
                              answer.body)

    monkeypatch.setattr(mock_gate1, "call", in_process)
    monkeypatch.setattr(mock_gate1.time, "time", lambda: float(fake.clock()))
    monkeypatch.setattr(mock_gate1.time, "sleep", lambda s: fake.clock.advance(int(s)))
    prefix = str(tmp_path / "run")
    assert mock_gate1.main(["conformance", "--suite", "responder", "--accept-alerts", "--wait",
                            "--mock-url", "http://127.0.0.1:9", "--mock-authority",
                            fake.mock.authority, "--operator-id", "joiner", "--signing-key-file",
                            str(key_path), "--save", prefix, "--allow-loopback-http"]) == 0
    first = json.loads(pathlib.Path(f"{prefix}.body").read_text())
    assert first["status"] == "completed" and first["responder"]["verdict"] == "pass"
    run_id = first["run_id"]
    assert "run_id" not in bodies[0] and all(b["run_id"] == run_id for b in bodies[1:])
    out = capsys.readouterr().out
    assert out.count("report_now: ") == 3 and len(bodies) > 3
    answers = [line for line in out.splitlines() if " next_at=" in line]
    for (line, at) in zip(answers, called_at[1:]):
        assert at >= from_rfc3339(line.split(" next_at=")[1].split()[0]), line


def test_gate1_asks_no_report_of_a_legacy_record(tmp_path) -> None:
    """A first-format document carries records and could not carry reports: check 4 reads
    the records of current-format documents only, so older evidence beside newer passes."""
    peer = _peer()
    legacy = {**_evidence(peer, legacy=True), "records": [
        {"pair_id": "alpha~refmock", "cycle": 9, "outcome": "OK", "mock_role": "initiator"}]}
    assert _gate1(tmp_path, peer, "alpha", legacy, _evidence(peer), extra=LEGACY) == 0
