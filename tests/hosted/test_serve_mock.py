"""`testkit/hosted/serve_mock.py`: the hosted conformance target, and what it refuses.

The mock is the thing every joiner's Gate 1 is measured against, so the failures
that matter here are the ones that would look like the *joiner's* fault: a second
instance that does not have the session, a bind address a container cannot be
reached on, a pinned key whose thumbprint was typed rather than computed. Each of
those presents at the far end as `SESSION_UNKNOWN`, a timeout, or a blanket
`KEY_UNKNOWN`, with nothing in the message pointing back here.
"""
from __future__ import annotations

import json
import pathlib
import re

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from psi_discovery import pairs, signing
from psi_discovery.params import SharedParameters

import mock_server
from testkit import mock_gate1
from testkit.hosted import mock_client, serve_mock
from testkit.hosted.serve_mock import (FILLER_HEIGHTS_M, FILLER_RINGS, FLEET_POSITIONS, JWKS_PATH,
                                       MAX_SESSIONS, RECORD_CYCLES, SESSION_GRACE_S,
                                       MockConfigError, build_peer, describe, filler_count,
                                       filler_craft, load_signing_key, make_server, prune)


@pytest.fixture()
def environ(tmp_path):
    key_file = tmp_path / "mock.pem"
    key_file.write_text(mock_server.pem(ec.generate_private_key(ec.SECP256R1())))
    # A small cap so a test that does not ask for a specific one still gets today's
    # tiny mock rather than `DEFAULT_CAP`'s couple of hundred filler craft.
    return {"MOCK_AUTHORITY": "mock.example:443",
            "MOCK_SIGNING_KEY_FILE": str(key_file), "MOCK_CAP": "6"}


def test_it_serves_with_no_registered_joiner(environ):
    """An address with nobody registered yet still answers `/health`. Refusing to
    start would make the mock unreachable exactly when a joiner is trying to find
    out whether it is up."""
    peer = build_peer(environ)
    assert peer.party.operator_id == "refmock"
    assert peer.key_owner == {}


def test_authority_has_no_default(environ):
    del environ["MOCK_AUTHORITY"]
    with pytest.raises(MockConfigError, match="MOCK_AUTHORITY"):
        build_peer(environ)


@pytest.mark.parametrize("operator_id", ["operator-a", "alpha", "mock", "xrefmock"])
def test_it_refuses_to_run_under_an_id_that_is_not_a_mock_id(environ, operator_id):
    """The conformance target signing as a real operator would hand a signature under
    that operator's identity to anyone who can reach it. The rule is a prefix, not a
    list of operators, so it covers the ones that join after this file was written."""
    environ["MOCK_OPERATOR_ID"] = operator_id
    with pytest.raises(MockConfigError, match="MOCK_OPERATOR_ID .* must start with 'refmock'"):
        build_peer(environ)


def test_the_second_identity_is_held_to_the_same_rule(environ, tmp_path):
    joiner = ec.generate_private_key(ec.SECP256R1())
    small = {**_small_environ(environ, tmp_path, joiner), "MOCK_SMALL_OPERATOR_ID": "alpha"}
    with pytest.raises(MockConfigError, match="MOCK_SMALL_OPERATOR_ID .* must start with 'refmock'"):
        build_peer(small)


def test_the_default_ids_and_another_mock_id_are_accepted(environ, tmp_path):
    joiner = ec.generate_private_key(ec.SECP256R1())
    peer = build_peer(_small_environ(environ, tmp_path, joiner))
    assert (peer.party.operator_id, peer.small.party.operator_id) == ("refmock", "refmock-small")
    environ["MOCK_OPERATOR_ID"] = "refmock-staging"
    assert build_peer(environ).party.operator_id == "refmock-staging"


def test_two_key_sources_are_refused(environ, tmp_path):
    environ["MOCK_SIGNING_KEY_PEM"] = mock_server.pem(ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(MockConfigError, match="set one"):
        build_peer(environ)


def test_no_key_is_refused():
    with pytest.raises(MockConfigError, match="no signing key"):
        load_signing_key({})


def test_a_key_off_the_curve_is_refused(tmp_path):
    """ES256 over P-256 is the whole profile; a P-384 key would sign happily here
    and verify nowhere."""
    path = tmp_path / "wrong.pem"
    path.write_text(mock_server.pem(ec.generate_private_key(ec.SECP384R1())))
    with pytest.raises(MockConfigError, match="P-256"):
        load_signing_key({"MOCK_SIGNING_KEY_FILE": str(path)})


def test_a_registered_thumbprint_is_computed_not_configured(environ, tmp_path):
    joiner = ec.generate_private_key(ec.SECP256R1())
    peers = tmp_path / "peers.json"
    peers.write_text(json.dumps(
        [{"operator_id": "joiner", "public_key_pem": mock_server.public_pem(joiner), "cap": 400}]))
    environ["MOCK_PEERS_FILE"] = str(peers)

    peer = build_peer(environ)
    expected = signing.jwk_thumbprint(joiner.public_key())
    assert peer.key_owner == {expected: "joiner"}
    assert peer.pinned[expected].public_numbers() == joiner.public_key().public_numbers()
    assert peer.party.peer_caps["joiner"] == 400


def test_a_joiner_missing_its_cap_is_refused(environ, tmp_path):
    """`Party.peer_caps` has no source but this file while the index is private, and
    a missing cap is a pair that refuses every declaration it receives."""
    peers = tmp_path / "peers.json"
    peers.write_text(json.dumps([{"operator_id": "joiner", "public_key_pem": "x"}]))
    environ["MOCK_PEERS_FILE"] = str(peers)
    with pytest.raises(MockConfigError, match="cap"):
        build_peer(environ)


def test_the_declared_cells_are_the_published_positions(environ):
    """What `describe` prints is what a joiner plants against. If the fleet moves,
    this test moves with it — deliberately, because the address and the cells are
    published together."""
    import h3
    params = SharedParameters()
    environ["MOCK_CAP"] = "6"                    # too small for even one filler craft
    peer = build_peer(environ)
    expected = [h3.latlng_to_cell(lat, lon, params.h3_resolution)
                for lat, lon, _ in FLEET_POSITIONS]
    assert [cell for cell, _ in peer.party.craft] == expected
    assert [row["cell"] for row in describe(peer)["declared_cells"]] == expected
    assert describe(peer)["keyid"] == peer.keyid


def test_it_binds_where_a_container_can_be_reached(environ):
    """⚠️ The reference's own `mock.serve` binds `127.0.0.1`. A Cloud Run container
    that does so never receives a request and fails its health check with nothing in
    the log to say why — so the bind address is asserted, not assumed, and `/health`
    is fetched over a real socket to prove the wrapper passes bytes through."""
    peer = build_peer(environ)
    default = make_server(peer, port=0)
    try:
        assert default.server_address[0] == "0.0.0.0"
    finally:
        default.server_close()

    with mock_server.serving(peer, host="0.0.0.0") as port:
        status, _headers, body = mock_server.unsigned(port, "GET", "/hatm/v1/health")
    assert status == 200
    assert json.loads(body)["params_digest"] == SharedParameters().params_digest()


# -- the cap, which a joiner has to be told -------------------------------------------

def test_the_cap_is_chosen_and_published(environ) -> None:
    """Left to `Party`'s default the mock's cap would be a library constant nobody
    picked, and a joiner records our cap in its own `peer_caps` to size what it will
    accept — so it is set explicitly and it is on the line `describe` prints."""
    peer = build_peer(environ)
    assert describe(peer)["cap"] == peer.party.cap

    environ["MOCK_CAP"] = "512"
    assert build_peer(environ).party.cap == 512

    environ["MOCK_CAP"] = "not a number"
    with pytest.raises(MockConfigError, match="MOCK_CAP"):
        build_peer(environ)


# -- filler: the declaration filled to the cap, like any real peer's -----------------

def test_filler_is_deterministic_sorted_and_above_every_craft() -> None:
    """Two calls agree, every filler height clears every operating altitude, and no
    filler `(cell, band)` can be confused with a published craft's."""
    from psi_discovery.element import band_index
    import h3

    params = SharedParameters()
    count = 37
    first = filler_craft(params.h3_resolution, count)
    assert first == filler_craft(params.h3_resolution, count)
    assert len(first) == count
    assert all(height >= 60_000.0 for _cell, height in first)

    cells_in_order = list(dict.fromkeys(cell for cell, _height in first))
    assert cells_in_order == sorted(cells_in_order), "cell-major order must be sorted"

    published_bands = {(h3.latlng_to_cell(lat, lon, params.h3_resolution),
                        band_index(height, params)) for lat, lon, height in FLEET_POSITIONS}
    filler_bands = {(cell, band_index(height, params)) for cell, height in first}
    assert not (published_bands & filler_bands)


def test_filler_refuses_a_count_it_cannot_supply() -> None:
    """`size.NO_TRUNCATION`'s reasoning applies here too: asking for more filler than
    the neighbourhood can supply is an incident, never a silently shorter list."""
    import h3

    params = SharedParameters()
    cells = {cell for lat, lon, _h in FLEET_POSITIONS
            for cell in h3.grid_disk(h3.latlng_to_cell(lat, lon, params.h3_resolution),
                                     FILLER_RINGS)}
    supply = len(cells) * len(FILLER_HEIGHTS_M)
    with pytest.raises(MockConfigError, match=str(supply)):
        filler_craft(params.h3_resolution, supply + 1)


@pytest.mark.parametrize("cap", [400, 401, 10_000, 7])
def test_the_mock_fills_its_declaration_to_its_cap_and_never_past_it(environ, cap) -> None:
    """`Party.declaration` is the reference's own builder, so the bound is checked
    against what it actually reports, never against arithmetic re-derived here. Cycle
    1 spans two hour buckets -- the case a fixed two-band declaration must fit inside.
    """
    environ["MOCK_CAP"] = str(cap)
    peer = build_peer(environ)
    declared, _binding, _withheld = peer.party.declaration("joiner", 1, 0)
    assert len(declared) <= cap
    assert len(declared) > cap - 2


def test_a_planted_match_still_matches_exactly_the_published_craft(environ, tmp_path) -> None:
    """A joiner planting one craft at a published position matches that craft's own
    two bucket-elements plus the canary, whatever else a filled mock also declares. A
    craft at a cell filler itself occupies, but at an ordinary operating height, still
    matches only the canary -- which is what a filler height astray into a real band
    would break first.
    """
    import h3

    joiner_key = ec.generate_private_key(ec.SECP256R1())
    environ["MOCK_PEERS_FILE"] = mock_server.peers_file(tmp_path, [
        {"operator_id": "joiner", "public_key_pem": mock_server.public_pem(joiner_key),
         "cap": 400}])
    environ["MOCK_CAP"] = "400"
    params = SharedParameters()
    lat, lon, published_height = FLEET_POSITIONS[0]
    published_cell = h3.latlng_to_cell(lat, lon, params.h3_resolution)
    published_cells = {h3.latlng_to_cell(la, lo, params.h3_resolution)
                       for la, lo, _h in FLEET_POSITIONS}

    # A fixed clock, matched by `now=` below: cycle 4 is two hour buckets (§4.1), and
    # the mock's own signature check is otherwise the real wall clock versus a
    # `created` far from it.
    peer = build_peer(environ, clock=lambda: 1500)
    filler_cell = next(cell for cell, _h in peer.party.craft[len(FLEET_POSITIONS):]
                       if cell not in published_cells)
    with mock_server.serving(peer) as port:
        joiner, cycle, _r3 = mock_server.run_exchange(
            port, peer.authority, "joiner", joiner_key, peer.party.cap,
            [(published_cell, published_height)], now=1500)
        assert joiner.records[(pairs.pair_id("joiner", "refmock"), cycle)].counts == (3, 3)

    peer2 = build_peer(environ, clock=lambda: 1500)
    with mock_server.serving(peer2) as port2:
        joiner2, cycle2, _r3b = mock_server.run_exchange(
            port2, peer2.authority, "joiner", joiner_key, peer2.party.cap,
            [(filler_cell, 20_000.0)], now=1500)
        assert joiner2.records[(pairs.pair_id("joiner", "refmock"), cycle2)].counts == (1, 1)


def test_the_page_and_describe_name_the_published_craft_only(environ) -> None:
    """The public page is what a joiner plants against: exactly the published cells
    and the filler count as a fact -- never a filler cell id, which would read as a
    third craft to plant against."""
    import h3

    params = SharedParameters()
    environ["MOCK_CAP"] = "400"
    peer = build_peer(environ)
    info = describe(peer)
    expected_cells = [h3.latlng_to_cell(lat, lon, params.h3_resolution)
                     for lat, lon, _h in FLEET_POSITIONS]
    assert [row["cell"] for row in info["declared_cells"]] == expected_cells
    assert info["declared_craft"] == len(peer.party.craft)
    n = info["declared_craft"] - len(expected_cells)
    assert n > 0, "the fixture is not actually filled"

    with mock_server.serving(peer) as port:
        _status, _headers, body = mock_server.unsigned(port, "GET", "/")
    text = body.decode("utf-8")
    for cell in expected_cells:
        assert cell in text
    filler_cells = {cell for cell, _h in peer.party.craft[len(expected_cells):]}
    for cell in filler_cells:
        assert cell not in text, "a filler cell id reached the public page"
    assert f"declares {n} synthetic filler craft" in text


# -- refusing configuration that would mislabel a peer --------------------------------

def test_two_operators_may_not_share_one_key(environ, tmp_path) -> None:
    """Silently, the later entry would own the key: every request signed with it
    resolves to the wrong operator — wrong pair, wrong canary, wrong cap — and the
    operator it belongs to fails with ROLE_CONFLICT for no visible reason."""
    shared = mock_server.public_pem(ec.generate_private_key(ec.SECP256R1()))
    environ["MOCK_PEERS_FILE"] = mock_server.peers_file(tmp_path, [
        {"operator_id": "alpha", "public_key_pem": shared, "cap": 400},
        {"operator_id": "bravo", "public_key_pem": shared, "cap": 400}])
    with pytest.raises(MockConfigError, match="same public key"):
        build_peer(environ)


@pytest.mark.parametrize("entry,message", [
    ({"operator_id": "a", "public_key_pem": "x", "cap": "four hundred"}, "not an"),
    ({"operator_id": "a", "public_key_pem": "x", "cap": 0}, "positive"),
    ({"operator_id": "a", "public_key_pem": None, "cap": 400}, "PEM string"),
    ({"operator_id": "", "public_key_pem": "x", "cap": 400}, "not a name"),
    ({"operator_id": "a", "public_key_pem": "not a pem", "cap": 400}, "not.*public key"),
])
def test_a_malformed_peer_entry_names_itself(environ, tmp_path, entry, message) -> None:
    """Otherwise it reaches `int()` or `.encode()` and the container crash-loops on a
    traceback naming neither the entry nor the field."""
    environ["MOCK_PEERS_FILE"] = mock_server.peers_file(tmp_path, [entry])
    with pytest.raises(MockConfigError, match=message):
        build_peer(environ)


def test_a_bad_test_endpoint_in_the_peers_file_names_the_entry(environ, tmp_path) -> None:
    """A plain-http `test_endpoint` fails at load, naming the entry -- not at the
    first dial, where the same refusal would read as the joiner being down."""
    environ["MOCK_PEERS_FILE"] = mock_server.peers_file(tmp_path, [
        {"operator_id": "joiner", "public_key_pem": "x", "cap": 400,
         "test_endpoint": "http://example.test/hatm/v1/"}])
    with pytest.raises(MockConfigError, match="joiner.*test_endpoint"):
        build_peer(environ)


# -- memory, which is the whole running cost of a single always-on instance -----------

def test_pruning_drops_what_can_never_be_consulted_again(environ) -> None:
    """`_claimed` gates flow.ONE_SESSION and stage 7 accepts only the current cycle and
    the one before it, so an older claim is unreachable state. Dropping it changes no
    answer; keeping it grows until Cloud Run kills the process."""
    import time as _time

    peer = build_peer(environ)
    now = int(_time.time())
    current = pairs.cycle_of(now)
    peer.party._claimed.update({("alpha~refmock", current - 50),
                                ("alpha~refmock", current - 1),
                                ("alpha~refmock", current)})

    dropped = prune(peer, now)
    assert dropped["claims"] == 1
    assert ("alpha~refmock", current - 1) in peer.party._claimed, "still reachable"
    assert ("alpha~refmock", current) in peer.party._claimed


def test_an_expired_session_survives_long_enough_to_answer_410(environ) -> None:
    """§7.6 draws a line between 410 SESSION_EXPIRED and 404 SESSION_UNKNOWN. Pruning
    an expired session the moment it expires would answer 404 where the specification
    says 410, and a joiner testing that path would fail on our bug."""
    import time as _time

    from psi_discovery.party import Session

    peer = build_peer(environ)
    now = int(_time.time())
    def session(sid: str, created_at: int) -> Session:
        return Session(session_id=sid, pair_id="a~b", cycle=1, role="responder",
                       own_order=(), created_at=created_at)

    peer.party.sessions["fresh"] = session("fresh", now)
    peer.party.sessions["just-expired"] = session("just-expired", now - SESSION_GRACE_S)
    peer.party.sessions["ancient"] = session("ancient", now - SESSION_GRACE_S * 4)

    prune(peer, now)
    assert "fresh" in peer.party.sessions
    assert "just-expired" in peer.party.sessions, "still answerable as 410"
    assert "ancient" not in peer.party.sessions


def test_the_backstop_bounds_the_process_whatever_happens(environ) -> None:
    """The grace period is generous on purpose, so a flood inside it would still grow
    without bound. This is the line that says it cannot."""
    import time as _time

    from psi_discovery.party import Session

    peer = build_peer(environ)
    now = int(_time.time())
    for n in range(MAX_SESSIONS + 50):
        peer.party.sessions[f"s{n}"] = Session(session_id=f"s{n}", pair_id="a~b",
                                               cycle=1, role="responder", own_order=(),
                                               created_at=now - n)
    prune(peer, now)
    assert len(peer.party.sessions) == MAX_SESSIONS
    assert "s0" in peer.party.sessions, "the newest survive; the oldest go"


def test_records_are_kept_only_as_the_working_set(environ) -> None:
    """Every request is logged as it is handled, so the durable evidence is in the log
    and this dict does not have to be."""
    import time as _time

    from psi_discovery.party import AuditRecord

    peer = build_peer(environ)
    now = int(_time.time())
    current = pairs.cycle_of(now)
    for cycle in (current, current - RECORD_CYCLES + 1, current - RECORD_CYCLES - 1):
        peer.party.records[("a~b", cycle)] = AuditRecord(pair_id="a~b", cycle=cycle)

    dropped = prune(peer, now)
    assert dropped["records"] == 1
    assert ("a~b", current - RECORD_CYCLES - 1) not in peer.party.records


def test_it_publishes_its_keys_where_the_index_says_they_are(environ) -> None:
    """§8.1 has a peer fetch an operator's keys from the `jwks_url` in its index row.
    `MockPeer` builds the document but routes nothing to it: `handle` answers `/health`
    and the two protocol routes and refuses everything else. A hosted mock whose index
    row named a `jwks_url` answering 400 could not be paired with at all, so the route
    is served here, beside the bind address, rather than by changing `handle`.
    """
    peer = build_peer(environ)
    with mock_server.serving(peer) as port:
        status, headers, body = mock_server.unsigned(port, "GET", JWKS_PATH)

    assert status == 200 and headers["content-type"] == "application/json"
    document = json.loads(body)
    # The thumbprint a joiner pins out of band must be the one this document yields,
    # or `auth.PINNING` refuses the key at first use and nothing says why.
    assert [entry["kid"] for entry in document["keys"]] == [peer.keyid]
    assert describe(peer)["jwks_path"] == JWKS_PATH


def test_it_publishes_which_suite_it_runs(environ, tmp_path) -> None:
    """A joiner asking the mock's `/health` has to be able to tell rc.1 from rc.2: the
    two differ in the very vector a joiner is measured against. The image's suite stage
    writes `BUILD_INFO.json` and the mock stage copies it, which is what makes the vector
    run non-skippable; reading it here means the same artefact answers both questions."""
    info = tmp_path / "BUILD_INFO.json"
    info.write_text(json.dumps({"build_id": "abc1234",
                                "vector_suite_passed": "hatm-v1-vectors-1.0-rc.2"}))
    environ["MOCK_BUILD_INFO"] = str(info)

    peer = build_peer(environ)
    health = peer.party.health(0)
    assert health["build_id"] == "abc1234"
    assert health["vector_suite_passed"] == "hatm-v1-vectors-1.0-rc.2"
    assert describe(peer)["vector_suite_passed"] == "hatm-v1-vectors-1.0-rc.2"


def test_without_a_build_info_it_claims_nothing(environ, tmp_path) -> None:
    """A local run has no suite stage behind it. Claiming a suite it did not run would
    be the one lie this field exists to prevent."""
    environ["MOCK_BUILD_INFO"] = str(tmp_path / "absent.json")
    health = build_peer(environ).party.health(0)
    assert not health["vector_suite_passed"]


# -- the reference's own hooks the wrapper reaches past `handle()` for --------------

def test_the_reference_still_has_the_hooks_the_wrapper_uses() -> None:
    """`serve_mock.py` and `mock_client.py` reach past `MockPeer.handle` into a few
    names the reference does not promise to keep as a public interface:
    `MockPeer._verify` (`mock_client.authenticate`), `MockPeer._rate_limit` (the test
    routes' shared limiter), `Party._destroy` (`request-exchange`'s own cleanup) and
    `Party.records` / `.sessions` / `._claimed` for pruning and the log-line lookup.
    A vendor bump that drops or renames one of these must fail here, by name, rather
    than as an `AttributeError` three layers away in a request handler.
    """
    from psi_discovery.mock import MockPeer
    from psi_discovery.party import Party

    assert hasattr(MockPeer, "_verify"), "MockPeer no longer has _verify"
    assert hasattr(MockPeer, "_rate_limit"), "MockPeer no longer has _rate_limit"

    party = Party("alpha", params=SharedParameters())
    for hook in ("records", "sessions", "_claimed", "_destroy"):
        assert hasattr(party, hook), f"Party no longer has {hook!r}"


# -- the public page: everything a joiner needs, nothing about who else joined -----

def test_the_host_page_names_no_operator(environ, tmp_path) -> None:
    """The participant index is private even though the mock's own identity is not:
    `describe()` prints both, and only one of them may reach a page anyone can fetch.
    Everything else a joiner needs — the thumbprint, the test routes, the cells to
    plant against — must still be there, or the page fails at the one job it has.
    """
    alpha = ec.generate_private_key(ec.SECP256R1())
    bravo = ec.generate_private_key(ec.SECP256R1())
    environ["MOCK_PEERS_FILE"] = mock_server.peers_file(tmp_path, [
        {"operator_id": "alpha", "public_key_pem": mock_server.public_pem(alpha), "cap": 400},
        {"operator_id": "bravo", "public_key_pem": mock_server.public_pem(bravo), "cap": 400}])
    environ["MOCK_CAP"] = "6"                    # too small for even one filler craft

    peer = build_peer(environ)
    with mock_server.serving(peer) as port:
        status, headers, body = mock_server.unsigned(port, "GET", "/")

    assert status == 200
    assert "text/html" in headers["content-type"]
    assert headers["cache-control"] == "no-store"
    text = body.decode("utf-8")
    assert "alpha" not in text and "bravo" not in text, "a registered joiner's id leaked"
    assert peer.keyid in text
    for route in mock_client.TEST_ROUTES:
        assert route in text
    for cell, _height in peer.party.craft:
        assert cell in text


# -- the log line: the fourth Gate 1 item's evidence, and never an element ---------

def test_the_log_line_carries_the_record_and_never_an_element(environ, tmp_path, capsys) -> None:
    """Gate 1's fourth item compares a joiner's own audit record against this line,
    so it has to carry `pair_id`, `cycle`, `mock_role`, `outcome`, both counts and
    `canary_ok` — as scalars: a field that is a list on one line and a scalar on
    another is dropped by a BigQuery sink without a word, and nothing else guards that
    here. And no
    element may reach a log. Both are checked on one real exchange over a real socket.
    """
    joiner_key = ec.generate_private_key(ec.SECP256R1())
    environ["MOCK_PEERS_FILE"] = mock_server.peers_file(tmp_path, [
        {"operator_id": "joiner", "public_key_pem": mock_server.public_pem(joiner_key), "cap": 400}])

    peer = build_peer(environ)
    with mock_server.serving(peer) as port:
        capsys.readouterr()                             # discard the setup noise
        joiner, cycle, r3 = mock_server.run_exchange(
            port, peer.authority, "joiner", joiner_key, peer.party.cap, peer.party.craft)

    captured = capsys.readouterr().out
    lines = [json.loads(line) for line in captured.splitlines() if line.strip()]
    complete_lines = [line for line in lines if line.get("path") == "/hatm/v1/psi/complete"]
    assert len(complete_lines) == 1
    line = complete_lines[0]
    for field in ("pair_id", "cycle", "mock_role", "outcome", "count_mock", "count_subject",
                 "canary_ok"):
        assert field in line, f"{field!r} is missing from the /psi/complete log line"
        assert not isinstance(line[field], (list, dict)), f"{field!r} is not a scalar"
    assert "counts" not in line, "a list field would break the log sink's schema"
    ours = joiner.records[(pairs.pair_id("joiner", "refmock"), cycle)]
    assert (line["mock_role"], line["outcome"], line["canary_ok"]) == ("responder", "OK", True)
    assert (line["pair_id"], line["cycle"]) == (ours.pair_id, cycle)
    assert (line["count_subject"], line["count_mock"]) == ours.counts, \
        "the joiner initiated, so its own record reads (its count, the mock's)"

    for element in (*ours.own_declaration, *ours.matched):
        assert element not in captured, "a declared or matched element reached the log"

    # The plaintext element strings above are not what the wire itself carries for
    # `/psi/complete` -- that request's own body holds `responder_elements_double_
    # encrypted`, double-encrypted values unlinkable to them without the session
    # scalar, so a log line could carry the whole request body and still pass the
    # check above. This asserts directly against what was actually sent.
    assert "responder_elements_double_encrypted" not in captured, \
        "the request body itself reached the log"
    for encrypted in r3["responder_elements_double_encrypted"]:
        assert encrypted not in captured, "a wire-level value from the request reached the log"


# -- who is sending, before anything of theirs is read -------------------------------

def test_the_reference_refuses_a_stranger_the_same_with_or_without_a_body(tmp_path) -> None:
    """The wrapper hands the reference an EMPTY body for a stranger, so the refusal is
    still the reference's own. That is sound only while its first stage never looks at
    the body for an unsigned request or an unknown key — which is the reference's
    behaviour, not ours, so it is pinned here: a release that reorders stage 1 fails
    this by name instead of quietly changing what a stranger is told."""
    peer, _interface = mock_server.registered(tmp_path, joiners={})
    stranger = ec.generate_private_key(ec.SECP256R1())
    path, now = "/hatm/v1/psi/initiate", peer.clock()
    sent = b'{"elements":["' + b"x" * 43 + b'"]}' * 1
    signed = mock_server.signed_headers(stranger, method="POST", path=path, body=sent,
                                        authority=peer.authority, now=now)
    stale = {**signed, "signature-input": signed["signature-input"].replace(
        f"created={now}", f"created={now - 9999}")}
    for headers in ({}, signed, stale, {"signature-input": "nonsense", "signature": "x"}):
        with_body = peer.handle("POST", path, headers, sent)
        without = peer.handle("POST", path, headers, b"")
        assert (with_body[0], json.loads(with_body[2])) == (without[0], json.loads(without[2]))
        assert with_body[0] == 401


@pytest.mark.parametrize("signed", [False, True])
def test_nothing_of_a_strangers_is_read(tmp_path, signed) -> None:
    """A stranger announces 300,000 bytes and sends none of them. The answer — the
    reference's own 401 — arrives anyway, says the connection is closing, and the
    connection closes: a wrapper that tried to read that body would sit on `recv`
    until this test's socket timed out."""
    from testkit.hosted import serve_mock

    stranger = ec.generate_private_key(ec.SECP256R1())
    with mock_server.running(tmp_path, joiners={}) as (peer, port):
        path = "/hatm/v1/psi/initiate"
        extra = ""
        if signed:
            headers = mock_server.signed_headers(stranger, method="POST", path=path, body=b"",
                                                 authority=peer.authority, now=peer.clock())
            extra = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        head, body = mock_server.raw(port, (
            f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{extra}"
            f"Content-Length: {serve_mock.MAX_DRAIN + 1}\r\n\r\n").encode())
    assert head.startswith(b"HTTP/1.1 401"), head[:40]
    assert b"connection: close" in head.lower()
    assert json.loads(body)["error"]["code"] == ("KEY_UNKNOWN" if signed else "SIGNATURE_INVALID")


def test_a_registered_sender_is_sized_by_its_own_published_cap(tmp_path) -> None:
    """The same 100,000 bytes from two registered senders: refused on size for the one
    whose published cap cannot account for them, handed to the reference for the one
    whose cap can. Not JSON, so the reference refuses it too — for its own reason, in
    its own words, which is how the two refusals are told apart."""
    small, big = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    body = b"x" * 100_000
    with mock_server.running(tmp_path, joiners={"small": small, "big": big},
                             caps={"big": 2_000}) as (peer, port):
        answers = {name: mock_gate1.call(
            mock_gate1.PemSigner(key), mock_url=f"http://127.0.0.1:{port}",
            mock_authority=peer.authority, path="/hatm/v1/psi/initiate", body=body,
            now=peer.clock(), allow_loopback_http=True)
            for name, key in (("small", small), ("big", big))}
    messages = {name: json.loads(raw.body)["error"]["message"] for name, raw in answers.items()}
    assert answers["small"].status == 400 and "small's published cap" in messages["small"]
    assert "published cap" not in messages["big"], "a body its cap allows must reach the reference"


def test_the_peers_file_loads_without_resolving_anybodys_name(environ, tmp_path, monkeypatch) -> None:
    """A cold start that needed a joiner's DNS would make every joiner's outage the mock's."""
    import socket

    def no_dns(*_args, **_kwargs):
        raise OSError("resolver unavailable")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    joiner = ec.generate_private_key(ec.SECP256R1())
    environ["MOCK_PEERS_FILE"] = mock_server.peers_file(tmp_path, [
        {"operator_id": "joiner", "public_key_pem": mock_server.public_pem(joiner), "cap": 400,
         "test_endpoint": "https://joiner.test/hatm/v1/"}])
    from testkit.hosted.serve_mock import load_peers, registry_from

    registry = registry_from(load_peers(environ))
    assert registry["joiner"].test_authority == "joiner.test:443"


# -- the docstring table: every MOCK_ variable the code reads must be named there ----

def test_every_MOCK_variable_the_code_reads_is_in_the_docstring_table() -> None:
    """A renamed or added variable that skips the table is undocumented and nobody
    notices, because the code still runs."""
    source = pathlib.Path(serve_mock.__file__).read_text(encoding="utf-8")
    read = set(re.findall(r'environ\.get\("(MOCK_[A-Z_]+)"\)', source))
    read |= set(re.findall(r'_positive_int\((?:os\.)?environ, "(MOCK_[A-Z_]+)"', source))
    documented = set(re.findall(r"`(MOCK_[A-Z_]+)`", serve_mock.__doc__))
    assert read <= documented, f"undocumented: {sorted(read - documented)}"


# -- the second identity -----------------------------------------------------------

def _small_environ(environ, tmp_path, joiner) -> dict:
    return {**environ, "MOCK_SMALL_SIGNING_KEY_PEM": mock_server.pem(ec.generate_private_key(
                ec.SECP256R1())),
            "MOCK_PEERS_FILE": mock_server.peers_file(tmp_path, [{
                "operator_id": "joiner", "public_key_pem": mock_server.public_pem(joiner),
                "cap": 400}])}


def test_the_second_identity_verifies_and_signs_over_its_own_path(environ, tmp_path) -> None:
    """The prefix is part of what both signatures cover: a request signed for the path
    without it is refused, and the answer verifies only over the path with it."""
    from psi_discovery.party import Party

    joiner = ec.generate_private_key(ec.SECP256R1())
    peer = build_peer(_small_environ(environ, tmp_path, joiner))
    small = peer.small
    party = Party("joiner", params=SharedParameters(), cap=400, peer_caps={"refmock-small": 50})
    party.craft = list(small.party.craft)
    with mock_server.serving(peer) as port:
        now = peer.clock()
        cycle = pairs.cycle_of(now)
        if pairs.designated_initiator("joiner", "refmock-small", cycle) != "joiner":
            cycle -= 1
        body = json.dumps(party.initiate("refmock-small", cycle, now)).encode()
        path = f"{serve_mock.SMALL_PREFIX}/hatm/v1/psi/initiate"
        raw = mock_gate1.call(mock_gate1.PemSigner(joiner), mock_url=f"http://127.0.0.1:{port}",
                              mock_authority=peer.authority, path=path, body=body, now=now,
                              allow_loopback_http=True)
        headers = mock_server.signed_headers(joiner, method="POST", path="/hatm/v1/psi/initiate",
                                             body=body, authority=peer.authority, now=now)
        unprefixed = peer.small.handle("POST", "/hatm/v1/psi/initiate", headers, body)
    assert raw.status == 200, raw.body
    signing.verify(signing.Message("POST", peer.authority, path, raw.body, status=200),
                   raw.headers["signature-input"], raw.headers["signature"], now=now,
                   pinned={small.keyid: small.signing_key.public_key()})
    assert json.loads(raw.body)["responder"] == "refmock-small"
    assert unprefixed[0] == 401, "a signature over the path without the prefix is not this one's"


def test_both_jwks_paths_carry_both_keys(environ, tmp_path) -> None:
    peer = build_peer(_small_environ(environ, tmp_path, ec.generate_private_key(ec.SECP256R1())))
    with mock_server.serving(peer) as port:
        documents = [json.loads(mock_server.unsigned(port, "GET", path)[2])
                     for path in (JWKS_PATH, serve_mock.SMALL_PREFIX + JWKS_PATH)]
    for document in documents:
        assert [entry["kid"] for entry in document["keys"]] == [peer.keyid, peer.small.keyid]


def test_the_small_identity_declares_five_elements_at_cap_fifty(environ, tmp_path) -> None:
    """The published craft and no filler: its cap is what is small, not its sky. The page
    and `describe()` name it, with the thumbprint a joiner pins for it."""
    peer = build_peer(_small_environ(environ, tmp_path, ec.generate_private_key(ec.SECP256R1())))
    small = peer.small
    cycle = 12 * 482_136 + 1                                  # two buckets, as most cycles have
    declared, _binding, _withheld = small.party.declaration("joiner", cycle, 0)
    assert (small.party.operator_id, small.party.cap, len(declared)) == ("refmock-small", 50, 5)
    assert len(small.control_craft) * 2 + 1 == 49 <= small.party.cap
    second = describe(peer)["second_identity"]
    assert second == {"operator_id": "refmock-small", "keyid": small.keyid, "cap": 50,
                      "base_path": "/small/hatm/v1/", "jwks_path": "/small/.well-known/hatm-jwks.json"}
    assert small.keyid in serve_mock.render_page(peer)


def test_without_a_small_key_the_small_rows_are_not_run(environ) -> None:
    import fake_joiner

    assert build_peer(environ).small is None and describe(build_peer(environ))["second_identity"] is None
    rows = {row["case"]: row for row in
            fake_joiner.world(small=False).run_responder()["responder"]["rows"]}
    for name in ("small-over-cap", "small-control", "complete-by-other-identity",
                 "complete-by-other-identity-wrong-sender"):
        assert (rows[name]["verdict"], rows[name]["note"]) == ("not_run", "no_second_identity"), name
    assert all(row["verdict"] in ("pass", "not_run") for row in rows.values())
