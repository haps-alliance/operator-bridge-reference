"""The participant index — §13.3, and the shape `psi_discovery.directory` enforces.

Two families of test, and they fail for opposite reasons.

The **implicit pair** tests are about a pair that quietly does not exist. Nothing
raises when a pair is missing from a directory: both operators are configured,
both are live, and neither calls the other for as long as nobody looks. So the
count of derived pairs is asserted directly, for every status combination.

The **validation** tests are about a row that reads as an instruction and does
nothing. A `cap` that disagrees with its own inputs, a `suspended` on the wrong
object, a bare thumbprint beside an endpoint: each of those is a sentence someone
wrote meaning something, and each would otherwise be ignored in silence.

The example index is held to the same rules as any other, because a
malformed example is worse than none — it is the thing a joiner copies.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

from psi_discovery import directory, vectors
from psi_discovery.directory import Directory, DirectoryInvalid
from psi_discovery.params import SharedParameters

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "spec" / "participants" / "participants.example.json"

NAMES = ("alpha", "bravo", "charlie")


def operator(name: str, **over) -> dict:
    row = {
        "operator_id": name, "status": "live", "since": "2026-09-10",
        "authority": f"{name}.example:443",
        "base_url": f"https://{name}.example/hatm/v1/",
        "jwks_url": f"https://{name}.example/.well-known/hatm-jwks.json",
        "cap": 71, "max_craft": 4,
        "rate_limit_rpm": 4, "staleness_warn_s": 180, "staleness_max_s": 1800,
        "client_timeout_s": 20,
        "contacts": {"technical": f"tech@{name}.example",
                     "operations": f"ops@{name}.example"},
    }
    row.update(over)
    return row


def index(operators=None, pairs=()) -> dict:
    return {
        "index_version": "2026-09-10",
        "params_digest": SharedParameters().params_digest(),
        "defaults": {"interval_s": 300, "retention_days": 183, "profiles": [],
                     "wire_version": "1.0"},
        "operators": [operator(n) for n in NAMES] if operators is None else operators,
        "pairs": list(pairs),
    }


def load(doc: dict) -> Directory:
    return Directory.from_json(json.dumps(doc))


def refuses(doc: dict, fragment: str) -> str:
    with pytest.raises(DirectoryInvalid) as exc:
        load(doc)
    assert fragment in str(exc.value), str(exc.value)
    return str(exc.value)


# -- implicit pairs ----------------------------------------------------------

def test_three_live_operators_make_three_pairs_with_nothing_recorded() -> None:
    d = load(index())
    assert [o.operator_id for o in d.live_operators()] == list(NAMES)
    assert [p.pair_id for p in d.all_pairs()] == [
        "alpha~bravo", "alpha~charlie", "bravo~charlie"]
    assert all(p.implicit for p in d.all_pairs())
    assert [p.pair_id for p in d.pairs_for("alpha")] == ["alpha~bravo", "alpha~charlie"]
    assert d.pairs_for("alpha")[0].peer_of("alpha") == "bravo"


def test_every_implicit_pair_takes_the_defaults() -> None:
    d = load(index())
    pair = d.pairs_for("bravo")[0]
    assert (pair.interval_s, pair.retention_days, pair.profiles, pair.wire_version) \
        == (300, 183, (), "1.0")


def test_an_exception_row_overrides_the_defaults_for_that_pair_only() -> None:
    d = load(index(pairs=[{"pair_id": "alpha~charlie", "interval_s": 600,
                           "retention_days": 400, "profiles": ["authz-v1"]}]))
    by_id = {p.pair_id: p for p in d.all_pairs()}
    assert by_id["alpha~charlie"].interval_s == 600
    assert by_id["alpha~charlie"].retention_days == 400
    assert by_id["alpha~charlie"].profiles == ("authz-v1",)
    assert not by_id["alpha~charlie"].implicit
    assert by_id["alpha~bravo"].interval_s == 300
    assert by_id["alpha~bravo"].implicit


def test_a_suspended_pair_is_excluded_from_the_derived_set() -> None:
    d = load(index(pairs=[{"pair_id": "alpha~bravo", "suspended": True}]))
    assert [p.pair_id for p in d.all_pairs()] == ["alpha~charlie", "bravo~charlie"]
    assert [p.pair_id for p in d.pairs_for("alpha")] == ["alpha~charlie"]
    assert d.suspended_pairs() == ("alpha~bravo",)


def test_operators_that_are_not_live_form_no_pairs() -> None:
    doc = index([operator("alpha"), operator("bravo"),
                 operator("charlie", status="candidate")])
    d = load(doc)
    assert [o.operator_id for o in d.live_operators()] == ["alpha", "bravo"]
    assert [p.pair_id for p in d.all_pairs()] == ["alpha~bravo"]
    assert d.pairs_for("charlie") == ()
    assert d.pairs_for("alpha")[0].pair_id == "alpha~bravo"


def test_a_withdrawn_operator_keeps_its_row_and_loses_its_pairs() -> None:
    """The row stays: the introductions in it are what other parties' pins name."""
    d = load(index([operator("alpha"), operator("bravo"),
                    operator("charlie", status="withdrawn")]))
    assert d.operator("charlie").status == "withdrawn"
    assert "charlie" not in d.live_ids()
    assert len(d.all_pairs()) == 1


# -- validation --------------------------------------------------------------

def test_the_cap_is_a_positive_integer_and_nothing_derives_it() -> None:
    """§5 `size.CAP_PUBLISHED`: the row is the party's own number. A cap that
    disagrees with `max_craft` is not an error — `max_craft` is informational —
    but a cap with no room for the canary is, and so is one that is not an
    integer."""
    assert load(index([operator("alpha", cap=70, max_craft=4), operator("bravo")]))\
        .operator("alpha").cap == 70
    refuses(index([operator("alpha", cap=0), operator("bravo")]), "at least 1")
    refuses(index([operator("alpha", cap="71"), operator("bravo")]), "cap")


def test_a_pair_row_naming_an_operator_nobody_lists_is_refused() -> None:
    refuses(index(pairs=[{"pair_id": "alpha~delta", "interval_s": 600}]),
            "delta is not an operator in this index")


def test_a_pair_id_must_be_the_canonical_sorted_form() -> None:
    refuses(index(pairs=[{"pair_id": "bravo~alpha", "interval_s": 600}]),
            "the canonical form is 'alpha~bravo'")


def test_a_pair_listed_twice_is_refused() -> None:
    refuses(index(pairs=[{"pair_id": "alpha~bravo", "interval_s": 600},
                         {"pair_id": "alpha~bravo", "suspended": True}]),
            "listed more than once")


def test_an_exception_row_that_changes_nothing_is_refused() -> None:
    refuses(index(pairs=[{"pair_id": "alpha~bravo"}]),
            "an exception row that changes nothing is not an exception")


def test_suspended_false_is_refused_so_there_is_one_spelling_of_the_default() -> None:
    refuses(index(pairs=[{"pair_id": "alpha~bravo", "suspended": False}]),
            "only `true` is meaningful")


def test_an_interval_below_the_floor_is_refused() -> None:
    refuses(index(pairs=[{"pair_id": "alpha~bravo", "interval_s": 60}]), "at least 300")
    doc = index()
    doc["defaults"]["interval_s"] = 120
    refuses(doc, "at least 300")


def test_retention_below_the_six_month_floor_is_refused() -> None:
    refuses(index(pairs=[{"pair_id": "alpha~bravo", "retention_days": 90}]),
            "must be at least 183")
    doc = index()
    doc["defaults"]["retention_days"] = 90
    refuses(doc, "must be at least 183")
    assert directory.MIN_RETENTION_DAYS == 183


def test_a_stale_params_digest_is_refused() -> None:
    doc = index()
    doc["params_digest"] = "0000000000000000"
    refuses(doc, "is not this build's")


def test_a_bare_thumbprint_anywhere_but_a_keys_entry_is_refused() -> None:
    """The index locates. A thumbprint outside an endorsed `keys[]` entry would
    be a pin the repository itself asserts."""
    refuses(index([operator("alpha", thumbprint="x"), operator("bravo")]),
            "index locates; it does not pin")
    doc = index()
    doc["operators"][0]["contacts"]["thumbprint"] = "x"
    refuses(doc, "does not pin")


def test_an_unknown_status_is_refused() -> None:
    refuses(index([operator("alpha", status="probationary"), operator("bravo")]),
            "is not one of candidate, qualified, live, withdrawn")


def test_an_operator_id_that_is_not_the_grammar_is_refused() -> None:
    refuses(index([operator("Alpha"), operator("bravo")]),
            "is not an operator identifier")


def test_an_operator_listed_twice_is_refused() -> None:
    refuses(index([operator("alpha"), operator("alpha")]), "listed more than once")


def test_an_unknown_field_is_refused_rather_than_ignored() -> None:
    refuses(index([operator("alpha", suspended=True), operator("bravo")]),
            "unknown field(s) suspended")
    doc = index()
    doc["wire_version"] = "1.0"
    refuses(doc, "unknown field(s) wire_version")


def test_a_missing_row_names_itself() -> None:
    doc = index()
    del doc["operators"][0]["client_timeout_s"]
    refuses(doc, "missing 'client_timeout_s'")
    doc = index()
    del doc["defaults"]
    refuses(doc, "missing 'defaults'")


def test_staleness_max_below_staleness_warn_is_refused() -> None:
    refuses(index([operator("alpha", staleness_max_s=60), operator("bravo")]),
            "the warning must come first or it never comes")


def test_a_key_entry_is_shape_checked_without_the_pins() -> None:
    bad = operator("alpha", keys=[{"thumbprint": "too-short", "introductions": []}])
    refuses(index([bad, operator("bravo")]), "is not an RFC 7638 thumbprint")
    bad = operator("alpha", keys=[{"thumbprint": "A" * 43,
                                   "introductions": [{"sponsor": "bravo"}]}])
    refuses(index([bad, operator("bravo")]), "missing 'keyid'")


def test_not_json_is_refused_as_such() -> None:
    with pytest.raises(DirectoryInvalid, match="not JSON"):
        Directory.from_json("{")


def test_annex_for_returns_the_per_operator_rows() -> None:
    annex = load(index()).annex_for("bravo")
    assert annex["operator_id"] == "bravo"
    assert annex["authority"] == "bravo.example:443"
    assert annex["cap"] == 71
    assert annex["contacts"]["operations"] == "ops@bravo.example"
    assert "keys" not in annex        # what may be pinned depends on the party


# -- the shipped files -------------------------------------------------------

def test_the_example_index_is_what_the_generator_emits(tmp_path) -> None:
    """Its signatures are real, so it cannot be edited by hand and stay valid.
    Regenerate with
      python -m psi_discovery.vectors --example-index spec/participants/participants.example.json
    """
    fresh = tmp_path / "participants.example.json"
    assert vectors.write_example_index(fresh) == 3
    assert EXAMPLE.read_bytes() == fresh.read_bytes(), (
        "spec/participants/participants.example.json is stale -- regenerate it")


def test_the_example_index_has_three_live_founders_and_one_exception_pair() -> None:
    d = Directory.load(EXAMPLE)
    assert len(d.live_operators()) == 3
    by_id = {p.pair_id: p for p in d.all_pairs()}
    assert len(by_id) == 3
    assert by_id["alpha~charlie"].interval_s == 600
    assert sum(1 for p in by_id.values() if p.implicit) == 2


def test_a_party_pinning_two_founders_accepts_the_third_from_the_index() -> None:
    """The example index run through the §8.1 rule, end to end: this is the one
    manual step that joining is supposed to remove."""
    d = Directory.load(EXAMPLE)
    keys = {vectors.PAIR_A: vectors.TEST_SIGNING_KEY_A,
            vectors.PAIR_B: vectors.TEST_SIGNING_KEY_B,
            vectors.PAIR_C: vectors.TEST_SIGNING_KEY_C}

    def resolve(sponsor, keyid):
        key = keys.get(sponsor)
        if key is None:
            return None
        pub = key.public_key()
        from psi_discovery import signing
        return pub if signing.jwk_thumbprint(pub) == keyid else None

    pinned = {vectors.PAIR_A: {vectors.KEYID_A}, vectors.PAIR_B: {vectors.KEYID_B}}
    accepted = d.keys_for(vectors.PAIR_C, pinned=pinned, resolve_sponsor_key=resolve,
                          jwks_thumbprints=[vectors.KEYID_C])
    assert [(a.thumbprint, a.introducers) for a in accepted] == [
        (vectors.KEYID_C, (vectors.PAIR_A, vectors.PAIR_B))]

    # One sponsor short: refused, and the reason says which introduction failed.
    decisions = d.key_decisions(vectors.PAIR_C,
                                pinned={vectors.PAIR_A: {vectors.KEYID_A}},
                                resolve_sponsor_key=resolve)
    assert [a for _, a, _ in decisions] == [None]
    assert "only 1 valid introduction, 2 required" in decisions[0][2]


# -- the CLI -----------------------------------------------------------------

def test_the_check_command_reports_and_exits_zero(capsys) -> None:
    assert directory.main(["--check", str(EXAMPLE)]) == 0
    out = capsys.readouterr().out
    assert "3 operators, 3 pairs (2 implicit), params_digest 31bad0235353d93c" in out


def test_the_check_command_exits_one_on_a_bad_file(tmp_path, capsys) -> None:
    bad = tmp_path / "participants.json"
    doc = index()
    doc["operators"][0]["cap"] = 0
    bad.write_text(json.dumps(doc), encoding="utf-8")
    assert directory.main(["--check", str(bad)]) == 1
    captured = capsys.readouterr()
    assert "REFUSED" in captured.err and "cap" in captured.err
    assert captured.out == ""


def test_the_check_command_exits_one_on_a_missing_file(tmp_path) -> None:
    assert directory.main(["--check", str(tmp_path / "nope.json")]) == 1


def test_the_module_entry_point_is_what_ci_runs() -> None:
    """`python -m psi_discovery.directory --check ...` — the command in the
    workflow, exercised rather than assumed."""
    r = subprocess.run([sys.executable, "-m", "psi_discovery.directory", "--check",
                        "spec/participants/participants.example.json"],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "params_digest" in r.stdout


def test_informational_rows_are_optional_typed_and_kept():
    """Appendix B.2's informational rows may be published; a wrong one is refused."""
    d = Directory.from_json(json.dumps(index([
        operator("alpha", altitude_source="ellipsoidal", time_source="ntp",
                 max_speed_mps=12.5),
        operator("bravo"), operator("charlie")])))
    assert d.annex_for("alpha")["altitude_source"] == "ellipsoidal"
    assert d.annex_for("alpha")["max_speed_mps"] == 12.5
    assert "altitude_source" not in d.annex_for("bravo")
    with pytest.raises(DirectoryInvalid, match="max_speed_mps"):
        Directory.from_json(json.dumps(index([
            operator("alpha", max_speed_mps="fast"), operator("bravo"), operator("charlie")])))
    with pytest.raises(DirectoryInvalid, match="unknown field"):
        Directory.from_json(json.dumps(index([
            operator("alpha", altitude="ellipsoidal"), operator("bravo"), operator("charlie")])))
