"""Appendix A generation — §13.1, the core profile.

Two properties matter more than the content. The suite must be
**byte-stable**, because it is a published artifact and a regenerated file
that differs for no reason is indistinguishable from one that differs for a
reason. And every vector must **cite the requirement ids it verifies**, so
coverage against Appendix E is a diff rather than a judgement call.

The core suite needs no external artifact: `vectors.generate()` takes no
arguments at all, since the core profile has no shared artifact of its own
(the jurisdiction mapping belongs entirely to the `authz-v1` extension, and
its vectors are `test_authz_vectors.py`'s).
"""
from __future__ import annotations

import json
import pathlib
import re
import sys

import pytest

from psi_discovery import element, vectors
from psi_discovery.errors import BY_NAME, CORE_TABLE

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = ROOT / "spec" / "discovery" / "HATM_PSI_SPEC_v1.0.md"

#: Appendix E's own row format -- `tools/spec_index.py` generates exactly
#: this, but that tool lives outside `psi_discovery` and `test_isolation.py`
#: forbids this package (tests included) from importing it, so the format is
#: reproduced here as a plain regex instead.
APPENDIX_E_ROW = re.compile(r"^\| `(hatm\.v1\.[A-Za-z0-9_]+\.[A-Za-z0-9_]+)` \|", re.MULTILINE)

#: A freeze, not a floor -- see `test_covered_requirements_is_a_subset_of_appendix_e`.
FROZEN_REQUIREMENT_COUNT = 66


@pytest.fixture(scope="module")
def suite():
    return vectors.generate()


def _appendix_e_ids() -> set[str]:
    return set(APPENDIX_E_ROW.findall(SPEC.read_text(encoding="utf-8")))


def test_the_suite_is_byte_stable(suite) -> None:
    """Regenerating must produce identical bytes. No clock is read, no random
    source is drawn from (session scalars are injected), and no set is
    iterated unordered; a diff here means a real change, never noise."""
    again = vectors.generate()
    dump = lambda d: json.dumps(d, indent=2, sort_keys=True)
    assert dump(suite) == dump(again)


def test_the_suite_is_byte_stable_across_interpreters(tmp_path) -> None:
    """The check above cannot see the instability most likely to occur.

    Both generations run in one interpreter, under one `PYTHONHASHSEED`, so
    any place a `set` or `frozenset` leaks its iteration order into the
    output produces the *same* wrong order twice and the assertion passes. It
    would then differ on a counterparty's machine -- and the diff would be in
    vector values a counterparty is told to trust byte for byte, with our own
    suite reporting green.
    """
    import os
    import subprocess

    outs = []
    for seed in ("0", "12345"):
        out = tmp_path / f"suite-{seed}.json"
        env = {**os.environ, "PYTHONHASHSEED": seed}
        r = subprocess.run(
            [sys.executable, "-m", "psi_discovery.vectors", "--out", str(out)],
            capture_output=True, text=True, env=env,
            cwd=str(pathlib.Path(__file__).resolve().parent.parent))
        assert r.returncode == 0, r.stdout + r.stderr
        outs.append(out.read_bytes())
    assert outs[0] == outs[1], (
        "the suite differs between interpreters with different hash seeds -- "
        "something is leaking set iteration order into the output")


def test_every_vector_cites_requirements(suite) -> None:
    """§0.1 -- so an untested requirement is a diff, not a discovery."""
    for section, items in suite["sections"].items():
        for v in items:
            assert v["verifies"], f"{section}/{v['id']} cites nothing"
            assert v["id"].startswith(section + "/"), v["id"]


def test_every_cited_requirement_exists_in_the_specification(suite) -> None:
    """A vector citing an id the document does not define is worse than no
    vector: it reports coverage of something that is not there."""
    defined = set(re.findall(r"`\[(hatm\.v1\.[A-Za-z0-9_.]+)\]`",
                             SPEC.read_text(encoding="utf-8")))
    cited = {r for items in suite["sections"].values() for v in items for r in v["verifies"]}
    assert cited <= defined, f"cited but undefined: {sorted(cited - defined)}"


def test_the_suite_is_bound_to_the_default_parameters(suite) -> None:
    assert suite["params_digest"] == "31bad0235353d93c"
    assert suite["wire_version"] == "1.0"
    assert suite["profile"] == "core"


def test_covered_requirements_is_the_exact_union_of_every_vector(suite) -> None:
    """`covered_requirements` must not drift from what the vectors actually
    cite -- it is a derived report, not a second, independently-maintained
    list."""
    recomputed = sorted({
        r for items in suite["sections"].values() for v in items for r in v["verifies"]})
    assert suite["covered_requirements"] == recomputed


def test_covered_requirements_is_a_subset_of_appendix_e(suite) -> None:
    """Cross-checks `covered_requirements` against Appendix E's own table
    (parsed directly from the spec markdown, not via `tools/`, which this
    package must not import). This does NOT assert full coverage -- §13.1's
    suite covers testable behaviour, and several ids (e.g. `flow.CLOCK_DISCIPLINE`,
    a deployment obligation) are prose commitments no generated vector can
    pin; §13.1 names them as known gaps.

    rc.1 consolidated the requirement count from 121 to 64 (document revision
    history), and the joining model added two -- `auth.INTRODUCTION` (§8.1) and `flow.SHADOW`
    (§13.3) -- for joining without manual work by the rest of the network. That
    number is a deliberate freeze pinned below, not a floor, so a change to it
    is a change someone must have intended.
    """
    all_ids = _appendix_e_ids()
    assert len(all_ids) == FROZEN_REQUIREMENT_COUNT, (
        f"Appendix E has {len(all_ids)} requirements, not the "
        f"{FROZEN_REQUIREMENT_COUNT} rc.1 froze the count at -- either the row regex "
        f"has drifted from the table's format, or the specification's requirement "
        f"count genuinely changed and this needs updating deliberately")

    covered = set(suite["covered_requirements"])
    assert suite["covered_requirements"] == sorted(covered), (
        "covered_requirements must be sorted")
    unknown = covered - all_ids
    assert not unknown, (
        f"covered_requirements cites ids Appendix E does not define: {sorted(unknown)}")

    uncovered = sorted(all_ids - covered)
    print(f"\nrequirement coverage: {len(covered)}/{len(all_ids)}")
    print(f"uncovered ({len(uncovered)}): {uncovered}")
    assert covered, "no requirements covered at all"


def test_the_error_table_vector_covers_exactly_core_table(suite) -> None:
    """The core suite's `errors/table` vector is the core's 18 rows -- never
    the extension's four, which belong to `authz-vectors.json` and its own
    `errors/table` vector."""
    rows = next(v for v in suite["sections"]["errors"] if v["id"] == "errors/table")
    assert {r["code"] for r in rows["rows"]} == {c.name for c in CORE_TABLE}
    assert len(rows["rows"]) == 18


def test_every_error_row_vector_is_triggered(suite) -> None:
    """Every core code is genuinely reachable through this reference and is
    triggered by construction: `vectors.error_vectors()` raises at generation
    time if any row's case does not raise the code it names, so an
    "untriggered" row cannot survive into the published suite. This includes
    `DECLARATION_UNAVAILABLE` -- unreachable in an earlier reference, and now
    the row whose vector is the size.INGEST_ATTESTED case."""
    row_vectors = [v for v in suite["sections"]["errors"] if v["id"].startswith("errors/vector-")]
    assert {v["code"] for v in row_vectors} == {c.name for c in CORE_TABLE}
    for v in row_vectors:
        entry = BY_NAME[v["code"]]
        assert v["status"] == entry.status
        assert v["retryable"] == entry.retryable
        assert v["triggered"] is True, v["code"]
        assert v["response"]["error"]["code"] == v["code"]
        assert "hatm.v1.test.VECTORS" in v["verifies"]


def test_the_signing_vector_carries_the_base_not_only_the_signature(suite) -> None:
    """§13.1 asks for the exact signature base: a signature alone tells an
    implementer they disagree, the base tells them where."""
    req = next(v for v in suite["sections"]["signing"] if v["id"] == "signing/request")
    assert req["signature_base"].startswith('"@method": POST\n')
    assert "@signature-params" in req["signature_base"]
    resp = next(v for v in suite["sections"]["signing"] if v["id"] == "signing/response")
    assert resp["signature_base"].startswith('"@status": 200\n')


def test_the_high_s_and_der_signing_vectors_are_refused(suite) -> None:
    """§13.1: 'a high-s signature that MUST be refused, and a DER-encoded
    signature that MUST be refused.'"""
    high = next(v for v in suite["sections"]["signing"] if v["id"] == "signing/high-s-refused")
    der = next(v for v in suite["sections"]["signing"] if v["id"] == "signing/der-refused")
    assert high["expected_error"] == der["expected_error"] == "SIGNATURE_INVALID"
    assert high["refused"] is True
    assert der["refused"] is True


def test_signing_negatives_are_omissions_not_alterations(suite) -> None:
    """§13.1: one negative case per covered component OMITTED. Covers all
    four request components and all five response components, and every one
    of them must actually be refused by `signing.verify()`."""
    v = next(x for x in suite["sections"]["signing"]
            if x["id"] == "signing/negatives-one-per-covered-component")
    by_message = {"request": set(), "response": set()}
    for case in v["cases"]:
        assert case["refused"], case
        assert case["omitted_component"] not in case["signature_input"], (
            "the omitted component must actually be absent from Signature-Input, "
            "not merely have an altered value")
        by_message[case["message"]].add(case["omitted_component"])
    assert by_message["request"] == {"@method", "@authority", "@path", "content-digest"}
    assert by_message["response"] == {
        "@status", "@method;req", "@authority;req", "@path;req", "content-digest"}


def test_the_introduction_section_publishes_one_acceptance_and_four_refusals(suite) -> None:
    """§8.1 is a rule about what is *refused*, so a suite carrying only the
    positive case would pass against an implementation that accepted everything.
    Each negative also states the reference's own reason, and the short phrase
    beside it must be a substring of it -- the generator asserts that, so the
    phrase cannot drift into a caption nobody checks."""
    section = suite["sections"]["introduction"]
    accepted = [v for v in section if v.get("accepted") is True]
    refused = [v for v in section if v.get("accepted") is False]
    assert len(accepted) == 1 and len(refused) == 4

    v = accepted[0]
    assert v["introducers"] == ["alpha", "bravo"]
    assert v["introducers_min"] == 2
    assert v["statement_utf8"].split("\n") == [
        "hatm-psi-v1.0 introduction", f"operator_id={v['introduced_operator']}",
        f"thumbprint={v['introduced_key']['thumbprint']}"]
    assert not v["statement_utf8"].endswith("\n")
    assert bytes.fromhex(v["statement_hex"]).decode("utf-8") == v["statement_utf8"]
    # The keyid names the SPONSOR's key, never the key being introduced -- the
    # confusion an implementer is most likely to make from the shape alone.
    assert {i["sponsor"] for i in v["introductions"]} == {"alpha", "bravo"}
    assert all(i["keyid"] != v["introduced_key"]["thumbprint"] for i in v["introductions"])

    for case in refused:
        assert case["refused_because"] in case["reference_reason"]
    assert {c["refused_because"] for c in refused} == {
        "only 1 valid introduction, 2 required",
        "signature does not verify over the introduction statement",
        "sponsor bravo is not live",
        "signature is not low-s"}


def test_the_spatial_cells_are_distinct_except_the_antimeridian_pair(suite) -> None:
    """Every case names a position an implementation MUST place in the stated
    cell; the antimeridian pair is deliberately the *same* cell -- a point
    just east and just west of the line, both inside one H3 cell that
    straddles it, which is the actual check that case exists for. Every
    other case must land somewhere else, or a coincidental collision would
    hide a real divergence."""
    v = next(x for x in suite["sections"]["spatial"] if x["id"] == "spatial/cell-of-position")
    by_cell: dict[str, list[str]] = {}
    for c in v["cases"]:
        by_cell.setdefault(c["cell"], []).append(c["case"])
    shared = [cases for cases in by_cell.values() if len(cases) > 1]
    assert len(shared) == 1, by_cell
    assert set(shared[0]) == {"antimeridian-east", "antimeridian-west"}


def test_buckets_for_window_first_case_is_the_suites_own_cycle(suite) -> None:
    v = next(x for x in suite["sections"]["spatial"] if x["id"] == "spatial/buckets-for-window")
    assert v["cases"][0]["buckets"] == [482_136, 482_137]


def test_covering_lower_bound_is_a_subset_never_equality(suite) -> None:
    v = next(x for x in suite["sections"]["spatial"]
            if x["id"] == "spatial/covering-lower-bound")
    for e in v["must_include_elements"]:
        assert e.startswith("d:" + v["must_include_cell"])
        element.parse(e)
    # The vector's own contract is a lower bound: it names elements that MUST
    # be present, never a whole covering that MUST match exactly.
    assert "must_equal" not in v
    assert "exact_covering" not in v


def test_the_scalar_vector_publishes_both_uniform_inputs(suite) -> None:
    """§13.1's reproducibility promise: a party working from this vector alone
    must be able to recompute every scalar-dependent value in the suite,
    which needs the uniform bytes each session scalar was wide-reduced from."""
    v = next(x for x in suite["sections"]["crypto"] if x["id"] == "crypto/scalars")
    assert v["scalar_a"]["uniform_hex"] == vectors.SCALAR_A_UNIFORM.hex()
    assert v["scalar_b"]["uniform_hex"] == vectors.SCALAR_B_UNIFORM.hex()
    from psi_discovery.group import scalar_from_uniform
    assert v["scalar_a"]["scalar_hex"] == scalar_from_uniform(vectors.SCALAR_A_UNIFORM).hex()


def test_walkthrough_strings_appear_literally_in_section_1_7(suite) -> None:
    """§1.7's own promise: 'Every value below is produced by the reference
    implementation and appears in Appendix A ... so an implementation can be
    checked one step at a time.'"""
    text = SPEC.read_text(encoding="utf-8")
    start = text.index("### 1.7 Worked example")
    end = text.index("\n---\n", start)
    block = text[start:end]
    v = next(x for x in suite["sections"]["walkthrough"] if x["id"] == "walkthrough/example")
    assert all(e in block for e in v["elements"])
    assert v["canary"] in block
    assert v["params_digest"] in block


def test_the_full_worked_exchange_pins_both_audit_outcomes(suite) -> None:
    v = next(x for x in suite["sections"]["exchange"]
            if x["id"] == "exchange/full-worked-exchange")
    assert v["initiator_record"]["outcome"] == "OK"
    assert v["responder_record"]["outcome"] == "OK"
    assert v["initiator_record"]["canary_ok"] is True
    assert v["responder_record"]["canary_ok"] is True
    # The planted craft's element is a real match, and the canary never
    # appears in the reported/recorded matches (canary.NOT_A_MATCH).
    planted = v["planted_craft"]
    assert any(planted["cell"] in m for m in v["initiator_record"]["matched"])
    assert all(m.startswith("d:") for m in v["initiator_record"]["matched"])
    assert v["initiator_record"]["matched"] == v["responder_record"]["matched"]
    for step in ("step1_initiate_request", "step2_respond_response",
                "step3_complete_request", "step4_finish_response"):
        assert v[step], step


def test_ordering_preservation_shows_wrong_attribution_same_count(suite) -> None:
    """The only guard against a reorder: flow.CROSS_CHECK's count is provably
    invariant under a permutation, so it cannot see this."""
    v = next(x for x in suite["sections"]["exchange"]
            if x["id"] == "exchange/ordering-preserved")
    assert v["count_with_correct_order"] == v["count_with_reordered_array"]
    assert v["matched_with_correct_order"] != v["matched_with_reordered_array"]
    assert v["matched_with_correct_order"][0] != v["matched_with_reordered_array"][0]


def test_idempotent_retry_cases(suite) -> None:
    refreshed = next(x for x in suite["sections"]["exchange"]
                     if x["id"] == "exchange/idempotent-retry-refreshed-envelope")
    assert refreshed["responses_identical"] is True
    assert (refreshed["first_complete_request"]["responder_elements_double_encrypted"]
           == refreshed["retried_complete_request"]["responder_elements_double_encrypted"])
    assert (refreshed["first_complete_request"]["timestamp"]
           != refreshed["retried_complete_request"]["timestamp"])

    altered = next(x for x in suite["sections"]["exchange"]
                  if x["id"] == "exchange/idempotent-retry-altered-array")
    assert altered["expected_error"] == "SESSION_STATE_INVALID"
    assert altered["response"]["error"]["code"] == "SESSION_STATE_INVALID"


def test_array_length_mismatch_is_malformed_request(suite) -> None:
    v = next(x for x in suite["sections"]["exchange"]
            if x["id"] == "exchange/array-length-mismatch")
    assert v["expected_error"] == "MALFORMED_REQUEST"
    assert v["response"]["error"]["code"] == "MALFORMED_REQUEST"
    assert v["returned_count"] == v["sent_count"] - 1
    assert v["initiator_record_outcome"] == "FAILED"


def test_count_mismatch_outcomes_on_both_sides(suite) -> None:
    """§6.6: the responder answers rather than refusing, and the verdict is
    terminal for the session on both sides."""
    v = next(x for x in suite["sections"]["exchange"] if x["id"] == "exchange/count-mismatch")
    assert v["responder_record_outcome"] == v["initiator_record_outcome"] == "FAILED_INCONSISTENT"
    assert v["responder_record_local_cause"] == "count mismatch"
    assert v["retry_is_still_refused"]["error"]["code"] == "SESSION_STATE_INVALID"
    assert (v["responder_answers_with_its_own_count"]["intersections_found"]
           != v["complete_request_with_inflated_count"]["intersections_found"])


def test_the_emitted_file_round_trips_as_json(tmp_path, suite) -> None:
    out = tmp_path / "appendix-a.json"
    assert vectors.main(["--out", str(out)]) == 0
    assert json.loads(out.read_text()) == json.loads(json.dumps(suite))
    assert out.read_text().endswith("\n")


def test_the_published_file_is_what_the_generator_emits(tmp_path) -> None:
    """The checked-in `appendix-a.json` MUST equal a fresh generation, byte
    for byte.

    Byte-stability was checked generate()-vs-generate(), which proves the
    generator is deterministic and says nothing about the file counterparties
    are handed. That file is the conformance target, and any silent change to
    it -- for example a bulk find-and-replace of a digest string that touches
    the field but leaves every hash beneath it computed under the old tag --
    is otherwise invisible to the suite.
    """
    published = ROOT / "testkit" / "vectors" / "appendix-a.json"
    if not published.exists():
        pytest.skip("published suite not present")
    fresh = tmp_path / "appendix-a.json"
    assert vectors.main(["--out", str(fresh)]) == 0
    assert published.read_bytes() == fresh.read_bytes(), (
        "testkit/vectors/appendix-a.json is stale -- regenerate it with\n"
        "  python -m psi_discovery.vectors --out testkit/vectors/appendix-a.json"
    )
