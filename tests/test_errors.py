"""§7.5-§7.6 — the envelope, the code table, and the evaluation order.

The core's §7.6 table (18 codes) and its stage sub-orders are held against the
core specification's own markdown. Stage 3 belongs entirely to the `authz-v1`
extension (the core reserves it and defines no condition there), so its four
codes and their place in the table are held against the extension document
instead -- a second, parallel check, exactly as the two documents are
maintained separately.
"""
from __future__ import annotations

import pathlib
import re

import pytest

from psi_discovery import errors
from psi_discovery.errors import (
    AUTHORIZATION_SUBORDER, AUTHZ, BY_NAME, CORE_TABLE, EXTENSION_CODES, TABLE,
    ProtocolError, envelope, first_failing, retryable,
)

SPEC_DIR = pathlib.Path(__file__).resolve().parent.parent / "spec" / "discovery"
CORE_SPEC = SPEC_DIR / "HATM_PSI_SPEC_v1.0.md"
AUTHZ_SPEC = SPEC_DIR / "HATM_PSI_AUTHZ_EXTENSION_v1.0.md"

ROW = re.compile(r"^\| (\d{3}) \| `([A-Z_]+)` \| (.+?) \| (\*\*yes\*\*|no) \|$", re.M)


def _rows(text: str) -> list[tuple[str, str, str, str]]:
    return ROW.findall(text)


def _eval_order_row(text: str, stage: int) -> list[str]:
    """The arrow-separated code list inside one `api.EVAL_ORDER` table cell."""
    m = re.search(rf"^\| {stage} \| [^|]+ \| (.+) \|$", text, re.M)
    assert m, f"no EVAL_ORDER row found for stage {stage}"
    return re.findall(r"`([A-Z_]+)`", m.group(1))


class TestCoreTableMatchesTheCoreSpecification:
    """Held mechanically, because a table copied by hand drifts silently."""

    @pytest.fixture(scope="class")
    @classmethod
    def rows(cls):
        return _rows(CORE_SPEC.read_text(encoding="utf-8"))

    def test_every_row_is_present_with_the_same_status(self, rows) -> None:
        assert len(rows) == len(CORE_TABLE) == 18
        for status, name, _cause, _retry in rows:
            assert name in BY_NAME, f"{name} is in the spec table and not in the code"
            assert BY_NAME[name].extension is None, f"{name} is core in the spec"
            assert BY_NAME[name].status == int(status), name

    def test_retryability_matches_row_for_row(self, rows) -> None:
        for _status, name, _cause, retry in rows:
            assert BY_NAME[name].retryable == (retry == "**yes**"), name

    def test_the_core_table_adds_nothing_the_spec_does_not_have(self, rows) -> None:
        assert {n for _, n, _, _ in rows} == {c.name for c in CORE_TABLE}

    def test_exactly_three_core_codes_are_retryable(self, rows) -> None:
        """A count, so that adding a retryable code is a deliberate act. The
        fourth retryable code overall, AUTHORIZATION_EXPIRED, is the
        extension's alone."""
        assert sum(1 for c in CORE_TABLE if c.retryable) == 3
        assert {c.name for c in CORE_TABLE if c.retryable} == {
            "RATE_LIMITED", "INTERNAL_ERROR", "DECLARATION_UNAVAILABLE"}


class TestExtensionTableMatchesTheExtensionSpecification:
    @pytest.fixture(scope="class")
    @classmethod
    def rows(cls):
        return _rows(AUTHZ_SPEC.read_text(encoding="utf-8"))

    def test_every_row_is_present_with_the_same_status(self, rows) -> None:
        ext = EXTENSION_CODES[AUTHZ]
        assert len(rows) == len(ext) == 4
        for status, name, _cause, _retry in rows:
            assert BY_NAME[name].extension == AUTHZ
            assert BY_NAME[name].status == int(status), name

    def test_retryability_matches_row_for_row(self, rows) -> None:
        for _status, name, _cause, retry in rows:
            assert BY_NAME[name].retryable == (retry == "**yes**"), name

    def test_exactly_one_extension_code_is_retryable(self, rows) -> None:
        assert sum(1 for c in EXTENSION_CODES[AUTHZ] if c.retryable) == 1
        assert {c.name for c in EXTENSION_CODES[AUTHZ] if c.retryable} == {
            "AUTHORIZATION_EXPIRED"}

    def test_the_403_row_order_matches_the_stage_3_suborder(self, rows) -> None:
        """The three 403 rows happen to be written in the extension's own
        `authz.PRESENT` evaluation order (presence, structure/binding/scope,
        temporal) -- this pins that coincidence is not one, so the table
        cannot drift from the sub-order it must agree with."""
        order_403 = tuple(name for status, name, *_ in rows if status == "403")
        assert order_403 == AUTHORIZATION_SUBORDER


class TestFullTableIsThePartition:
    def test_table_is_exactly_core_plus_extension(self) -> None:
        assert len(TABLE) == 22
        assert set(TABLE) == set(CORE_TABLE) | set(EXTENSION_CODES[AUTHZ])
        assert not (set(CORE_TABLE) & set(EXTENSION_CODES[AUTHZ]))

    def test_four_codes_overall_are_retryable(self) -> None:
        assert sum(1 for c in TABLE if c.retryable) == 4


class TestEvaluationOrder:
    """The cases a one-vector-per-row suite cannot reach: two conditions true
    at once, where the order picks between them."""

    def test_transport_auth_precedes_parsing(self) -> None:
        """The only stage that genuinely could not be split any other way: the
        signature covers the body's content-digest rather than its contents."""
        assert first_failing(
            ["MALFORMED_REQUEST", "SIGNATURE_INVALID"]).name == "SIGNATURE_INVALID"

    def test_version_precedes_freshness(self) -> None:
        assert first_failing(
            ["UNSUPPORTED_VERSION", "TIMESTAMP_INVALID"]).name == "UNSUPPORTED_VERSION"

    def test_freshness_precedes_cycle(self) -> None:
        assert first_failing(
            ["TIMESTAMP_INVALID", "CYCLE_INVALID"]).name == "TIMESTAMP_INVALID"

    def test_the_four_hundreds_are_not_one_stage(self) -> None:
        """Parsing is stage 2, content validation stage 9, six stages between."""
        assert first_failing(
            ["DECLARATION_TOO_LARGE", "MALFORMED_REQUEST"]).name == "MALFORMED_REQUEST"
        assert first_failing(
            ["ELEMENT_INVALID", "SESSION_UNKNOWN"]).name == "SESSION_UNKNOWN"

    def test_session_precedes_content(self) -> None:
        assert first_failing(
            ["ELEMENT_INVALID", "SESSION_DUPLICATE_ID"]).name == "SESSION_DUPLICATE_ID"

    def test_capacity_is_last(self) -> None:
        assert first_failing(
            ["DECLARATION_UNAVAILABLE", "SESSION_DUPLICATE_CYCLE"]
        ).name == "SESSION_DUPLICATE_CYCLE"

    def test_internal_error_never_competes(self) -> None:
        """It has no stage: it may arise at any point."""
        assert BY_NAME["INTERNAL_ERROR"].stage is None
        assert first_failing(["INTERNAL_ERROR", "CYCLE_INVALID"]).name == "CYCLE_INVALID"
        assert first_failing(["INTERNAL_ERROR"]) is None

    def test_no_condition_at_all_is_not_an_error(self) -> None:
        assert first_failing([]) is None

    def test_an_unknown_condition_is_refused(self) -> None:
        with pytest.raises(ValueError, match="not §7.6 codes"):
            first_failing(["NOT_A_CODE"])


class TestStage3IsReservedInTheCoreAndPopulatedByTheExtension:
    """Stage 3 is where the two documents meet: the core defines the slot and
    the extension defines what goes in it."""

    def test_no_core_code_occupies_stage_3(self) -> None:
        assert not [c for c in CORE_TABLE if c.stage == 3]

    def test_every_extension_stage_3_code_is_in_the_suborder(self) -> None:
        assert {c.name for c in EXTENSION_CODES[AUTHZ] if c.stage == 3} == \
            set(AUTHORIZATION_SUBORDER)

    def test_authorization_precedes_version_rate_freshness_and_cycle(self) -> None:
        for core_code in ("UNSUPPORTED_VERSION", "RATE_LIMITED",
                          "TIMESTAMP_INVALID", "CYCLE_INVALID"):
            assert first_failing(
                [core_code, "AUTHORIZATION_MISSING"]).name == "AUTHORIZATION_MISSING", core_code

    def test_presence_precedes_everything_in_the_403_bucket(self) -> None:
        assert first_failing(
            ["AUTHORIZATION_INVALID", "AUTHORIZATION_MISSING"]
        ).name == "AUTHORIZATION_MISSING"

    def test_an_assertion_both_invalid_and_expired_is_invalid(self) -> None:
        """Temporal is evaluated last, so a genuinely broken assertion does not
        get the retryable code and send the peer back for another round of the
        same one."""
        assert first_failing(
            ["AUTHORIZATION_EXPIRED", "AUTHORIZATION_INVALID"]
        ).name == "AUTHORIZATION_INVALID"

    def test_merely_stale_gets_the_retryable_code(self) -> None:
        assert first_failing(["AUTHORIZATION_EXPIRED"]).name == "AUTHORIZATION_EXPIRED"
        assert retryable("AUTHORIZATION_EXPIRED")

    def test_scope_mismatch_is_last_in_stage_8_after_every_session_condition(self) -> None:
        """§3.2: 'SCOPE_MISMATCH is evaluated at stage 8, after every session
        condition -- a scope claim about a session that does not exist is
        meaningless.'"""
        for session_code in ("ROLE_CONFLICT", "SESSION_DUPLICATE_ID",
                             "SESSION_DUPLICATE_CYCLE", "SESSION_UNKNOWN",
                             "SESSION_EXPIRED", "SESSION_STATE_INVALID"):
            assert first_failing(
                [session_code, "SCOPE_MISMATCH"]).name == session_code, session_code

    def test_scope_mismatch_precedes_content(self) -> None:
        """'... and before any element is processed.'"""
        assert first_failing(["SCOPE_MISMATCH", "ELEMENT_INVALID"]).name == "SCOPE_MISMATCH"


class TestTheSubOrdersMatchTheSpecificationText:
    """§7.6's `api.EVAL_ORDER` table writes stages 8 and 9 as arrow-separated
    code lists precisely so this comparison is possible. Transcribing a
    normative order into code by hand and then testing the code against
    itself proves the transcription is self-consistent, which is not the
    property anyone wants."""

    @pytest.fixture(scope="class")
    @classmethod
    def core_text(cls):
        return CORE_SPEC.read_text(encoding="utf-8")

    def test_stage_8_matches_the_core_codes_in_the_stated_order(self, core_text) -> None:
        stated = _eval_order_row(core_text, 8)
        core_names = {c.name for c in CORE_TABLE}
        # STAGE8_SUBORDER also carries SCOPE_MISMATCH, an extension addition the
        # core's own table cell never lists; filtering to core names is what
        # makes this a fair comparison rather than a guaranteed mismatch.
        assert stated == [c for c in errors.STAGE8_SUBORDER if c in core_names]

    def test_stage_9_matches_the_stated_order_exactly(self, core_text) -> None:
        assert _eval_order_row(core_text, 9) == list(errors.STAGE9_SUBORDER)

    def test_every_code_in_a_staged_suborder_appears_in_it(self) -> None:
        """A sub-order that omits a code makes `first_failing` raise rather
        than silently fall back -- but only if the omission is noticed, which
        is this."""
        for stage in sorted(errors.SUBORDERS):
            in_stage = {c.name for c in errors.TABLE if c.stage == stage}
            assert set(errors.SUBORDERS[stage]) == in_stage, stage

    def test_declaration_too_large_beats_element_invalid_per_the_stage_9_row(self) -> None:
        """The content sub-order is size before contents: an array that is both
        over the cap and full of invalid elements is refused for being too
        large, since size is decided before any element is decoded."""
        assert errors.first_failing(
            ["DECLARATION_TOO_LARGE", "ELEMENT_INVALID"]).name == "DECLARATION_TOO_LARGE"


class TestEnvelope:
    def test_retryable_is_filled_from_the_table_not_by_the_caller(self) -> None:
        """So the envelope and §7.6 cannot drift."""
        assert envelope("RATE_LIMITED", "4 per minute, try in 12s")["error"]["retryable"]
        assert not envelope("CYCLE_INVALID", "cycle 5957603 is behind")["error"]["retryable"]

    def test_a_message_restating_its_code_is_refused(self) -> None:
        """[hatm.v1.api.ERROR_ENVELOPE] -- `message` exists to tell a human
        *which* cycle, field or condition; a message equal to its code
        conforms and says nothing."""
        for bad in ("CYCLE_INVALID", "cycle invalid", "  Cycle_Invalid  ", ""):
            with pytest.raises(ValueError, match="restate"):
                envelope("CYCLE_INVALID", bad)

    def test_detail_is_optional_and_omitted_when_empty(self) -> None:
        assert "detail" not in envelope("INTERNAL_ERROR", "storage timeout")["error"]
        e = envelope("DECLARATION_TOO_LARGE", "14 over", {"cap": 12288, "got": 12302})
        assert e["error"]["detail"] == {"cap": 12288, "got": 12302}

    def test_an_unknown_code_is_refused(self) -> None:
        with pytest.raises(ValueError, match="not a §7.6 code"):
            envelope("MADE_UP", "whatever")

    def test_protocol_error_carries_the_envelope(self) -> None:
        err = ProtocolError("SESSION_STATE_INVALID", "out of sequence for this session")
        assert err.code.status == 409
        assert err.envelope()["error"]["code"] == "SESSION_STATE_INVALID"
        assert err.envelope()["error"]["retryable"] is False

    def test_protocol_error_refuses_an_unknown_code_at_construction(self) -> None:
        with pytest.raises(ValueError, match="not a §7.6 code"):
            ProtocolError("MADE_UP", "whatever")
