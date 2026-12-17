"""`testkit/hosted/gate1_cases.py`: the table both drivers read, and what refuses a table that
cannot be run as written.

The rows themselves are proved by being sent -- `tests/hosted/test_mock_conformance.py`
sends `PROBES`, every row of `CASES` among them, from the mock --
so what is left to test here is the table's own soundness and where each row goes.
"""
from __future__ import annotations

import pytest
from psi_discovery import errors

from testkit.hosted import gate1_cases
from testkit.hosted.gate1_cases import CASES, PROBES, ROW, Case, check_table


def test_a_code_the_table_lost_is_refused_unless_the_row_is_an_accept_row() -> None:
    gone = Case("gone", "NO_SUCH_CODE", "a pin bump removed it", faults=(2,))
    assert check_table([gone]) == ["gone: 'NO_SUCH_CODE' is not in errors.TABLE"]
    assert check_table([Case("ok", gate1_cases.ACCEPT, "must be answered 200", accept=True)]) == []


@pytest.mark.parametrize("faults,refused", [((1, 1), True), ((7, 7), True), ((1, 7, 7), True),
                                            ((8, 8), False), ((9, 9), False), ((2, 7), False)])
def test_two_faults_in_one_stage_need_that_stages_sub_order(faults, refused) -> None:
    """Stage 1 has no sub-order (`errors.SUBORDERS`), so a row with two stage-1 faults
    would hold a responder to the table's own order, which no text promises."""
    expect = next(code.name for code in errors.TABLE if code.stage == min(faults))
    reasons = check_table([Case("two", expect, "", faults=faults)])
    assert bool(reasons) is refused, reasons


def test_both_tables_are_sound() -> None:
    assert check_table(CASES) == [] and check_table(PROBES) == []
    assert PROBES[:len(CASES)] == CASES, "the mock sends every row the joiner-side tool does"
    assert len({case.name for case in PROBES}) == len(PROBES) == len(CASES) + 40


def test_every_refusal_row_expects_the_earliest_stage_it_trips() -> None:
    """The property Gate 1's third item is about, for the mock's rows as for the tool's."""
    for case in PROBES:
        if case.accept:
            assert not case.faults, case.name
        else:
            assert case.faults and ROW[case.expect].stage == min(case.faults), case.name


def test_phase_puts_each_row_where_its_state_is() -> None:
    """A row goes to stage 9's unclaimed cycle only when stage 9 is its EARLIEST stage:
    refused earlier, it needs no cycle and is sent at any time."""
    phases = {case.name: case.phase for case in PROBES}
    assert phases["rate-limited"] == "burst"
    assert phases["repeated-session-id"] == phases["edge-created-minus-30"] == "after_claim"
    assert {name for name, phase in phases.items() if phase == "stage9"} == {
        "declaration-empty", "over-cap", "identity-element", "repeated-element", "small-over-cap"}
    for refused_earlier in ("bad-cycle-and-empty", "unknown-key-and-over-cap",
                            "wrong-parity-and-empty"):
        assert phases[refused_earlier] is None, refused_earlier
    assert phases["complete-legal-reordered-params"] == "round3"
