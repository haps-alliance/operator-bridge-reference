"""The suite's one rule about skips.

Several tests skip when a file they read is absent: the jurisdiction artifact, a
published vector suite, the OpenAPI documents, the specification and its index
tool. That is right in the implementer package, which ships the reference and its
suite without the document tooling, so a counterparty's run is not red for a file
it was never sent. In this repository the same guard is a silent failure: move or
lose the artifact and every test that reads it skips, with the run still green.

So CI runs the suite with `--refuse-unlisted-skips`, and a skip whose reason is not
in `ALLOWED_SKIPS` fails the run. The list is empty because every file every test
reads is present here; a reason belongs on it only for a skip this repository
cannot avoid, and adding one is a change a reviewer sees. Without the option
nothing changes, which is what keeps the package's own run as it is.
"""
from __future__ import annotations

import os

import pytest

#: Skip reasons, verbatim, that do not fail a `--refuse-unlisted-skips` run.
ALLOWED_SKIPS: tuple[str, ...] = ()

OPTION = "--refuse-unlisted-skips"

#: (location, reason) of every skip in this run, from collection and from tests.
_skips: list[tuple[str, str]] = []


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        OPTION, action="store_true",
        help="fail the run if a test is skipped for a reason not in ALLOWED_SKIPS "
             "(tests/conftest.py)")


def _record(report) -> None:
    # An xfail is reported as skipped too; it is not a missing file, so not ours.
    if not report.skipped or hasattr(report, "wasxfail"):
        return
    path, line, message = report.longrepr
    reason = message.removeprefix("Skipped: ")
    _skips.append((path if line is None else f"{path}:{line}", reason))


def pytest_collectreport(report) -> None:
    _record(report)


def pytest_runtest_logreport(report) -> None:
    _record(report)


def _refused() -> list[tuple[str, str]]:
    return [(where, why) for where, why in _skips if why not in ALLOWED_SKIPS]


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if session.config.getoption(OPTION) and _refused() and exitstatus == pytest.ExitCode.OK:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(terminalreporter, exitstatus: int, config: pytest.Config) -> None:
    refused = _refused()
    if not config.getoption(OPTION) or not refused:
        return
    terminalreporter.section("skips not on the allowlist")
    for where, why in refused:
        terminalreporter.line(f"{os.path.relpath(where, config.rootpath)}: {why}")
    terminalreporter.line(
        f"REFUSED: {len(refused)} skipped for a reason not in ALLOWED_SKIPS "
        "(tests/conftest.py). In this repository a skip means a file or a package "
        "a test needs is missing.", red=True)
