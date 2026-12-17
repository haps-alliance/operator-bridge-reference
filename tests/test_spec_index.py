"""Appendix E says it is "regenerated from the document text". This makes that true.

The claim was accurate about the practice and not about the repository: the index
was maintained by hand and nothing checked it. A claimed mechanical guarantee that
no machine performs is worse than an unclaimed one, because it stops anyone looking
-- and the two things it catches are both invisible to a careful reader. An *orphan*
(indexed, never defined) is reported uncovered by the vector suite forever; a
*dangling reference* (cited in the prose, never defined) reads as a requirement and
imposes nothing.

The generator is invoked as a subprocess rather than imported: `test_isolation`
forbids this package from importing `tools`, and that rule is worth more than the
convenience of an in-process call. It also means this test exercises the command a
person actually runs.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "spec_index.py"
SPEC = ROOT / "spec" / "discovery" / "HATM_PSI_SPEC_v1.0.md"
AUTHZ_SPEC = ROOT / "spec" / "discovery" / "HATM_PSI_AUTHZ_EXTENSION_v1.0.md"
# Both are skip conditions, not failures. This test is about *our* document
# hygiene, and the generator lives outside the package a counterparty receives --
# so a conformance run that unpacks the reference and the specification alone must
# skip it rather than report a failure the counterparty cannot act on and did not
# cause. Verified by unpacking the package and running the suite in it.
pytestmark = pytest.mark.skipif(
    not (SPEC.exists() and TOOL.exists()),
    reason="specification or spec_index.py not present (packaged reference)")


def test_appendix_e_matches_the_document() -> None:
    """All four conditions at once: no duplicate definition, nothing defined but
    unindexed, no indexed orphan, and no id cited but never defined."""
    r = subprocess.run([sys.executable, str(TOOL), "--check"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "requirements defined" in r.stdout


@pytest.mark.skipif(not AUTHZ_SPEC.exists(), reason="authz extension document not present")
def test_the_extension_appendix_e_matches_its_document() -> None:
    """The extension keeps its own Appendix E (23 ids) and cites the core's
    ids too (`flow.PREPARE`, `canary.FAIL_CLOSED`, `api.EXTENSIONS`, ...);
    `--defined-in` is what tells the checker those citations are not dangling
    references to a requirement this document never defines."""
    r = subprocess.run(
        [sys.executable, str(TOOL), "--doc", str(AUTHZ_SPEC),
         "--defined-in", str(SPEC), "--check"],
        capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "requirements defined" in r.stdout
