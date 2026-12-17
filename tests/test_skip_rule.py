"""`--refuse-unlisted-skips` (tests/conftest.py), exercised rather than assumed.

The option is what stands between a missing file and a green run, and it does its
work in hooks that no ordinary test touches: if it stopped refusing, every other
test would still pass. So it runs here against a throwaway suite that skips in each
of the three ways this suite does -- `pytest.skip` in a test, a `skipif` marker, and
a module skipped while it is collected.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

CONFTEST = pathlib.Path(__file__).resolve().parent / "conftest.py"
EMPTY = "ALLOWED_SKIPS: tuple[str, ...] = ()"

SUITE = {
    "test_in_body.py": "import pytest\n\n"
                       "def test_skips():\n    pytest.skip('a file in the body is missing')\n\n"
                       "def test_passes():\n    pass\n",
    "test_marker.py": "import pytest\n\n"
                      "@pytest.mark.skipif(True, reason='a file the marker reads is missing')\n"
                      "def test_skips():\n    pass\n",
    "test_module.py": "import pytest\n\n"
                      "pytest.skip('a file the module reads is missing', allow_module_level=True)\n",
}
REASONS = ("a file in the body is missing", "a file the marker reads is missing",
           "a file the module reads is missing")


def run(tmp_path: pathlib.Path, *args: str, allowed: tuple[str, ...] = ()):
    conftest = CONFTEST.read_text(encoding="utf-8")
    assert conftest.count(EMPTY) == 1, "the allowlist is no longer written as this test expects"
    (tmp_path / "conftest.py").write_text(
        conftest.replace(EMPTY, f"ALLOWED_SKIPS: tuple[str, ...] = {allowed!r}"), encoding="utf-8")
    for name, body in SUITE.items():
        (tmp_path / name).write_text(body, encoding="utf-8")
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *args],
                          cwd=tmp_path, capture_output=True, text=True)


def test_without_the_option_a_skip_is_only_a_skip(tmp_path) -> None:
    r = run(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "1 passed, 3 skipped" in r.stdout
    assert "REFUSED" not in r.stdout


def test_with_the_option_every_unlisted_skip_fails_the_run_and_is_named(tmp_path) -> None:
    r = run(tmp_path, "--refuse-unlisted-skips")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "REFUSED: 3 skipped" in r.stdout
    for reason in REASONS:
        assert reason in r.stdout


def test_an_allowlisted_reason_passes_and_only_that_one(tmp_path) -> None:
    r = run(tmp_path, "--refuse-unlisted-skips", allowed=REASONS[:1])
    assert r.returncode == 1, r.stdout + r.stderr
    assert "REFUSED: 2 skipped" in r.stdout
    r = run(tmp_path, "--refuse-unlisted-skips", allowed=REASONS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "REFUSED" not in r.stdout


def test_a_failing_run_stays_failed(tmp_path) -> None:
    (tmp_path / "test_fails.py").write_text("def test_fails():\n    assert False\n",
                                            encoding="utf-8")
    r = run(tmp_path, "--refuse-unlisted-skips", allowed=REASONS)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "1 failed" in r.stdout
