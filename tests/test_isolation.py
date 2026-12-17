"""The reference stands alone: nothing under `reference/psi_discovery/` or `tests/` may reach
into the archived v0.4.6 service, its vendored reference, its deployment code or
the repository's tooling.

The two protocols speak different wire versions, use different groups and have
disjoint dependency sets. Nothing fails when that boundary slips, which is
exactly why it is asserted here rather than left to discipline.
"""
from __future__ import annotations

import ast
import pathlib

import psi_discovery

ROOT = pathlib.Path(__file__).resolve().parent.parent
#: Top-level import names that belong to the archived service or to repository
#: tooling, none of which the reference may depend on.
FORBIDDEN = ("archive", "hatm_psi", "vendor", "infra", "tools")
WALK = ("reference", "tests")


def _imported_roots(path: pathlib.Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def test_the_reference_never_imports_the_archived_service_or_the_tooling() -> None:
    offenders = []
    for top in WALK:
        for path in sorted((ROOT / top).rglob("*.py")):
            for root in _imported_roots(path) & set(FORBIDDEN):
                offenders.append(f"{path.relative_to(ROOT)} imports {root}")
    assert not offenders, (
        "the v1.0 reference must stand alone:\n  " + "\n  ".join(offenders)
    )


def test_the_reference_package_is_importable_without_the_service_dependencies() -> None:
    """gmpy2 was the archived service's hard dependency; this package must not need it."""
    for path in sorted((ROOT / "reference" / "psi_discovery").rglob("*.py")):
        assert "gmpy2" not in _imported_roots(path), path


def test_the_reference_under_test_is_this_tree_s_own() -> None:
    """An installed copy of the reference elsewhere would otherwise be tested in
    place of the one beside these tests, with the run still green; `pythonpath`
    in `pyproject.toml` is what prevents it.
    """
    here = pathlib.Path(psi_discovery.__file__).resolve()
    expected = (ROOT / "reference" / "psi_discovery").resolve()
    assert here.is_relative_to(expected), f"loaded {here}, expected under {expected}"


def test_the_package_version_is_the_specification_s_revision() -> None:
    """A release's package version is the core's document revision (the tag is `v` + it).

    A working label (`1.0-dev`, `1.0-rc.2`) is expected to move, so nothing is asserted
    about it; the test still runs, so the file it reads cannot go missing unseen.
    """
    import re

    text = (ROOT / "spec" / "discovery" / "HATM_PSI_SPEC_v1.0.md").read_text(encoding="utf-8")
    found = re.search(r"\*\*Document revision: `([^`]+)`\.\*\*", text)
    assert found, "the core has no 'Document revision' line"
    revision = found.group(1)
    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", revision):
        assert psi_discovery.__version__ == revision
