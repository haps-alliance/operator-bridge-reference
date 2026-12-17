"""The hosted mock's code, and the four things its layout must keep true.

`testkit/hosted/` is a conformance target: what a joiner measures itself against, so it
may depend on the reference, on the standard library and on a short list of packages
that are pinned with hashes -- and on nothing else. Its tests run under `tests/hosted/`,
which the implementer package does not ship, and CI runs them twice: against this
repository's reference, and against the release in service. Nothing in these tests
fails when the layout slips -- an import of a package nobody pinned runs on any machine
that happens to have it, a lock missing a hash installs anyway until the one platform
that needs it, and a run that was meant to read the released reference reads the working
tree's without a word -- which is why each is asserted here.
"""
from __future__ import annotations

import ast
import importlib.metadata
import os
import pathlib
import re
import subprocess
import sys
import tomllib

import psi_discovery

ROOT = pathlib.Path(__file__).resolve().parents[2]
HOSTED = ROOT / "testkit" / "hosted"
REQUIREMENTS = HOSTED / "requirements.txt"

#: The only places the reference under test may be, set by CI for the run that reads the
#: release in service. Unset means this repository's own `reference/psi_discovery/`.
REFERENCE_ROOT_VARIABLE = "HOSTED_REFERENCE_ROOT"

_PIN = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<version>[0-9][^\s;]*)"
                  r"(?P<hashes>(?: --hash=sha256:[0-9a-f]{64})+)$")


def _normalised(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _logical_lines(text: str) -> list[str]:
    """The requirement lines as pip reads them: a backslash joins the next physical line,
    and blank and comment lines are nothing."""
    lines, joined = [], ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not joined and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            joined += stripped[:-1].strip() + " "
            continue
        lines.append((joined + stripped).strip())
        joined = ""
    assert not joined, f"{REQUIREMENTS.relative_to(ROOT)} ends inside a continuation line"
    return lines


def _pinned() -> dict[str, list[str]]:
    """Normalised package name -> its hashes, for every requirement in the file."""
    pinned: dict[str, list[str]] = {}
    for line in _logical_lines(REQUIREMENTS.read_text(encoding="utf-8")):
        found = _PIN.match(line)
        assert found, (f"{REQUIREMENTS.relative_to(ROOT)}: not an exact pin with hashes, or "
                       f"a requirement running into the next one: {line[:120]!r}")
        name = _normalised(found["name"])
        assert name not in pinned, f"{name} is pinned twice"
        pinned[name] = re.findall(r"--hash=sha256:([0-9a-f]{64})", found["hashes"])
    return pinned


def _imported_roots(path: pathlib.Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def _reference_dependencies() -> set[str]:
    """What the reference's own `pyproject.toml` asks for, runtime and dev: the hosted
    code is installed beside it, by the same `pip install -e ".[dev]"`."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    specs = [*project.get("dependencies", []), *project["optional-dependencies"]["dev"]]
    return {_normalised(re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", spec)[0]) for spec in specs}


def test_hosted_imports_only_the_reference_and_itself() -> None:
    """Every module under `testkit/hosted/` imports the standard library, `psi_discovery`,
    `testkit`, and packages that are pinned in `testkit/hosted/requirements.txt` or are the
    reference's own dependencies -- never an operator's service, never a test helper, never
    a package nobody pinned. A conformance target that imports an implementation tests
    whether two implementations agree with each other, which is not what it is for."""
    allowed_distributions = set(_pinned()) | _reference_dependencies()
    owners = importlib.metadata.packages_distributions()
    modules = sorted(HOSTED.glob("*.py"))
    assert modules, "no module found under testkit/hosted/"
    offenders = []
    for path in modules:
        for root in sorted(_imported_roots(path)):
            if root in sys.stdlib_module_names or root in ("psi_discovery", "testkit"):
                continue
            distributions = {_normalised(d) for d in owners.get(root, ())}
            if not distributions & allowed_distributions:
                offenders.append(f"{path.relative_to(ROOT)} imports {root}")
    assert not offenders, "\n  ".join(["testkit/hosted/ imports beyond its allowance:", *offenders])


def test_every_pinned_requirement_is_hash_locked() -> None:
    """`pip install --require-hashes` refuses an unhashed pin, but a hash line lost from a
    lock leaves one that still installs -- until a platform whose artifact was the lost
    line. So the file is read as pip reads it and held to its own shape: an exact pin, each
    hash a well-formed sha256, none repeated, and at least two of them -- a lock lists every
    artifact of the release, and the smallest release has an sdist and a wheel. A hash
    line deleted from the end of a block also leaves a continuation running into the next
    requirement, which the parse refuses."""
    pinned = _pinned()
    assert pinned, f"{REQUIREMENTS.relative_to(ROOT)} pins nothing"
    problems = []
    for name, hashes in pinned.items():
        if len(set(hashes)) != len(hashes):
            problems.append(f"{name} repeats a hash")
        if len(hashes) < 2:
            problems.append(f"{name} names {len(hashes)} artifact hash, a lock names every one")
    assert not problems, "\n  ".join(["hashes missing or repeated:", *problems])


def test_the_mock_gate1_tool_is_the_conformance_capable_one() -> None:
    """`testkit/mock_gate1.py` is the file a joiner is handed. An older copy that only
    fetches and verifies attestations still starts, still passes its own tests, and sends
    the joiner to a command that does not exist: so its commands are read off `--help`."""
    done = subprocess.run([sys.executable, str(ROOT / "testkit" / "mock_gate1.py"), "--help"],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr[-400:]
    listed = re.search(r"\{([a-z0-9,-]+)\}", done.stdout)
    assert listed, done.stdout[:400]
    commands = set(listed[1].split(","))
    assert {"conformance", "report", "gate1"} <= commands, sorted(commands)


def test_the_reference_under_test_is_the_one_ci_names() -> None:
    """CI runs this directory against the release in service by putting its `psi_discovery`
    first on `PYTHONPATH` and naming it in `HOSTED_REFERENCE_ROOT`, and passes
    `-o pythonpath=` because `pyproject.toml`'s `pythonpath` would otherwise put this
    repository's `reference/` ahead of it, so the working tree's reference would be tested
    a second time and the run would read green. This asserts where `psi_discovery` actually
    came from, always: a skip would be the same silent pass."""
    named = os.environ.get(REFERENCE_ROOT_VARIABLE)
    expected = (pathlib.Path(named) if named else ROOT / "reference" / "psi_discovery").resolve()
    actual = pathlib.Path(psi_discovery.__file__).resolve()
    assert actual.is_relative_to(expected), (
        f"psi_discovery was imported from {actual}, not from under {expected}"
        + (f" ({REFERENCE_ROOT_VARIABLE} is set)" if named else
           f" ({REFERENCE_ROOT_VARIABLE} is not set)"))
