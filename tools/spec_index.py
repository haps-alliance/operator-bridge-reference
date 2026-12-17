#!/usr/bin/env python3
"""Regenerate (or check) Appendix E from the specification text.

Appendix E says of itself that it "is regenerated from the document text on every
revision". That was true of the *practice* and not of the repository: the index was
maintained by hand, and a claimed mechanical check that no machine performs is worth
less than an unclaimed one, because it stops anyone looking.

Two failure modes this closes, both of which a careful reader can miss:

- an **orphan** — an id listed in Appendix E and defined nowhere, which a
  conformance suite dutifully reports as uncovered forever;
- a **dangling reference** — an id cited in the prose or the annex and never
  defined, which reads as a requirement and imposes nothing.

Usage:
    python tools/spec_index.py --check      # exit 1 on any drift
    python tools/spec_index.py --write      # rewrite Appendix E in place
    python tools/spec_index.py --doc spec/discovery/HATM_PSI_AUTHZ_EXTENSION_v1.0.md --check

`--doc` points the tool at another specification (the authorization extension
keeps its own Appendix E); without it the core specification is checked.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

SPEC = pathlib.Path(__file__).resolve().parent.parent / "spec" / "discovery" / \
    "HATM_PSI_SPEC_v1.0.md"

#: A *definition* is the bracketed form at the point the requirement is stated.
DEFINITION = re.compile(r"\[(hatm\.v1\.[a-z]+\.[A-Z0-9_]+)\]")
#: A *citation* is the backticked short form used in prose, annex rows and tables.
CITATION = re.compile(r"`(?:hatm\.v1\.)?([a-z]+\.[A-Z0-9_]+)`")
HEADING = re.compile(r"^(#{2,3})\s+(.*)$")
APPENDIX_E = "## Appendix E — Requirement index"
HISTORY = "## Document revision history"
ROW = re.compile(r"^\| `hatm\.v1\.")


def sections(text: str):
    """Yield (line, current_heading) with appendices and the index itself excluded."""
    heading = ""
    for line in text.split("\n"):
        m = HEADING.match(line)
        if m:
            heading = m.group(2).strip()
        yield line, heading


def collect(text: str) -> list[tuple[str, str]]:
    """Every definition in order, with the section heading it was defined under.

    Appendix E's own rows are skipped: they cite ids without defining them, and a
    generator that read its own output would be self-confirming.
    """
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    in_index = False
    for line, heading in sections(text):
        if line.startswith(APPENDIX_E):
            in_index = True
        elif line.startswith("## ") and in_index:
            in_index = False
        if in_index:
            continue
        for rid in DEFINITION.findall(line):
            if rid in seen:
                raise SystemExit(f"requirement {rid} is defined twice")
            seen.add(rid)
            out.append((rid, _label(heading)))
    return out


def _label(heading: str) -> str:
    """`### 3.1 Element string` was captured as `3.1 Element string`."""
    return heading


def render(entries: list[tuple[str, str]]) -> list[str]:
    return [f"| `{rid}` | {where} |" for rid, where in entries]


def rewrite(text: str, entries: list[tuple[str, str]]) -> str:
    lines = text.split("\n")
    start = next(i for i, l in enumerate(lines) if ROW.match(l))
    end = start
    while end < len(lines) and ROW.match(lines[end]):
        end += 1
    return "\n".join(lines[:start] + render(entries) + lines[end:])


def indexed(text: str) -> list[str]:
    return [l.split("`")[1] for l in text.split("\n") if ROW.match(l)]


def dangling(text: str, defined: set[str], also: set[str] = frozenset()) -> list[str]:
    """Short-form citations naming a requirement that is never defined.

    `also` holds ids defined in *another* document the text may cite — the
    extension cites the core's ids, and those are not dangling.
    """
    short = {rid.removeprefix("hatm.v1.") for rid in defined | set(also)}
    bad: set[str] = set()
    in_index = False
    for line, _ in sections(text):
        if line.startswith(APPENDIX_E):
            in_index = True
        elif line.startswith("## ") and in_index:
            in_index = False
        # The revision history legitimately names *superseded* ids -- draft.4's row
        # records `spatial.GEOMETRIC_ALTITUDE` replacing `spatial.PRESSURE_ALTITUDE`,
        # and a history that could only mention ids still in force would be unable
        # to say what changed.
        if line.startswith(HISTORY):
            break
        if in_index:
            continue
        for cite in CITATION.findall(line):
            if cite not in short:
                bad.add(cite)
    return sorted(bad)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--doc", type=pathlib.Path, default=SPEC,
                    help="the specification to index (default: the core)")
    ap.add_argument("--defined-in", type=pathlib.Path, action="append", default=[],
                    help="another document whose ids this one may cite (repeatable)")
    args = ap.parse_args()

    spec = args.doc
    text = spec.read_text()
    entries = collect(text)
    defined = {rid for rid, _ in entries}
    also = {rid for other in args.defined_in for rid, _ in collect(other.read_text())}

    problems: list[str] = []
    listed = indexed(text)
    if listed != [rid for rid, _ in entries]:
        missing = [r for r, _ in entries if r not in set(listed)]
        orphan = [r for r in listed if r not in defined]
        if missing:
            problems.append(f"defined but not indexed: {missing}")
        if orphan:
            problems.append(f"indexed but not defined (orphans): {orphan}")
        if not missing and not orphan:
            problems.append("index is out of document order")
    if bad := dangling(text, defined, also):
        problems.append(f"cited but never defined: {bad}")

    if args.write:
        spec.write_text(rewrite(text, entries))
        print(f"Appendix E rewritten: {len(entries)} requirements")
        return 1 if [p for p in problems if "cited but never" in p] else 0

    print(f"{len(entries)} requirements defined, {len(listed)} indexed")
    for p in problems:
        print(f"  DRIFT: {p}")
    return 1 if problems and args.check else 0


if __name__ == "__main__":
    sys.exit(main())
