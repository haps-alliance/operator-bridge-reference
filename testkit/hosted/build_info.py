"""Write `BUILD_INFO.json`, the two facts a peer reads off `/health`.

    python -m testkit.hosted.build_info --build-id "$GIT_SHA" --out /app/BUILD_INFO.json

`build_id` identifies the image; `vector_suite_passed` names the suite this build
ran. §13.1: "An implementation SHOULD run the suite at startup and publish its
identifier as `vector_suite_passed`" — the mock runs it at *build* instead, which is
strictly stronger, because an image whose suite failed does not exist to be started.

**The suite id is imported, never typed.** Written by hand it would be a string
claiming a suite ran; imported from `psi_discovery.vectors`, it can only be the id of
the suite of the reference in the image being built, and a release bump carries it
automatically. A peer comparing its own `vector_suite_passed` against the mock's is
comparing conformance targets, so a stale literal there is worse than no field.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys


def build_info(build_id: str) -> dict:
    from psi_discovery.vectors import SUITE_ID

    return {"build_id": build_id, "vector_suite_passed": SUITE_ID}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--build-id", required=True,
                    help="the image's identity, normally the git commit")
    ap.add_argument("--out", type=pathlib.Path, required=True)
    args = ap.parse_args(argv)
    if not args.build_id.strip():
        print("--build-id must not be empty: /health would claim an image nobody can find",
              file=sys.stderr)
        return 2
    args.out.write_text(json.dumps(build_info(args.build_id.strip()), sort_keys=True) + "\n",
                        encoding="utf-8")
    print(f"{args.out}: {args.out.read_text(encoding='utf-8').strip()}")
    return 0


if __name__ == "__main__":                                    # pragma: no cover
    raise SystemExit(main())
