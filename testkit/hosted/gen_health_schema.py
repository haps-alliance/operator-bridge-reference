"""Write `testkit/hosted/health_schema.json`: Appendix D's `Health` schema, every `$ref` inlined.

    python -m testkit.hosted.gen_health_schema --out testkit/hosted/health_schema.json
    python -m testkit.hosted.gen_health_schema --schema ErrorEnvelope --out testkit/hosted/error_envelope_schema.json

The second is the §7.5 error envelope, which the mock's responder run checks every
refusal against.

The mock validates a joiner's `/health` against the OpenAPI document, which is YAML,
and the mock carries no YAML parser at run time. So the schema ships as JSON, generated here once, and
`tests/hosted/test_mock_conformance.py` regenerates it in memory and compares, which is what
stops a hand edit or a protocol bump from leaving the two apart. References are inlined
rather than shipped with a registry: a resolved document cannot point at a component
the file does not carry.
"""
from __future__ import annotations

import argparse
import copy
import json
import pathlib

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
OPENAPI = ROOT / "spec" / "discovery" / "hatm_psi_v1_openapi.yaml"
_PREFIX = "#/components/schemas/"


def _inline(node: object, schemas: dict) -> object:
    if isinstance(node, dict):
        if "$ref" in node:
            if set(node) != {"$ref"} or not node["$ref"].startswith(_PREFIX):
                raise ValueError(f"a $ref this generator does not inline: {node!r}")
            return _inline(copy.deepcopy(schemas[node["$ref"][len(_PREFIX):]]), schemas)
        return {key: _inline(value, schemas) for key, value in node.items()}
    if isinstance(node, list):
        return [_inline(value, schemas) for value in node]
    return node


def schema(name: str) -> dict:
    schemas = yaml.safe_load(OPENAPI.read_text(encoding="utf-8"))["components"]["schemas"]
    return _inline(schemas[name], schemas)


def health_schema() -> dict:
    return schema("Health")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--schema", default="Health", help="a schema under components/schemas")
    args = parser.parse_args(argv)
    args.out.write_text(json.dumps(schema(args.schema), sort_keys=True, indent=2) + "\n",
                        encoding="utf-8")
    return 0


if __name__ == "__main__":                                  # pragma: no cover - entry point
    raise SystemExit(main())
