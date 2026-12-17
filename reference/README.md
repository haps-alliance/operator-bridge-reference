# reference/ — the reference implementation

This folder holds the **reference implementation** of HATM PSI v1.0: one Python package,
[`psi_discovery/`](psi_discovery/). It is software under Apache 2.0. It is not the
specification and not tooling:

| Folder | What it is |
|---|---|
| [`../spec/`](../spec/) | The specification. It prevails: where this code and the specification disagree, the code has a defect to report |
| `reference/` (here) | The reference implementation: a conformance target and the vector generator, not a deployment |
| [`../testkit/`](../testkit/) | The conformance vectors and the hosted mock that is built on this package |
| [`../tests/`](../tests/) | This package's test suite |
| `../tools/` | The maintainers' tooling: the Appendix E index, the jurisdiction map's generator and the document builders |

The folder is named for its role. The package inside keeps the name `psi_discovery` because
that is the name programs import (`import psi_discovery`, `python -m psi_discovery.directory`).
The specification's OpenAPI files (`hatm_psi_v1_openapi.yaml`) share that stem and are
specification, not part of this package.

## What the package holds

| Module | Specification | What it does |
|---|---|---|
| `params.py` | §3.2 | The shared parameters and `params_digest` |
| `element.py` | §3.1, §4 | Element strings, the band index, the buckets a window covers |
| `group.py` | §2 | The group, the hash into it, the per-session scalar |
| `party.py` | §6–§7 | The exchange itself: one party, both roles |
| `pairs.py` | §6.1–§6.3 | Intervals, pairs, roles and the send offset |
| `canary.py` | §6.8 | The canary, the only check for a wrong empty result |
| `errors.py` | §7.5–§7.6 | The error envelope, the code table, the evaluation order |
| `wire.py` | §7 | Wire-format helpers |
| `signing.py` | §8 | HTTP message signatures, ECDSA P-256 |
| `introduction.py`, `introduce.py` | §8.1 | Sponsored introductions: verifying them, and signing one |
| `directory.py` | Appendix B | Reading and validating the participant index |
| `sizing.py` | §5 | The sizing guidance, as code |
| `mock.py` | §13.2 | The mock peer |
| `vectors.py` | Appendix A | The generator of the core vectors |
| `assertion.py`, `authz.py`, `scope.py`, `jurisdiction.py` | The extension | The optional `authz-v1` profile |
| `authz_vectors.py` | The extension | The generator of the extension's vectors |

## Running it

From the repository root (or the root of the implementer package):

```bash
pip install -e ".[dev]"
python -m pytest -q
```

The install is what makes `psi_discovery` importable from anywhere, including the
`python -m psi_discovery.…` commands the documents quote. The test suite does not depend on
it: `pyproject.toml` puts this folder first on the path, so the suite always tests the copy
beside it, and one test fails if any other copy was loaded.

## Where it is published

Each final version of this software is published, with the suites and the test kit, in
[`operator-bridge-reference`](https://github.com/haps-alliance/operator-bridge-reference),
tagged with the version of the specification it implements.
