"""Appendix D — the OpenAPI documents are maintained alongside §7.6, and the
appendix text promises "the vector suite checks they match". This module is
that check, for the rc.1 split: the state-authorization mechanism (assertions,
scope digest, the four 403/409 codes) has left the core document and become
the optional `authz-v1` extension, in its own OpenAPI document.

Two files, two roles:

- `hatm_psi_v1_openapi.yaml` — the core wire contract. No party needs the
  `authz-v1` extension to speak it.
- `hatm_psi_v1_authz_openapi.yaml` — the fields and error codes `authz-v1`
  adds on top, normative only when both parties in a pair have activated the
  profile in their Appendix B row.

This file parses both documents for real (not by scraping the markdown a
second time — `test_errors.py` already holds the code against the
*specification's* §7.6 table; this file closes the remaining gap, between the
code and the *OpenAPI documents*) and checks:

- the core error-code enum against `psi_discovery.errors.CORE_TABLE`, and the
  extension's against the `authz-v1` rows of the full `TABLE`, and that the
  two partition the full table with no overlap and no gap;
- that the fields `authz-v1` claimed have actually left the core schemas, and
  landed, required, on the extension's;
- that every cross-file `$ref` the extension makes into the core document
  actually resolves, since a broken seam here is invisible until a tool
  (or a counterparty) tries to follow it;
- that every `[hatm.v1.<area>.<NAME>]` citation in either document is a
  current rc.1 requirement id, so a rename pass like this one cannot leave a
  citation pointing at an id that no longer exists;
- that the signing algorithm described actually changed to ECDSA P-256, not
  just in prose elsewhere while the OpenAPI document still names Ed25519.
"""
from __future__ import annotations

import functools
import pathlib
import re

import pytest
import yaml

from psi_discovery.errors import CORE_TABLE, TABLE

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC_DIR = ROOT / "spec" / "discovery"
CORE_PATH = SPEC_DIR / "hatm_psi_v1_openapi.yaml"
EXTENSION_PATH = SPEC_DIR / "hatm_psi_v1_authz_openapi.yaml"

pytestmark = pytest.mark.skipif(
    not (CORE_PATH.exists() and EXTENSION_PATH.exists()),
    reason="openapi documents not present",
)

#: rc.1 requirement identifiers (63), each `hatm.v1.<one of these>`. Pasted
#: from the rc.1 rename map rather than derived, so this test catches a
#: citation left pointing at a retired id — including one this very rename
#: pass was supposed to fix.
RC1_IDS: frozenset[str] = frozenset(
    {
        "meta.REQ_IDS",
        "crypto.GROUP",
        "crypto.SCALAR_PER_SESSION",
        "encoding.ELEMENT",
        "encoding.TIME_BUCKET",
        "encoding.PARAMS_DIGEST",
        "encoding.NOT_REPRESENTABLE",
        "meta.PARAM_CHANGE",
        "spatial.HEIGHT_DATUM",
        "spatial.COVERAGE",
        "spatial.ALT_FLOOR_UNCERTAINTY",
        "spatial.LOG_EXCLUSIONS",
        "spatial.STALENESS",
        "spatial.NO_SIMULATED",
        "size.CAP_PUBLISHED",
        "size.NO_TRUNCATION",
        "size.INGEST_ATTESTED",
        "flow.CLOCK_DISCIPLINE",
        "flow.OPERATOR_ID",
        "flow.INITIATOR",
        "flow.ONE_SESSION",
        "flow.CALL_OFFSET",
        "flow.PREPARE",
        "flow.DECLARATION_IS_A_SET",
        "flow.SHUFFLE",
        "flow.ORDER_PRESERVED",
        "flow.VALIDATE",
        "flow.CROSS_CHECK",
        "flow.ARRAY_LENGTH",
        "flow.RETRY",
        "flow.IDEMPOTENT_COMPLETE",
        "canary.CELL",
        "canary.FAIL_CLOSED",
        "canary.VERIFY",
        "canary.NOT_A_MATCH",
        "canary.HEALTH",
        "api.TLS",
        "api.VERSION",
        "api.EXTENSIONS",
        "api.CYCLE_WINDOW",
        "api.COMPLETE_SENDER",
        "api.REQUEST_CYCLE_GOVERNS",
        "api.HEALTH",
        "api.ERROR_ENVELOPE",
        "api.ERROR_TABLE",
        "api.EVAL_ORDER",
        "api.RATE_LIMIT",
        "api.SENDER_BOUND",
        "auth.SIGNING",
        "auth.LOW_S",
        "auth.NONCE",
        "auth.KEYID",
        "auth.AUTHORITY_FROM_ANNEX",
        "auth.VERIFY",
        "auth.PINNING",
        "auth.ROTATION",
        "session.STATE",
        "session.CLIENT_TIMEOUT",
        "fail.UNKNOWN_FLOOR",
        "fail.NOTIFY",
        "fail.SUSPENDED",
        "audit.RETENTION_FLOOR",
        "test.VECTORS",
        "test.INJECTION",
    }
)

CITATION_RE = re.compile(r"\[hatm\.v1\.([^\]\s]+)\]")


def _citations(text: str) -> set[str]:
    """Every `hatm.v1.<area>.<NAME>` cited as `[hatm.v1....]` in `text`."""
    return set(CITATION_RE.findall(text))


def _iter_refs(node):
    """Yield every `$ref` string anywhere under `node`."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str):
                yield value
            else:
                yield from _iter_refs(value)
    elif isinstance(node, list):
        for item in node:
            yield from _iter_refs(item)


@functools.lru_cache(maxsize=None)
def _load_by_filename(filename: str) -> dict:
    return yaml.safe_load((SPEC_DIR / filename).read_text(encoding="utf-8"))


def _split_ref(ref: str) -> tuple[str, str]:
    if "#" in ref:
        file_part, _, pointer = ref.partition("#")
    else:
        file_part, pointer = ref, ""
    return file_part, pointer


def _follow_pointer(doc, pointer: str, ref: str) -> None:
    """Walk `pointer` segment by segment from `doc`, asserting each key (or
    index) exists. Raises AssertionError naming the offending `ref` and
    segment rather than letting a bare KeyError/IndexError point at this
    helper instead of the broken reference."""
    node = doc
    if not pointer:
        return
    for raw_segment in pointer.strip("/").split("/"):
        segment = raw_segment.replace("~1", "/").replace("~0", "~")
        if isinstance(node, list):
            assert segment.isdigit(), f"{ref!r}: {segment!r} is not a list index"
            index = int(segment)
            assert 0 <= index < len(node), f"{ref!r}: index {segment!r} out of range"
            node = node[index]
        else:
            assert isinstance(node, dict), (
                f"{ref!r}: cannot descend into {segment!r} of a {type(node).__name__}"
            )
            assert segment in node, f"{ref!r}: key {segment!r} not found"
            node = node[segment]


def _contains_key_or_value(node, needles: set[str]) -> bool:
    """True if any of `needles` appears as a dict key or a list element
    anywhere under `node` — i.e. as a property name or as a member of a
    `required` array, the two ways a field name shows up in a schema."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in needles:
                return True
            if _contains_key_or_value(value, needles):
                return True
        return False
    if isinstance(node, list):
        for item in node:
            if isinstance(item, str) and item in needles:
                return True
            if _contains_key_or_value(item, needles):
                return True
        return False
    return False


def _all_required_names(node) -> set[str]:
    """Every name that appears in some `required:` array anywhere under
    `node` — used to check a field is required without assuming which `allOf`
    branch it was declared on."""
    found: set[str] = set()
    if isinstance(node, dict):
        required = node.get("required")
        if isinstance(required, list):
            found.update(required)
        for value in node.values():
            found.update(_all_required_names(value))
    elif isinstance(node, list):
        for item in node:
            found.update(_all_required_names(item))
    return found


@pytest.fixture(scope="module")
def core_document():
    return yaml.safe_load(CORE_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def extension_document():
    return yaml.safe_load(EXTENSION_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def core_enum(core_document) -> list[str]:
    return (
        core_document["components"]["schemas"]["ErrorEnvelope"]["properties"]["error"]
        ["properties"]["code"]["enum"]
    )


@pytest.fixture(scope="module")
def authz_enum(extension_document) -> list[str]:
    return extension_document["components"]["schemas"]["AuthzErrorCode"]["enum"]


class TestCoreErrorEnumMatchesCoreTable:
    """[hatm.v1.api.ERROR_TABLE] — the core enum is what a peer running no
    extension sends and accepts, which is exactly `errors.CORE_TABLE`."""

    def test_the_enum_has_no_duplicates(self, core_enum) -> None:
        assert len(core_enum) == len(set(core_enum))

    def test_the_enum_is_exactly_the_core_table(self, core_enum) -> None:
        assert set(core_enum) == {c.name for c in CORE_TABLE}

    def test_the_enum_has_18_entries(self, core_enum) -> None:
        assert len(core_enum) == 18


class TestExtensionErrorEnumMatchesAuthzCodes:
    """The `authz-v1` rows of the full table — the four codes this profile,
    and only this profile, adds."""

    def test_the_enum_is_exactly_the_authz_v1_codes(self, authz_enum) -> None:
        assert set(authz_enum) == {c.name for c in TABLE if c.extension == "authz-v1"}

    def test_the_enum_has_4_entries(self, authz_enum) -> None:
        assert len(authz_enum) == 4


class TestTheTwoEnumsPartitionTheFullTable:
    """A code is either core or `authz-v1` — never both, never neither."""

    def test_the_union_is_the_full_table(self, core_enum, authz_enum) -> None:
        assert set(core_enum) | set(authz_enum) == {c.name for c in TABLE}
        assert len(set(core_enum) | set(authz_enum)) == 22

    def test_the_two_are_disjoint(self, core_enum, authz_enum) -> None:
        assert set(core_enum).isdisjoint(set(authz_enum))


class TestRetryableRestatementIsWellFormed:
    """`retryable` on the core `ErrorEnvelope` is documented as restating the
    §7.6 column for convenience — this only checks the schema shape agrees
    such a field exists as a required boolean, not any envelope instance."""

    def test_retryable_is_a_required_boolean(self, core_document) -> None:
        error_schema = core_document["components"]["schemas"]["ErrorEnvelope"]["properties"]["error"]
        assert "retryable" in error_schema["required"]
        assert error_schema["properties"]["retryable"]["type"] == "boolean"


class TestAuthorizationFieldsLeftTheCore:
    """`authorization` and `scope_digest` move from the core initiate
    messages to the `authz-v1` extension entirely — not left optional, not
    left as unused properties, gone from the core schema dicts."""

    NEEDLES = {"authorization", "scope_digest"}

    def test_core_initiate_request_mentions_neither(self, core_document) -> None:
        schema = core_document["components"]["schemas"]["InitiateRequest"]
        assert not _contains_key_or_value(schema, self.NEEDLES)

    def test_core_initiate_response_mentions_neither(self, core_document) -> None:
        schema = core_document["components"]["schemas"]["InitiateResponse"]
        assert not _contains_key_or_value(schema, self.NEEDLES)

    def test_extension_initiate_request_requires_both(self, extension_document) -> None:
        schema = extension_document["components"]["schemas"]["AuthzInitiateRequest"]
        assert self.NEEDLES <= _all_required_names(schema)


class TestHealthDroppedFieldsAndRequired:
    """§ rc.1 `/health` shrinks: four fields drop, and `required` is now
    exactly what remains — a stale entry in either list means a receiver
    could be told to expect a field that will never arrive."""

    EXPECTED_REQUIRED = ["status", "wire_version", "supported_wire_versions", "server_time",
                         "declaration_ready", "params_digest", "pending_params_change",
                         "build_id", "vector_suite_passed", "peers"]

    DROPPED_PROPERTIES = ("cycle", "jurisdiction_mapping_version", "canary_set_digest", "authorization")

    def test_required_is_exactly_the_rc1_list(self, core_document) -> None:
        health = core_document["components"]["schemas"]["Health"]
        assert health["required"] == self.EXPECTED_REQUIRED

    def test_dropped_fields_are_not_properties(self, core_document) -> None:
        health = core_document["components"]["schemas"]["Health"]
        for name in self.DROPPED_PROPERTIES:
            assert name not in health["properties"], f"{name!r} should have been removed"

    def test_peer_health_requires_the_canary_verdict_and_time(self, core_document) -> None:
        peers = core_document["components"]["schemas"]["Health"]["properties"]["peers"]
        assert peers["additionalProperties"]["required"] == [
            "last_canary_ok", "last_canary_at"
        ]


class TestSessionIdCanonicalForm:
    """§7.1 requires canonical lowercase UUIDv4 session identifiers."""

    def test_session_id_pattern_is_lowercase_uuidv4(self, core_document) -> None:
        session_id = core_document["components"]["schemas"]["SessionId"]
        assert session_id["minLength"] == 36
        assert session_id["maxLength"] == 36
        assert session_id["pattern"] == (
            "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
        )


class TestExtensionRefsResolve:
    """Every `$ref` in the extension document must resolve — including the
    cross-file refs into the core document that the authz-v1 split
    introduces, since those are exactly the seams a hand-rename can break
    silently (a YAML file with a dangling `$ref` still parses)."""

    def test_every_ref_resolves(self, extension_document) -> None:
        refs = list(_iter_refs(extension_document))
        assert refs, "expected the extension document to contain at least one $ref"
        for ref in refs:
            file_part, pointer = _split_ref(ref)
            target_doc = extension_document if file_part == "" else _load_by_filename(file_part)
            _follow_pointer(target_doc, pointer, ref)


class TestRequirementCitationsAreCurrentRC1Ids:
    """A rename pass is exactly the kind of change that leaves a citation
    pointing at an id nothing defines any more. Every `[hatm.v1....]`
    citation in the core document must be a current rc.1 id; every citation
    in the extension document must be a current rc.1 id or one of the
    profile's own `authz.*` ids, which live only in the extension."""

    def test_core_citations_are_all_rc1_ids(self) -> None:
        found = _citations(CORE_PATH.read_text(encoding="utf-8"))
        assert found, "expected at least one [hatm.v1....] citation in the core document"
        unknown = found - RC1_IDS
        assert not unknown, f"core document cites retired or unknown ids: {sorted(unknown)}"

    def test_extension_citations_are_rc1_or_authz(self) -> None:
        found = _citations(EXTENSION_PATH.read_text(encoding="utf-8"))
        assert found, "expected at least one [hatm.v1....] citation in the extension document"
        bad = {c for c in found if c not in RC1_IDS and not c.startswith("authz.")}
        assert not bad, f"extension document cites ids that are neither rc.1 nor authz.*: {sorted(bad)}"


class TestSigningAlgorithmIsECDSAP256:
    """The message-signing algorithm changes from Ed25519 to ECDSA P-256 for
    rc.1; the security scheme description is the one place a stale algorithm
    name would silently mislead an implementer."""

    def test_description_names_the_new_algorithm_not_the_old(self, core_document) -> None:
        description = (
            core_document["components"]["securitySchemes"]["httpMessageSignature"]["description"]
        )
        lowered = description.lower()
        assert "ecdsa-p256-sha256" in lowered
        assert "ed25519" not in lowered
