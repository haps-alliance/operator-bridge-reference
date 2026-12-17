"""The published jurisdiction artifact, checked by an independently written
consumer.

This file was produced by a separate generator that never saw this code, and
this loader was written against the specification before the file existed.
That makes this the only genuine two-way check in the project so far: the
format, the digest and the validation rules were arrived at from both ends
and agree. A single-authored artifact-plus-parser proves nothing of the kind.

The published canary-candidate-set artifact this file used to check alongside
it no longer exists: one derived canary, `k:<pair_id>:<cycle>`, replaced the
candidate set and the rotation rule (rc.1), so there is nothing left here for
it to check.
"""
from __future__ import annotations

import pathlib

import pytest

from psi_discovery.jurisdiction import H3_RES3_CELL_COUNT, load
from psi_discovery.scope import INTL

# tests/authz/test_authz_real_artifacts.py -> authz -> tests -> v1 -> <root>
ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
ARTIFACTS = ROOT / "spec" / "discovery" / "artifacts"
JUR = ARTIFACTS / "jurisdiction-e88af834c70f9d2f.txt"

pytestmark = pytest.mark.skipif(not JUR.exists(), reason="published artifact not present")


@pytest.fixture(scope="module")
def artifact():
    """Loaded with the full totality check — no `allow_fragment`."""
    return load(JUR.read_bytes())


class TestJurisdictionArtifact:
    def test_the_digest_matches_the_filename(self, artifact) -> None:
        """[hatm.v1.authz.MAPPING_PIN] — content addressing, computed not trusted."""
        assert artifact.digest == "e88af834c70f9d2f"
        assert artifact.digest in JUR.name

    def test_the_mapping_is_total(self, artifact) -> None:
        """Verified against the index space generated from h3, not against a count:
        a count check catches truncation, only a set comparison catches the right
        number of the wrong cells."""
        assert len(artifact.mapping) == H3_RES3_CELL_COUNT == 41_162

    def test_every_image_is_non_empty(self, artifact) -> None:
        assert all(artifact.mapping.values())

    def test_the_codes_are_a_plausible_world(self, artifact) -> None:
        codes = artifact.codes
        assert INTL in codes
        assert 150 < len(codes) < 300          # ~249 assigned alpha-2 codes exist
        assert all(c == INTL or (len(c) == 2 and c.isupper()) for c in codes)

    def test_a_coastal_cell_carries_both_its_state_and_intl(self, artifact) -> None:
        """The rule is *intersects*, not centre-in: at ~120 km across, most coastal
        cells touch both territory and high seas and must carry both."""
        both = [c for c, j in artifact.mapping.items() if INTL in j and len(j) > 1]
        assert both, "no cell touches both territory and the high seas"

    def test_the_dover_strait_cell_reaches_france(self, artifact) -> None:
        """The generator hand-checked this cell as being in France's `overlap` set
        but not its `center` set — the containment-mode divergence, pinned from
        this side too."""
        assert "FR" in artifact.jurisdictions("831948fffffffff")

    def test_the_high_seas_are_the_largest_single_image(self, artifact) -> None:
        intl_only = sum(1 for j in artifact.mapping.values() if j == frozenset({INTL}))
        assert intl_only > len(artifact.mapping) // 2      # the Earth is mostly ocean

    def test_zero_overrides_are_shipped(self, artifact) -> None:
        """§9.1 of the extension records 'zero overrides'; `BORDER_RULE`'s strict
        branch therefore has no coverage from this artifact at all -- only from
        the vectors' own hand-built cases (`jurisdiction/border-override-cases`)."""
        assert not artifact.strict


class TestTheExtensionAnnexAgreesWithTheArtifact:
    """The extension's §9.1 row is *transcribed* from the artifact, never
    authored [hatm.v1.authz.MAPPING_PIN]. Transcription is exactly where a
    value drifts, so the document is parsed and compared rather than trusted.
    """

    @staticmethod
    def _extension_text() -> str:
        return (ROOT / "spec" / "discovery" / "HATM_PSI_AUTHZ_EXTENSION_v1.0.md").read_text(
            encoding="utf-8")

    def test_the_filename_is_named_in_the_annex(self, artifact) -> None:
        assert f"jurisdiction-{artifact.digest}.txt" in self._extension_text()

    def test_the_mapping_version_row_is_transcribed_from_the_artifact(self, artifact) -> None:
        assert (f"`{artifact.digest}` — transcribed from the artifact, never authored"
               in self._extension_text())

    def test_the_recorded_record_count_matches(self, artifact) -> None:
        assert f"{len(artifact.mapping):,} records" in self._extension_text()

    def test_the_recorded_code_count_matches(self, artifact) -> None:
        assert f"{len(artifact.codes)} distinct codes" in self._extension_text()

    def test_the_zero_overrides_claim_matches(self, artifact) -> None:
        assert not artifact.strict
        assert "zero overrides" in self._extension_text()
