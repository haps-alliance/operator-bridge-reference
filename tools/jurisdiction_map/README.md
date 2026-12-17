# `jurisdiction_map` -- the canonical jurisdiction artifact generator for the authorization extension

Builds the shared cell -> jurisdiction artifact that the authorization extension's
filter consumes (extension §6.2). Kept in the repository -- not discarded after the
run -- because the artifact is
produced once and consumed by every operator: a shared artifact whose
provenance nobody can reproduce is worse than no artifact at all, since the
first disagreement about a cell would have no way to be adjudicated.

**Not part of `make ci`.** This tool has its own dependency set (`h3`,
`shapely`, `pyshp` -- see "Running it" below) that is deliberately not added
to the service's `requirements.txt`, the same way `tools/psi_bench` keeps
`rbcl` out of it. `tests/test_generate.py` is excluded from `pytest`'s
default `testpaths` for the same reason and is run manually.

## Why this artifact is unusual

Every participating operator activating the authorization extension must hold
**byte-identical** bytes. The digest of this file is `jurisdiction_mapping_version`,
which the extension binds into an exchange through `scope_digest` (extension §5-§6)
-- it is not a core parameter and does not enter the core's `params_digest` or its
hash domain-separation tag. Two operators whose artifacts differ by one byte compute
different `mapping_version` values, therefore different `scope_digest` values, and
the exchange is refused `SCOPE_MISMATCH` in round 1, before any element is processed
(extension §6.1 `authz.MAPPING_PIN`). Three things follow from that, and shaped every
choice below:

1. **Determinism is a hard requirement.** Same inputs -> identical bytes.
   No timestamps, no build host, no dict/set-iteration-order dependence
   anywhere in the output. `generate.py` touches the network for nothing --
   see `sources/MANIFEST.md` for why the source data is vendored rather than
   fetched live.
2. **The source data must be redistributable.** Settled first, before any
   code: Natural Earth's 1:10m Admin 0 Countries is public domain (no
   restriction on use, modification, or redistribution; no attribution
   required). See `sources/MANIFEST.md`.
3. **Completeness matters as much as correctness.** The extension's §6.1
   (`authz.MAPPING_FORMAT`) requires the mapping be total over the H3
   resolution-3 index space with every cell's image non-empty, checked on
   load. There is no default for an absent cell: a party that finds one
   MUST abort the cycle and alert rather than resolve the lookup miss
   either way.

## Files

| File | Purpose |
|---|---|
| `generate.py` | The jurisdiction mapping generator. Reads `sources/`, writes `spec/discovery/artifacts/jurisdiction-<digest16>.txt`. Self-verifies its own output (totality, non-emptiness, code alphabet, sort order, round-trip) before writing anything, and refuses to write on failure. |
| `jurisdiction_data.py` | Frozen ISO 3166-1 alpha-2 allowlist, the manual per-entity code overrides, and the (currently empty) residual-cell override table. |
| `test_generate.py` | Locks in the extension's §6.1 self-checks, the hand-checked containment-mode divergence, the Fiji/Russia/Kiribati antimeridian assumption, and the Lesotho hole check. Run manually (see below), not part of `make ci`. |
| `sources/` | Vendored Natural Earth shapefile + `MANIFEST.md` recording its licence, version, retrieval date, and SHA-256 per file. |

## Running it

Needs `h3` (>=4.4, for `h3shape_to_cells_experimental`'s containment
modes), `shapely` (>=2.0), and `pyshp` (>=3.1) -- not part of the service's
`requirements.txt`; install in a throwaway virtualenv:

```
python3 -m venv /tmp/jmap-venv && /tmp/jmap-venv/bin/pip install h3==4.4.2 shapely==2.0.7 pyshp==3.1.6
```

Then, from this directory:

```
python3 generate.py
python3 -m pytest test_generate.py -v
```

`generate.py` takes ~10-15s (building H3 overlap/full cell sets for 258
features, plus a local-union leftover check for ~6,000 coastal/straddling
cells). `test_generate.py` takes ~30-40s, mostly re-running the build for
the determinism check.

Both scripts refuse to write anything if their own verification fails --
there is no partial or best-effort output.

## The mapping rule, and how it's actually computed

> Every resolution-3 cell maps to the set of jurisdictions it
> **intersects**; cells wholly over the high seas map to `{INTL}`.

**Containment mode: `overlap`, verified, not assumed.** h3-py's polyfill
family defaults to `center` containment (a cell is included only if its
*centre point* lands inside the polygon), which is the wrong mode for an
intersection test -- and it is not a hypothetical risk: `test_generate.py`
pins a hand-checked example where the two modes disagree. Cell
`831948fffffffff`'s centre (51.007N, 1.634E) sits in the English Channel a
few km off Calais; the cell itself reaches inland past Calais and
Boulogne-sur-Mer, so it must carry `FR` under `overlap` but would not under
`center`. For France as a whole, `overlap` returns 98 cells against
`center`'s 52 -- a 47% difference at the coastline, which is most of what
this mapping is about. `h3shape_to_cells_experimental(..., contain='overlap')`
is used throughout; `test_generate.py::test_overlap_mode_used_by_the_generator_not_center`
guards against a future refactor or h3 upgrade silently reverting to the
default.

**High seas, computed as leftover, not as a separate dataset.** Natural
Earth's admin-0 file has no ocean polygons -- "high seas" is simply
"whatever no country polygon covers". For each res-3 cell:
1. If it doesn't overlap any feature at all -> `{INTL}`, done.
2. If it's fully (`contain='full'`) inside at least one single feature ->
   no high-seas leftover is possible, skip the expensive check.
3. Otherwise (a coastal or border-straddling cell) -> compute the union of
   just the features that overlap this one cell, clipped to a small box
   around it first for performance, and check whether the cell's own hex
   boundary has any area outside that local union. If it does, that leftover
   is high seas and `INTL` is added alongside whatever country code(s) the
   cell already carries.

This dual full/overlap pass is what makes the run tractable: only ~6,200 of
the 41,162 cells (the coastal and border ones) need the local-union check;
the rest resolve from the cheap membership tests alone.

**Holes are respected.** A country polygon with an enclave cut out of it
(South Africa around Lesotho is the standard example) is converted via
`shapely.geometry.shape()` from the shapefile's own `__geo_interface__`,
which groups rings into proper exterior/interior pairs by winding order --
not re-derived by hand. `test_generate.py::test_lesotho_hole_in_south_africa_is_respected`
confirms no interior Lesotho cell is also marked fully South African.
Every Lesotho cell IS also marked as touching South Africa (as it should be
-- Lesotho is smaller than one resolution-3 cell, so any cell containing it
also reaches into the surrounding South African territory); the hole is
what keeps South Africa's own `full`-containment set from also claiming
Lesotho's interior.

**Antimeridian.** Checked explicitly for Fiji, Russia and Kiribati (all
three carry parts on both sides of +-180). Finding: Natural Earth's
admin-0 data already splits every multi-part country so that **no single
ring crosses the antimeridian internally** -- Russia's Chukotka piece is
stored as its own part in the range [-180, -169.64], separate from the
mainland part running up to +180, and likewise for Fiji's and Kiribati's
scattered islands. `test_generate.py::test_no_ring_crosses_the_antimeridian`
pins this as a property of the vendored data, so a future Natural Earth
release that stops doing this is caught as a test failure rather than a
silent bad polygon.

The one place antimeridian handling *is* needed is the H3 side: a
resolution-3 **cell** near +-180 (e.g. `830d86fffffffff`, which straddles
the line near Chukotka at 68.4N) has its own boundary vertices on both
sides of the meridian, and naively building a shapely polygon from
`h3.cell_to_boundary()`'s raw output there is an invalid, self-intersecting
ring (GEOS raises `TopologyException: side location conflict`). The fix:
detect a cell boundary whose longitude span exceeds 180 naively, and for
*that cell's own local-union check only*, shift negative longitudes by
+360 for both the cell polygon and the (already small, already clipped to
a +-15 deg band around the dateline) touching-feature geometry. This is
applied per-cell, never to a whole feature -- a country like Russia or
Antarctica can legitimately have vertices at every longitude, and shifting
those wholesale would fold the far side of the globe into a cell's
neighbourhood.

## Per-entity decisions -- the Natural Earth `-99` entities

`ISO_A2` is `-99` for 22 features in this dataset (disputed, unrecognised,
or otherwise codeless territories). Resolution order, applied uniformly:

1. **`ISO_A2_EH`** ("edit hardcoded"), Natural Earth's own fallback field,
   if it is itself an ISO-3166-1-*assigned* code. This alone resolves 8 of
   the 22, including two major sovereign states whose main polygon record
   carries `ISO_A2 = -99` in this dataset: **France** (`-> FR`) and
   **Norway** (`-> NO`) -- both also have `ISO_A3 = -99` on the same
   record, which is why `ISO_A2_EH`/`ISO_A3_EH` exist as a field pair in
   the first place. The other six: `Baikonur`, a Kazakhstan territory
   leased to Russia (`-> KZ`); `Brazilian I.` (`-> BR`); and four
   Australian / French island dependencies (`Indian Ocean Ter.`,
   `Coral Sea Is.`, `Ashmore and Cartier Is.` `-> AU`; `Clipperton I.`
   `-> FR`).
2. **`jurisdiction_data.MANUAL_CODE_OVERRIDE`**, a small hand-documented
   table (8 entries) for features where `ISO_A2_EH` is *also* `-99`, or
   resolves to a code outside the ISO-assigned set:
   - `Somaliland` -> `SO` (internationally recognised as part of Somalia by
     every UN member state).
   - `N. Cyprus`, `Cyprus U.N. Buffer Zone` -> `CY` (Cypriot sovereign
     territory, recognised as such by every UN member state except Turkey
     for the former; UN-administered but still Cypriot for the latter).
   - `USNB Guantanamo Bay` -> `CU` (a US lease; sovereignty is Cuban).
   - `Akrotiri`, `Dhekelia` -> `GB` (current UK Sovereign Base Areas,
     distinct from the Republic of Cyprus despite the shared island).
   - `Siachen Glacier` -> `IN;PK` (both claimants listed, deliberately: a
     disputed claim should let *either* claimant's extension §6.2
     strict-override choice bind the cell, not just one).
   - `Southern Patagonian Ice Field` -> `AR;CL` (same reasoning, for the
     undemarcated Argentina/Chile boundary).
3. **Nothing** -- for the remaining 6 features (`Kosovo`, `Bir Tawil`,
   `Spratly Is.`, `Scarborough Reef`, `Bajo Nuevo Bank`, `Serranilla Bank`).
   These were deliberately *not* given a manual code, on the view that
   assigning one would be taking a position the geometry doesn't force:
   Kosovo's status is contested well beyond an ISO code question, and
   Bir Tawil is the rare case of land no state actually claims. Running the
   generator and inspecting what these features' own cells resolve to
   *without* an override:
   - **Kosovo's 4 cells** all pick up a neighbour's code from ordinary
     geometric overlap (`AL`, `BA`, `BG`, `ME`, `MK`, `RS` appear across
     them) -- landlocked and surrounded entirely by coded neighbours at
     120km resolution, every Kosovo cell already extends into at least one
     of them.
   - **Bir Tawil's 2 cells** likewise pick up `EG` and/or `SD` from the
     surrounding, coded Egyptian/Sudanese territory (and `INTL` where a
     cell also reaches the coast).
   - **The four disputed South China Sea / Caribbean maritime features**
     (`Spratly Is.`, `Scarborough Reef`, `Bajo Nuevo Bank`,
     `Serranilla Bank`) resolve to `{INTL}` alone: they're small reefs/islets
     within otherwise-open-ocean cells, so the high-seas leftover check adds
     `INTL`, and no coded neighbour is close enough to also apply.

   None of these 6 features produced a genuinely empty cell image. **The
   `RESIDUAL_CELL_OVERRIDE` table in `jurisdiction_data.py` is therefore
   empty** for this Natural Earth release -- `generate.py` refuses to write
   an artifact with any cell missing from that table if one *did* turn up
   empty (see `build_mapping`'s `SystemExit`), so this isn't an unverified
   assumption; it's what the fail-loud check actually confirmed.

**Antarctica** carries the assigned code `AQ` directly from `ISO_A2` --
no special handling needed.

## Territorial extent

Used **as Natural Earth's admin-0 polygons draw it** -- which, per the
dataset's own methodology, follows *de facto* administrative boundaries
including territorial waters where a coastline is involved, not a
specific treaty-defined baseline. This is the practical, available choice
at the public-domain tier: EEZ boundaries are a different (and less
settled) dataset, and 10m admin-0 is the standard reference for "what land
does a state administer" at global scale. Flagged here as a policy
dimension, stated openly rather than left implicit:
**a state wanting a boundary that measurably differs from Natural Earth's
reading of its coastline or land border should raise it as a correction to
the extension's annex (§9.1)**, the same channel any other -99/override
decision above would go through.

## Border-rule overrides

**v1.0 ships with zero overrides** (`overrides=0` in the artifact header).
`authz.BORDER_RULE`'s strict-reading knob is explicitly a choice that
"belongs to states, not to operators" (extension §6.2) -- inventing an
example override (say, marking `FR` strict) would be fabricating policy
this generator has no authority to set. The format supports the section
regardless (see the wire-format note below); it's just empty until a
state actually requests strict handling.

## A wire-format gap found while implementing this

Early drafts of the mapping-format requirement specified the artifact's
per-line record grammar and the validation rules, but not its *overall*
layout -- there was no existing answer for how the mapping and the
border-rule override table share one file, whether there's a header, or
how the header states counts for self-verification. The
`hatm-jurisdiction-artifact/1` format implemented here (magic line,
`key=value` header, two `--`-delimited sections) originated as this
generator's proposal and is now folded into the extension verbatim, as
`authz.MAPPING_FORMAT` (extension §6.1) -- flagged here explicitly as text
this generator originated, not a pre-existing rule it merely followed.

## Reproducing a byte-identical artifact

```
cd tools/jurisdiction_map
python3 generate.py
```

prints `jurisdiction_mapping_version = e88af834c70f9d2f` and writes
`spec/discovery/artifacts/jurisdiction-e88af834c70f9d2f.txt`. Running it again
produces the same file, byte for byte (`test_two_independent_builds_are_byte_identical`
checks exactly this). If it ever doesn't, that's this generator's own
determinism contract breaking -- treat it as the highest-priority bug in
this tool, since every operator's `scope_digest` (extension §5) depends on it.
