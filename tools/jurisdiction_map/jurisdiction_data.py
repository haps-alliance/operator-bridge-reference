"""Frozen reference data for the jurisdiction artifact generator.

Everything here is a literal, hand-frozen constant rather than something
computed at generation time from a live dependency (e.g. `pycountry`). The
artifact's bytes must be reproducible years from now even if such a
dependency's database has since changed; freezing the values the generator
was actually run against is what makes that possible.
"""

# ISO 3166-1 alpha-2 codes currently assigned by the ISO 3166 Maintenance
# Agency (249 entries). Frozen from `pycountry` 24.6.1's bundled ISO 3166-1
# database on 2026-08-31. This deliberately EXCLUDES the user-assigned
# ranges (AA, QM-QZ, XA-XZ, ZZ) reserved by the standard for exactly this
# kind of local extension -- so unofficial-but-common codes some
# organisations use for contested territories (e.g. "XK" for Kosovo) are
# not in this set. See README.md "The -99 entities" for what that implies
# for the handful of Natural Earth features that fail this check.
ASSIGNED_ISO_A2 = frozenset([
    "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT",
    "AU", "AW", "AX", "AZ", "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI",
    "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS", "BT", "BV", "BW", "BY",
    "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN",
    "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM",
    "DO", "DZ", "EC", "EE", "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK",
    "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF", "GG", "GH", "GI", "GL",
    "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM",
    "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR",
    "IS", "IT", "JE", "JM", "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN",
    "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK", "LR", "LS",
    "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK",
    "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW",
    "MX", "MY", "MZ", "NA", "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP",
    "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM",
    "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW",
    "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM",
    "SN", "SO", "SR", "SS", "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF",
    "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO", "TR", "TT", "TV", "TW",
    "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
    "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW",
])

assert len(ASSIGNED_ISO_A2) == 249

# Manual code resolution for Natural Earth features whose ISO_A2 field is
# "-99" and whose ISO_A2_EH fallback is either also "-99" or resolves to a
# code outside ASSIGNED_ISO_A2 (e.g. Kosovo's "XK", which is user-assigned,
# not ISO-assigned). Keyed by the feature's NAME field.
#
# This table assigns a code to the FEATURE. It does not by itself determine
# whether any given res-3 cell ends up carrying that code alone, together
# with a neighbour's code, or -- for a small residual set resolved
# separately in RESIDUAL_CELL_OVERRIDE below -- nothing from this table at
# all. See README.md "Per-entity decisions" for the reasoning behind each
# entry, and for why Kosovo, Bir Tawil and the four disputed maritime
# features are deliberately NOT in this table.
MANUAL_CODE_OVERRIDE = {
    # Internationally recognised as part of Somalia by every UN member
    # state; Natural Earth carves it out as a separate (unrecognised,
    # de facto independent) feature with no code of its own.
    "Somaliland": ("SO",),
    # Internationally recognised as Cypriot sovereign territory by every
    # UN member state except Turkey.
    "N. Cyprus": ("CY",),
    # UN-administered buffer strip within Cypriot sovereign territory.
    "Cyprus U.N. Buffer Zone": ("CY",),
    # US naval base under lease; sovereignty remains Cuban.
    "USNB Guantanamo Bay": ("CU",),
    # UK Sovereign Base Areas: current UK sovereign territory, distinct
    # from the Republic of Cyprus notwithstanding the shared island.
    "Akrotiri": ("GB",),
    "Dhekelia": ("GB",),
    # Disputed, both claimants list --  both India and Pakistan maintain
    # an active military claim and presence; listing both means either
    # claimant's strict-override choice (S9.4 BORDER_RULE) is honoured.
    "Siachen Glacier": ("IN", "PK"),
    # Undemarcated boundary area between Argentina and Chile; both listed
    # for the same reason as Siachen Glacier.
    "Southern Patagonian Ice Field": ("AR", "CL"),
}

# True residual cells: after MANUAL_CODE_OVERRIDE and the INTL/high-seas
# leftover check, these H3 resolution-3 cells still have an empty image.
# Filled in from the generator's own residual report -- see README.md
# "Residual cells" for how each one was found and why it was resolved this
# way. Keys are lowercase hex H3 indices; values are tuples of codes.
RESIDUAL_CELL_OVERRIDE = {}
