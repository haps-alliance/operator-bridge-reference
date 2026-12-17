"""The reference mock on `$PORT`: the hosted conformance target.

    python -m testkit.hosted.serve_mock   # reads its configuration from the environment

**Why this exists.** §13.3's Gate 1 requires an exchange "against the reference mock
at the test address the custodian publishes", and this is what runs at that address.
Where the testing instance is, who operates it and which key to pin are in
`operator-bridge-implementation` (`TESTING_INSTANCE.md`), not here.

**It runs the reference, not our reading of it.** Everything here builds a
`psi_discovery.mock.MockPeer` out of the reference package and hands its `handle()` to a
socket. Nothing of any operator's implementation is imported, and
`tests/hosted/test_hosted_layout.py` holds that: a joiner testing against an operator's
responder would be testing whether two implementations agree with each other, which is
not what a conformance target is for.

**Five properties this file exists to guarantee**, each read out of the reference
rather than assumed:

1. **One process holds all the state.** `Party.sessions` and `Party.records` are
   plain dicts. Round 3 arriving at a second instance answers 404 `SESSION_UNKNOWN` —
   which reads as the joiner's bug and is not — and Gate 1's fourth item compares the
   joiner's audit record against the mock's `records`. Deploy with
   `--min-instances=0 --max-instances=1`: `--max-instances=1` is the protocol
   requirement above, and `--min-instances=0` is safe beside it because what an idle
   instance being recycled costs is the in-memory records an attestation is built
   from — a joiner who lands on a fresh instance gets `SESSION_UNKNOWN` or an
   attestation with nothing in it, either way indistinguishable from "run the
   exchange again", never a wrong answer about one that happened. `serve` is
   threaded, so concurrency above one is fine inside the single process; `make_server`
   below serialises every read and write of that shared state behind one lock.
2. **The signing key is a file, never KMS.** `MockPeer.signing_key` is used in
   process, so KMS cannot serve it. It is a test key, published as one, under an
   operator id that starts with `refmock`, a name no operator uses. A conformance
   target running under a real operator's id would hand out signatures under that
   identity to anyone who could reach it, and its index refresh would skip that
   operator's own row as the mock's, so the operator could not register with it.
   `_require_mock_id` makes that a startup failure rather than a rule.
3. **The fleet is fixed and cannot be set over HTTP.** The test interface
   (`testkit/hosted/mock_client.py`) lets an authenticated caller read its own pair's records
   back; it accepts no fleet and chooses no target. A mock anyone can reach that can be given a fleet is a mock
   that will eventually be pointed at something real.
4. **Nothing of a stranger's is read.** Known means registered; whoever is not has no
   business here — someone who has not applied runs this same mock locally — so their
   body is never buffered, and a registered sender's is bounded by its own published
   cap (`body_limit`). Identity before the body, as the operator service does it.
5. **A registered joiner's thumbprint is computed, never configured.** The
   registration carries a PEM; the `keyid` is derived from it, the way `MockPeer`
   derives its own. A configured thumbprint is a second copy of a fact, and the
   failure when the two disagree is a blanket `KEY_UNKNOWN` with nothing to read.

`GET /hatm-mock/status` is unauthenticated and answers 200 or 503 for a once-a-day caller.

Configuration, all `MOCK_`-prefixed so nothing can be cross-wired with the service's
own `PSI_` variables:

| Variable | Required | What |
|---|---|---|
| `MOCK_AUTHORITY` | yes | the `host[:port]` this mock signs as, e.g. `mock.example:443` |
| `MOCK_SIGNING_KEY_FILE` | one of | path to the PEM (a mounted Secret Manager secret) |
| `MOCK_SIGNING_KEY_PEM` | the two | the PEM itself, for a local run |
| `MOCK_PEERS_FILE` | no | JSON list of bootstrap joiners; wins over the index on a conflicting id |
| `MOCK_OPERATOR_ID` | no | default `refmock`; must start with `refmock` |
| `MOCK_RATE_LIMIT_RPM` | no | §7.7; unset means no limit |
| `MOCK_CAP` | no | the mock's own published declaration cap; default the reference's |
| `MOCK_BUILD_INFO` | no | where the image's `BUILD_INFO.json` is; default `/app/BUILD_INFO.json` |
| `MOCK_ALLOW_LOOPBACK_HTTP` | no | rehearsal only: allow a `test_endpoint` on 127.0.0.1/localhost; default off |
| `MOCK_INDEX_URL` | no | the participant index; unset means no index-based registration, ever |
| `MOCK_INDEX_TOKEN_FILE` | no | path to the index's read-only bearer token; sent only to `MOCK_INDEX_URL` |
| `MOCK_MAX_PEER_CAP` | no | clamp on a registered peer's cap; default `mock_client.MAX_PEER_CAP` |
| `MOCK_SMALL_SIGNING_KEY_FILE` | no | a second identity's PEM (a mounted secret): the mock also answers as it under `/small/` |
| `MOCK_SMALL_SIGNING_KEY_PEM` | no | the same, inline, for a local run; unset with the file means no second identity |
| `MOCK_SMALL_OPERATOR_ID` | no | the second identity's id; default `refmock-small`; must start with `refmock` |
| `MOCK_SMALL_CAP` | no | the second identity's published cap; default 50 |
| `PORT` | no | default 8080, set by Cloud Run |

`MOCK_PEERS_FILE` holds `[{"operator_id": "...", "public_key_pem": "...", "cap": N}]`.
`cap` is the joiner's own published cap — the mock needs it to size what it will accept
from them. An entry MAY also carry `test_endpoint` and `test_authority`: see
`mock_client.Joiner`. `MOCK_INDEX_URL` registers every other operator whose row names a
`test_endpoint`, from that deployment's own JWKS — see `testkit/hosted/mock_index.py`; the two
sources never disagree, because the peers file wins.
"""
from __future__ import annotations

import html
import json
import os
import pathlib
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import serialization                # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec                # noqa: E402

from psi_discovery import errors, pairs, signing                          # noqa: E402
from psi_discovery.mock import BASE, MockPeer                             # noqa: E402
from psi_discovery.params import SharedParameters                         # noqa: E402
from psi_discovery.party import DEFAULT_CAP, Party                        # noqa: E402
from psi_discovery.wire import to_rfc3339                                 # noqa: E402

from testkit.hosted import mock_client, mock_index                     # noqa: E402

#: The mock's own id. Always `refmock…`: see property 2 above.
MOCK_ID_PREFIX = "refmock"
DEFAULT_OPERATOR_ID = "refmock"

#: The second identity: a sender with a SMALL published cap. The over-cap row
#: from the mock -- its cap + 1 -- catches a receiver whose own cap is smaller than the
#: sender's, but a receiver that checks every sender against its own cap passes it
#: whenever its cap equals the mock's, which is the case actually seen. 51 elements
#: from a sender whose cap is 50 catches that receiver for any own cap above 50.
SMALL_PREFIX = "/small"
DEFAULT_SMALL_OPERATOR_ID = "refmock-small"
DEFAULT_SMALL_CAP = 50

#: Where an operator publishes its own keys. §8.1 has a peer fetch them from the
#: `jwks_url` in the index, and the reference's `MockPeer` builds the document but
#: routes nothing to it: `_handle` answers `/health` and the two protocol routes and
#: refuses everything else `MALFORMED_REQUEST`. That is fine for its own tests, which
#: call `jwks()` directly, and it makes the published mock unhostable as a peer, since
#: the index row would name a `jwks_url` that answers 400. Serving it is an I/O
#: concern, so it belongs in this wrapper beside the bind address, not in `handle`.
#: The reference after `v1.0-rc.2` serves the route itself; this copy can go once the
#: release in service does.
JWKS_PATH = "/.well-known/hatm-jwks.json"

#: Written by the image's suite stage and copied into this one, which is what makes the
#: vector run non-skippable. Reading it here closes the loop: a joiner asking the mock's
#: `/health` learns which suite revision it is, and rc.1 and rc.2 differ in exactly the
#: vector a joiner is measured against. Absent (a local run), the fields stay unset
#: rather than claiming something that did not happen.
BUILD_INFO = pathlib.Path("/app/BUILD_INFO.json")

#: How long an expired session is kept before it is dropped. §7.6 draws a line between
#: 410 `SESSION_EXPIRED` (it existed and has expired) and 404 `SESSION_UNKNOWN` (it
#: never existed), and a joiner testing that line needs the expired session to still be
#: there — so this is far longer than the ten minutes a session is valid for, and far
#: shorter than for ever.
SESSION_GRACE_S = 60 * 60

#: Audit records are kept for this many cycles: the span an attestation can cover. A
#: joiner fetches theirs straight after the exchange; this is not an archive.
RECORD_CYCLES = 24

#: Backstops, in case something floods one minute: the reference's dicts have no
#: eviction of their own, and this process is deliberately the only one there is.
MAX_SESSIONS = 2_000
MAX_RECORDS = 2_000
PRUNE_EVERY_S = 60

#: A refused body up to this size is read and thrown away; past it, it is left unread
#: and the connection closed. A response written over an unread body can be lost behind
#: a proxy — the operator service beside this mock answered 400 and its callers received
#: a bare 502, for two days — so a body is drained while draining is cheap.
MAX_DRAIN = 256 * 1024

#: The declared fleet, published beside the address so a joiner can plant an overlap
#: against it. Without a published position a joiner can only ever observe an empty
#: intersection, which is the answer this system returns when it is broken — the
#: canary proves the machinery, a planted match proves the intersection, and both are
#: needed. Two craft, deliberately far apart, so a joiner can also plant a control
#: that must return nothing.
#:
#: (latitude, longitude, WGS84 ellipsoidal height in metres). Positions over open
#: ocean, where no operator flies, so nothing a joiner seeds against them can be
#: confused with a real craft.
FLEET_POSITIONS: tuple[tuple[float, float, float], ...] = (
    (-45.0, 90.0, 20_500.0),          # southern Indian Ocean
    (-20.0, -140.0, 19_500.0),        # south Pacific
)

#: Filler lives where nothing flies: 60–69 km is above every balloon and aircraft, so a joiner's
#: control craft, anywhere on Earth at any operating height, still finds nothing — and a planted
#: match still matches exactly the two published craft.
FILLER_HEIGHTS_M: tuple[float, ...] = tuple(60_500.0 + 1000.0 * i for i in range(10))
FILLER_RINGS = 9          # h3.grid_disk(cell, 9) is 271 cells; two centres x ten bands >= 5,000 pairs


class MockConfigError(RuntimeError):
    """The mock refuses to start; the message says which value and why."""


def filler_count(cap: int, published: int) -> int:
    """How many filler craft an ordinary two-bucket cycle can add on top of `published`
    without the declaration (2 per craft, plus the canary) exceeding `cap`."""
    return max(0, (cap - 1) // 2 - published)


def filler_craft(h3_resolution: int, count: int) -> list[tuple[str, float]]:
    """`count` filler craft: the union of `FILLER_RINGS` rings around each published
    centre, crossed with `FILLER_HEIGHTS_M`, cell-major and sorted so two calls agree
    and a diff between deployments is meaningful.
    """
    if count <= 0:
        return []
    import h3

    cells = sorted({cell for lat, lon, _height in FLEET_POSITIONS
                    for cell in h3.grid_disk(h3.latlng_to_cell(lat, lon, h3_resolution),
                                             FILLER_RINGS)})
    supply = len(cells) * len(FILLER_HEIGHTS_M)
    if count > supply:
        raise MockConfigError(
            f"filler_craft: {count} filler craft requested but only {supply} available "
            f"({len(cells)} cells x {len(FILLER_HEIGHTS_M)} heights)")
    return [(cell, height) for cell in cells for height in FILLER_HEIGHTS_M][:count]


def _require_mock_id(operator_id: str, variable: str) -> str:
    if not operator_id.startswith(MOCK_ID_PREFIX):
        raise MockConfigError(
            f"{variable} is {operator_id!r}: the conformance target's ids must start with "
            f"{MOCK_ID_PREFIX!r}, never an operator's, or every joiner that can reach it "
            "can obtain signatures under that operator's identity")
    return operator_id


def load_signing_key(environ) -> ec.EllipticCurvePrivateKey:
    """The PEM from a mounted secret, or inline for a local run. Never logged."""
    return _load_key(environ.get("MOCK_SIGNING_KEY_FILE"), environ.get("MOCK_SIGNING_KEY_PEM"),
                     "MOCK_SIGNING_KEY")


def _load_key(path: str | None, inline: str | None, name: str) -> ec.EllipticCurvePrivateKey:
    if path and inline:
        raise MockConfigError(
            f"{name}_FILE and {name}_PEM are both set; set one, so "
            "there is no question which key the published thumbprint belongs to")
    pem = pathlib.Path(path).read_bytes() if path else (inline or "").encode()
    if not pem.strip():
        raise MockConfigError(
            f"no signing key: set {name}_FILE to a mounted PEM or "
            f"{name}_PEM for a local run")
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise MockConfigError(
            "the signing key is not a P-256 (secp256r1) private key; the profile is "
            "ES256 over P-256 [hatm.v1.auth.SIGNING]")
    return key


def _flag(environ, name: str) -> bool:
    return (environ.get(name) or "").strip().lower() in ("1", "true", "yes")


def load_peers(environ) -> list[dict]:
    """Registered joiners. Absent means the mock has no counterparty yet — which is
    a legitimate state to serve `/health` in, not a reason to refuse to start."""
    path = environ.get("MOCK_PEERS_FILE")
    if not path:
        return []
    allow_loopback_http = _flag(environ, "MOCK_ALLOW_LOOPBACK_HTTP")
    try:
        entries = json.loads(pathlib.Path(path).read_text())
    except (OSError, ValueError) as exc:
        raise MockConfigError(f"MOCK_PEERS_FILE {path!r}: {exc}") from None
    if not isinstance(entries, list):
        raise MockConfigError("MOCK_PEERS_FILE must hold a JSON list of joiners")
    for entry in entries:
        if not isinstance(entry, dict):
            raise MockConfigError("each MOCK_PEERS_FILE entry must be an object")
        missing = {"operator_id", "public_key_pem", "cap"} - set(entry)
        if missing:
            raise MockConfigError(
                f"MOCK_PEERS_FILE entry {entry.get('operator_id')!r} is missing "
                f"{sorted(missing)}")
        # Presence is not usability. Without these three, a malformed value reaches
        # `int()` or `.encode()` inside `build_peer` and the container crash-loops on
        # an unhandled traceback that names neither the entry nor the field.
        who = entry["operator_id"]
        if not isinstance(who, str) or not who:
            raise MockConfigError(f"MOCK_PEERS_FILE: operator_id {who!r} is not a name")
        if not isinstance(entry["public_key_pem"], str):
            raise MockConfigError(
                f"MOCK_PEERS_FILE entry {who!r}: public_key_pem must be a PEM string")
        try:
            entry["cap"] = int(entry["cap"])
        except (TypeError, ValueError):
            raise MockConfigError(
                f"MOCK_PEERS_FILE entry {who!r}: cap {entry['cap']!r} is not an "
                f"integer") from None
        if entry["cap"] <= 0:
            raise MockConfigError(
                f"MOCK_PEERS_FILE entry {who!r}: cap must be positive, got {entry['cap']}")
        if "test_endpoint" in entry:
            reason = mock_client.endpoint_refusal(entry["test_endpoint"], resolve=False,
                                                  allow_loopback_http=allow_loopback_http)
            if reason is not None:
                raise MockConfigError(
                    f"MOCK_PEERS_FILE entry {who!r}: test_endpoint {reason}")
        if "test_authority" in entry and (not isinstance(entry["test_authority"], str)
                                          or not entry["test_authority"]):
            raise MockConfigError(
                f"MOCK_PEERS_FILE entry {who!r}: test_authority must be a non-empty string")
    return entries


def registry_from(peers: list[dict]) -> dict[str, mock_client.Joiner]:
    """Registered joiners that also carry a `test_endpoint`; entries without one
    are absent, so `request-exchange` answers them `no_test_endpoint`."""
    return {entry["operator_id"]: mock_client.Joiner(
                operator_id=entry["operator_id"], test_endpoint=entry["test_endpoint"],
                test_authority=entry.get("test_authority")
                    or mock_client.default_test_authority(entry["test_endpoint"]))
            for entry in peers if entry.get("test_endpoint")}


def load_index_token(environ) -> str | None:
    """The index's read-only bearer token, from a mounted secret. Absent means no
    token is sent; a present-but-empty file is a misconfiguration, not "no token"."""
    path = environ.get("MOCK_INDEX_TOKEN_FILE")
    if not path:
        return None
    token = pathlib.Path(path).read_text().strip()
    if not token:
        raise MockConfigError(f"MOCK_INDEX_TOKEN_FILE {path!r} is empty")
    return token


class SmallMockPeer(MockPeer):
    """The second identity, on its own base path so a request's signed `@path` says
    which identity it is for. Only the path is this class's: the reference's own
    `_verify` and `_sign_response` run on the path as signed, so the stage order and
    the signing profile are the reference's, untouched. `_do_protocol` hands `handle`
    the path with the prefix stripped, which is the route the reference knows."""

    path_prefix = SMALL_PREFIX
    #: The mock this identity answers beside: one host, so one `@authority`, read from it
    #: rather than copied, which a copy taken before the port is bound would not follow.
    main: MockPeer | None = None

    @property
    def authority(self) -> str:
        return self.main.authority if self.main is not None else self._authority

    @authority.setter
    def authority(self, value: str) -> None:
        self._authority = value

    def _verify(self, method, path, headers, body):
        return super()._verify(method, self.path_prefix + path, headers, body)

    def _sign_response(self, method, path, body, status):
        return super()._sign_response(method, self.path_prefix + path, body, status)


def build_small_peer(environ, main: MockPeer) -> SmallMockPeer | None:
    """The second identity, or `None` without its key. The same registered joiners as
    `main` -- the pin, owner and cap dictionaries are the same objects, so an index
    refresh registers a joiner with both -- but its own key, cap, `Party` and limiter.
    It declares the published craft and no filler; `control_craft` is the largest
    declaration its cap admits, which the responder run's control sends."""
    path, inline = environ.get("MOCK_SMALL_SIGNING_KEY_FILE"), environ.get("MOCK_SMALL_SIGNING_KEY_PEM")
    if not (path or inline):
        return None
    operator_id = _require_mock_id(environ.get("MOCK_SMALL_OPERATOR_ID") or DEFAULT_SMALL_OPERATOR_ID,
                                   "MOCK_SMALL_OPERATOR_ID")
    if operator_id == main.party.operator_id:
        raise MockConfigError("MOCK_SMALL_OPERATOR_ID must differ from the mock's own id")
    cap = _positive_int(environ, "MOCK_SMALL_CAP", DEFAULT_SMALL_CAP)
    party = Party(operator_id, params=main.party.params, cap=cap)
    party.peer_caps = main.party.peer_caps
    published = main.party.craft[:main.party.published_craft_count]
    party.craft, party.published_craft_count = list(published), len(published)
    party.build_id, party.vector_suite_passed = main.party.build_id, main.party.vector_suite_passed
    small = SmallMockPeer(party=party, signing_key=_load_key(path, inline, "MOCK_SMALL_SIGNING_KEY"),
                          authority=main.authority, clock=main.clock,
                          rate_limit_per_minute=main.rate_limit_per_minute)
    small.pinned, small.key_owner, small.main = main.pinned, main.key_owner, main
    small.control_craft = published + filler_craft(
        main.party.params.h3_resolution, filler_count(cap, len(published)))
    return small


def build_peer(environ, *, positions=FLEET_POSITIONS, clock=None) -> MockPeer:
    """Everything the process needs, as a pure function of the environment: the mock,
    carrying the second identity as `peer.small` (or `None`).

    `clock` defaults to the wall clock; tests pass a fake one so a fixed-window
    rate limit or a freshness check can be exercised without sleeping.
    """
    import h3

    authority = environ.get("MOCK_AUTHORITY")
    if not authority:
        raise MockConfigError(
            "MOCK_AUTHORITY must be set to the host[:port] this mock signs as; it is "
            "the string both sides cover in the signature base, so there is no safe "
            "default [hatm.v1.auth.AUTHORITY_FROM_ANNEX]")
    operator_id = _require_mock_id(environ.get("MOCK_OPERATOR_ID") or DEFAULT_OPERATOR_ID,
                                   "MOCK_OPERATOR_ID")
    key = load_signing_key(environ)
    peers = load_peers(environ)

    params = SharedParameters()
    # `cap` is the mock's OWN published declaration cap. Left to the reference's
    # default it would be an arbitrary library constant nobody chose, and a joiner has
    # to record it in its `peer_caps` to know what to accept from us — so it is set
    # explicitly here and published by `describe` below.
    cap = _positive_int(environ, "MOCK_CAP", DEFAULT_CAP)
    party = Party(operator_id, params=params, cap=cap,
                  peer_caps={entry["operator_id"]: entry["cap"] for entry in peers})
    party.craft = [(h3.latlng_to_cell(lat, lon, params.h3_resolution), height_m)
                   for lat, lon, height_m in positions]
    # `describe`/`render_page` slice on this to report the published craft only.
    party.published_craft_count = len(party.craft)
    party.craft += filler_craft(params.h3_resolution, filler_count(cap, len(positions)))

    info_path = pathlib.Path(environ.get("MOCK_BUILD_INFO") or BUILD_INFO)
    if info_path.is_file():
        try:
            info = json.loads(info_path.read_text())
        except ValueError as exc:
            raise MockConfigError(f"{info_path}: {exc}") from None
        party.build_id = info.get("build_id")
        party.vector_suite_passed = info.get("vector_suite_passed")

    peer = MockPeer(party=party, signing_key=key, authority=authority,
                    clock=clock or (lambda: int(time.time())),
                    rate_limit_per_minute=_positive_int(environ, "MOCK_RATE_LIMIT_RPM", None))

    for entry in peers:
        try:
            public = serialization.load_pem_public_key(entry["public_key_pem"].encode())
        except Exception as exc:                                         # noqa: BLE001
            raise MockConfigError(
                f"MOCK_PEERS_FILE entry {entry['operator_id']!r}: public_key_pem is not "
                f"a public key ({type(exc).__name__})") from None
        thumbprint = signing.jwk_thumbprint(public)
        # A duplicate is always a mistake, and a silent one: the later entry would take
        # ownership of the key, and every request signed with it would resolve to the
        # wrong operator id — wrong pair, wrong canary, wrong cap — while the operator
        # it really belongs to fails with ROLE_CONFLICT for no visible reason.
        if thumbprint in peer.key_owner:
            raise MockConfigError(
                f"MOCK_PEERS_FILE: {entry['operator_id']!r} and "
                f"{peer.key_owner[thumbprint]!r} carry the same public key")
        peer.pinned[thumbprint] = public
        peer.key_owner[thumbprint] = entry["operator_id"]
    peer.small = build_small_peer(environ, peer)
    return peer


def _error_code(body: bytes) -> str | None:
    """The `error.code` out of a refusal, for the log line. Never raises: a log line is
    not worth a 500, and the status is already on the line either way."""
    try:
        document = json.loads(body)
        return str(document["error"]["code"])
    except Exception:                                                   # noqa: BLE001
        return None


def _positive_int(environ, name: str, default: int | None) -> int | None:
    raw = environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise MockConfigError(f"{name} must be an integer, got {raw!r}") from None
    if value <= 0:
        raise MockConfigError(f"{name} must be positive, got {value}")
    return value


def describe(peer: MockPeer) -> dict:
    """What is published beside the address: the identity a joiner pins, the cap it
    records for us, and the cells it can plant against -- the published craft only,
    never the filler that fills the rest of the declaration. Printed at start so the
    deployment log carries every value a joiner has to be told."""
    # Absent for a `Party` built some way other than `build_peer` (several tests
    # construct one directly): then every craft it holds is "published".
    published = getattr(peer.party, "published_craft_count", len(peer.party.craft))
    small = getattr(peer, "small", None)
    return {
        "operator_id": peer.party.operator_id,
        "authority": peer.authority,
        "keyid": peer.keyid,
        "cap": peer.party.cap,
        "rate_limit_rpm": peer.rate_limit_per_minute,
        "interval_s": peer.party.interval_s,
        "jwks_path": JWKS_PATH,
        "build_id": peer.party.build_id,
        "vector_suite_passed": peer.party.vector_suite_passed,
        "registered": sorted(set(peer.key_owner.values())),
        "declared_cells": [{"cell": cell, "height_m": height}
                           for cell, height in peer.party.craft[:published]],
        "declared_craft": len(peer.party.craft),
        "second_identity": None if small is None else {
            "operator_id": small.party.operator_id, "keyid": small.keyid, "cap": small.party.cap,
            "base_path": f"{SMALL_PREFIX}{BASE}/", "jwks_path": SMALL_PREFIX + JWKS_PATH},
    }


def _registration_notice(index: mock_index.IndexRegistry | None) -> str:
    """The one sentence on the page about how to get registered — never an
    operator id, whichever branch runs."""
    if index is None or not index.index_url:
        return ("<p>Registration is arranged with the operator hosting this mock; "
                "there is no self-service form here yet.</p>")
    last_read = to_rfc3339(index.refreshed_at) if index.refreshed_at is not None else "never"
    failed = ""
    if index.last_read_failed:
        failed = f" Last attempt failed at {html.escape(to_rfc3339(index.failed_at))}."
    expiry = ""
    if index.token_expires_at is not None:
        expiry = f" The index token expires {html.escape(to_rfc3339(index.token_expires_at))}."
    return (f"<p>Registration is automatic: an operator whose index row names a "
           f"<code>test_endpoint</code> is registered from that deployment's own "
           f"JWKS. Index last read: {html.escape(last_read)}.{failed}{expiry}</p>")


def render_page(peer: MockPeer, index: mock_index.IndexRegistry | None = None) -> str:
    """The public `GET /` page: everything a joiner needs to point Gate 1 at this
    address and plant a declaration against it, and nothing about who else already has.

    Built from `describe(peer)` **minus `registered`** — the participant index is
    private, and unlike the startup log line (which may legitimately say who this
    process is paired with) a page anyone can fetch must not.
    """
    info = {k: v for k, v in describe(peer).items() if k != "registered"}
    esc = {k: html.escape(str(v)) for k, v in info.items()}
    rate_limit = ("no limit published" if info["rate_limit_rpm"] is None
                 else f"{esc['rate_limit_rpm']} requests/minute")
    build_id = esc["build_id"] if info["build_id"] else "unset (a local run, not a released image)"
    suite = (esc["vector_suite_passed"] if info["vector_suite_passed"]
            else "not attested (a local run has none to report)")
    cells = "".join(
        f"<li><code>{html.escape(str(row['cell']))}</code> — {html.escape(str(row['height_m']))} m</li>"
        for row in info["declared_cells"])
    filler_n = info["declared_craft"] - len(info["declared_cells"])
    filler_low, filler_high = (int(min(FILLER_HEIGHTS_M) // 1000), int(max(FILLER_HEIGHTS_M) // 1000))
    filler_note = "" if not filler_n else (
                  f"<p>It also declares {filler_n} synthetic filler craft at "
                  f"{filler_low}–{filler_high} km, where nothing flies, to fill its "
                  f"declaration to its published cap; they match nothing you can plant at an "
                  f"operating height.</p>")
    routes = "".join(f"<li><code>{html.escape(route)}</code></li>" for route in mock_client.TEST_ROUTES)
    second = info["second_identity"]
    second_note = "" if second is None else (
        "<h2>Second identity</h2><p>The same process also answers as a sender with a small "
        "published cap. Register it as a second peer, with its own row.</p><ul>"
        + "".join(f"<li>{label}: <code>{html.escape(str(second[key]))}</code></li>"
                  for label, key in (("Operator id", "operator_id"), ("Key thumbprint", "keyid"),
                                     ("Declaration cap", "cap"), ("Protocol base path", "base_path"),
                                     ("JWKS", "jwks_path")))
        + "</ul>")
    title = f"{esc['operator_id']} — HATM PSI reference mock"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
</head>
<body>
<h1>{title}</h1>
<p>This is a <strong>test target</strong>, not an operational service. Its signing key is
a test key, published as one, and it carries no operational meaning.</p>
<p><strong>Nothing here is persisted.</strong> Sessions and audit records live only in
this process's memory. If a request answers <code>SESSION_UNKNOWN</code> for a session
you believe exists, the process most likely restarted since — run the exchange again
rather than treat it as a fault.</p>
<ul>
<li>Operator id: <code>{esc['operator_id']}</code></li>
<li>Authority: <code>{esc['authority']}</code></li>
<li>Key thumbprint: <code>{esc['keyid']}</code></li>
<li>JWKS: <code>{esc['jwks_path']}</code></li>
<li>Protocol base path: <code>{html.escape(BASE)}/</code></li>
<li>Declaration cap: {esc['cap']}</li>
<li>Rate limit: {rate_limit}</li>
<li>Exchange interval: {esc['interval_s']} s</li>
<li>Build id: <code>{build_id}</code></li>
<li>Vector suite: <code>{suite}</code></li>
</ul>
<h2>Declared cells</h2>
<ul>{cells}</ul>
{filler_note}
{second_note}
<h2>Test routes</h2>
<p>Under their own namespace, apart from the protocol's. Each is a <code>POST</code>
signed exactly as a protocol request is — RFC 9421, the key you exchange with, the
authority above as <code>@authority</code> and the route as <code>@path</code> — and
each answer is signed with the key above.</p>
<ul>{routes}</ul>
{_registration_notice(index)}
</body>
</html>
"""


def status_document(peer: MockPeer, index: mock_index.IndexRegistry | None, *,
                    now: int) -> tuple[int, dict]:
    """`GET STATUS_PATH`'s body: whether a fresh registration would work right now,
    for a once-a-day caller that can act on nothing but the HTTP status. Pure, like
    `render_page`, so the mutation table can drive it without a socket.
    """
    configured = index is not None and bool(index.index_url)
    reasons = []
    last_read = last_failed = expiry = None
    if configured:
        if index.refreshed_at is not None:
            last_read = to_rfc3339(index.refreshed_at)
        if index.last_read_failed:
            last_failed = to_rfc3339(index.failed_at)
            reasons.append("index_read_failed")
        elif index.refreshed_at is None:
            # Reachable only when this request could not run the read it triggers (another
            # refresh held the lock past its wait). "ok" with nothing ever read is the one
            # false green this route could give, and its whole job is not to.
            reasons.append("index_never_read")
        if index.token_expires_at is not None:
            expiry = to_rfc3339(index.token_expires_at)
            if index.token_expires_at - now < mock_client.TOKEN_EXPIRY_WARN_S:
                reasons.append("index_token_expires_soon")
    elif not peer.key_owner:
        # No index, and the bootstrap file registered nobody: nobody can ever
        # become a registered joiner here.
        reasons.append("registration_impossible")

    document = {
        "status": "attention" if reasons else "ok",
        "reasons": sorted(reasons),
        "checked_at": to_rfc3339(now),
        "build_id": peer.party.build_id,
        "index": {"configured": configured, "last_read": last_read,
                 "last_attempt_failed_at": last_failed, "token_expires_at": expiry,
                 "unknown_keys_seen": index.unknown_keys_seen() if index is not None else 0},
    }
    return (503 if reasons else 200), document


def prune(peer: MockPeer, now: int) -> dict:
    """Bound the process's memory, without changing a single answer it gives.

    The reference's `sessions`, `records` and `_claimed` are plain dicts and nothing
    anywhere removes an entry — which is right for a library and wrong for the one
    long-lived process that is deliberately the only instance there is. Left alone it
    grows until Cloud Run kills it, and a restart drops every live session: joiners get
    404 `SESSION_UNKNOWN` on round 3 and read it as their own bug, which is exactly the
    failure `--max-instances=1` exists to prevent, arriving by another door.

    Each rule is chosen so that no reachable request is answered differently:

    - `_claimed` gates `flow.ONE_SESSION`, and stage 7 accepts only the current cycle
      and the one before it, so a claim older than that can never be consulted again.
      Two cycles of margin, and the mock gives every pair the default interval, so the
      cycle numbering here is the one `pairs.cycle_of` returns.
    - A session is kept for `SESSION_GRACE_S` past its expiry, so §7.6's 410-versus-404
      distinction is still testable long after the ten minutes it is valid for.
    - Records older than `RECORD_CYCLES` are dropped: an attestation is fetched straight
      after the exchange it attests, and a joiner who waited longer runs it again.
    """
    interval = pairs.DEFAULT_INTERVAL_S
    current = pairs.cycle_of(now, interval)

    dropped = {"claims": 0, "sessions": 0, "records": 0}
    for key in [k for k in peer.party._claimed if k[1] < current - 2]:
        peer.party._claimed.discard(key)
        dropped["claims"] += 1

    for sid in [s for s, v in peer.party.sessions.items()
                if v.expires_at() + SESSION_GRACE_S <= now]:
        del peer.party.sessions[sid]
        dropped["sessions"] += 1
    if len(peer.party.sessions) > MAX_SESSIONS:
        oldest = sorted(peer.party.sessions.items(), key=lambda kv: kv[1].created_at)
        for sid, _ in oldest[:len(peer.party.sessions) - MAX_SESSIONS]:
            del peer.party.sessions[sid]
            dropped["sessions"] += 1

    for key in [k for k in peer.party.records if k[1] < current - RECORD_CYCLES]:
        del peer.party.records[key]
        dropped["records"] += 1
    if len(peer.party.records) > MAX_RECORDS:
        for key in sorted(peer.party.records)[:len(peer.party.records) - MAX_RECORDS]:
            del peer.party.records[key]
            dropped["records"] += 1
    return dropped


def body_limit(peer: MockPeer, headers) -> tuple[str | None, int]:
    """`(operator, bytes)`: who a request CLAIMS to be, and how much of it is worth
    reading — before any of it has been. A registered sender is sized by the larger of
    its own published cap and the mock's (`/psi/complete` carries the mock's elements,
    not theirs). A stranger is `(None, 0)`: nothing of theirs is read, and the reference
    still refuses them itself, because its first stage never looks at a body for an
    unsigned request or an unknown key — `tests/hosted/test_serve_mock.py` pins that, since it
    is the reference's behaviour and not ours. The claim sizes a read and nothing else:
    `peer.handle` verifies whoever gets this far.
    """
    operator = peer.key_owner.get(mock_client.claimed_keyid(headers) or "")
    if operator is None:
        return None, 0
    cap = max(peer.party.peer_caps.get(operator, peer.party.cap), peer.party.cap)
    return operator, mock_client.max_body_bytes(cap)


def owner_of(path: str) -> str:
    """Which handler answers `path`, decided on the path alone — so a test (or
    `MockHandler._do`) can tell a path under the test namespace apart from the
    protocol surface without inferring it from an incidental header on the response.
    """
    if path == "/":
        return "page"
    if path == JWKS_PATH:
        return "jwks"
    if path == SMALL_PREFIX + JWKS_PATH:
        return "jwks-small"
    if path.startswith(f"{SMALL_PREFIX}{BASE}/"):
        return "protocol-small"
    if path == mock_client.STATUS_PATH:
        return "status"
    if path.startswith(mock_client.TEST_NAMESPACE):
        return "test"
    return "protocol"


class _MockServer(ThreadingHTTPServer):
    """Carries what a request needs beyond `MockPeer` itself, so `MockHandler` --
    built fresh by `BaseHTTPRequestHandler`'s own machinery for every connection --
    reaches it through `self.server` rather than a closure over local variables.
    """

    def __init__(self, address: tuple[str, int], peer: MockPeer, lock: threading.RLock, *,
                registry: dict | None = None, transport=None,
                allow_loopback_http: bool = False,
                index: mock_index.IndexRegistry | None = None, fetch=None,
                smallest_client_timeout_s=None) -> None:
        super().__init__(address, MockHandler)
        self.peer = peer
        self.lock = lock
        self.index = index
        self.small = getattr(peer, "small", None)
        self.interface = mock_client.TestInterface(
            peer, lock, registry=registry, transport=transport,
            allow_loopback_http=allow_loopback_http, sleep=time.sleep, fetch=fetch,
            smallest_client_timeout_s=smallest_client_timeout_s, small=self.small)
        self.pruned_at = 0


class MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, status: int, headers: dict, out: bytes) -> None:
        self.send_response(status)
        for k, v in {**headers, "content-length": str(len(out))}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(out)

    def _log(self, method: str, path: str, status: int, out: bytes, *,
             sender: str | None = None) -> None:
        # One structured line per request, and the host's own durable record of what
        # the mock did. Never a body: it carries elements.
        line = {"severity": "INFO", "message": "request", "method": method,
                "path": path, "status": status,
                "code": _error_code(out) if status >= 400 else None,
                "sessions": len(self.server.peer.party.sessions)}
        if sender is not None:
            line["sender"] = sender
        if status == 200 and path == f"{BASE}/psi/complete":
            # Enrichment only, so nothing raised here may escape. The record is
            # found from the RESPONSE's `session_id` — the session outlives its own
            # completion — never from anything the sender claimed about itself.
            try:
                session_id = json.loads(out)["session_id"]
                with self.server.lock:
                    session = self.server.peer.party.sessions[session_id]
                    record = self.server.peer.party.records.get(
                        (session.pair_id, session.cycle))
                    fields = mock_client.record_fields(record) if record is not None else None
                if fields is not None:
                    line.update(fields)
            except Exception:                                    # noqa: BLE001
                pass
        print(json.dumps(line), flush=True)

    def _maybe_prune(self) -> None:
        now = self.server.peer.clock()
        if now - self.server.pruned_at >= PRUNE_EVERY_S:
            self.server.pruned_at = now
            with self.server.lock:
                dropped = prune(self.server.peer, now)
                if self.server.small is not None:
                    for kind, count in prune(self.server.small, now).items():
                        dropped[kind] += count
                self.server.interface.prune(
                    self.server.peer.party.records,
                    oldest_cycle=pairs.cycle_of(now, pairs.DEFAULT_INTERVAL_S) - RECORD_CYCLES)
            if any(dropped.values()):
                print(json.dumps({"severity": "INFO", "message": "pruned",
                                  **dropped}), flush=True)

    def _discard(self, length: int) -> None:
        """A body nobody will parse: drained while that is cheap, else left unread and
        the connection given up (`MAX_DRAIN`)."""
        if length > MAX_DRAIN:
            self.close_connection = True
        elif length:
            self.rfile.read(length)

    def _finish(self, method: str, path: str, status: int, headers: dict,
               out: bytes, *, sender: str | None = None) -> None:
        if self.close_connection:
            # Lets a client that keeps connections alive open a fresh one instead of
            # writing its next request into a socket that is closing under it.
            headers = {**headers, "connection": "close"}
        self._send(status, headers, out)
        self._log(method, path, status, out, sender=sender)
        self._maybe_prune()

    def _refuse(self, method: str, path: str, exc: errors.ProtocolError, *,
               sender: str | None = None) -> None:
        answer = self.server.interface.refuse(exc, method=method, path=path)
        self._finish(method, path, answer.status, answer.headers, answer.body, sender=sender)

    def _do_test_route(self, method: str, length: int, refreshed: bool) -> None:
        """Everything under `mock_client.TEST_NAMESPACE`: size is decided before
        anything is parsed, and before anyone is authenticated (`MAX_DRAIN`).
        `refreshed` says whether THIS request already ran an index refresh -- see
        `mock_client.TestInterface.handle`'s `defer_exchange`."""
        path = self.path
        if length > mock_client.MAX_TEST_BODY:
            self._discard(length)
            self._refuse(method, path, errors.ProtocolError(
                "MALFORMED_REQUEST",
                f"a {length}-byte request body is above the "
                f"{mock_client.MAX_TEST_BODY}-byte limit for this route"))
            return
        body = self.rfile.read(length) if length else b""
        answer = self.server.interface.handle(method, path, dict(self.headers), body,
                                              defer_exchange=refreshed)
        self._finish(method, path, answer.status, answer.headers, answer.body,
                    sender=answer.sender)

    def _maybe_refresh_index(self, method: str, path: str, owner: str) -> bool:
        """Two independent triggers, both run before this request is sized or
        authenticated, and both no-ops without `MOCK_INDEX_URL` configured: an
        unrecognised signer (so a newly merged candidate's first request finds its
        own registration) and plain staleness on the routes a caller checks the
        mock with. A request from an already-known key never reaches the first.
        Returns whether either trigger ran a refresh THIS request.
        """
        index = self.server.index
        if index is None:
            return False
        ran = False
        if owner in ("protocol", "protocol-small", "test"):
            keyid = mock_client.claimed_keyid(dict(self.headers))
            if keyid is not None and keyid not in self.server.peer.key_owner:
                ran = index.refresh_if_due(reason="unknown_keyid", keyid=keyid) or ran
        # `not ran`: an unknown-key attempt that FAILED leaves "stale" due, and the same
        # request would fetch a broken index twice, ten seconds for nothing.
        if not ran and (owner == "test"
                        or (method == "GET"
                            and path in ("/", f"{BASE}/health", mock_client.STATUS_PATH))):
            ran = index.refresh_if_due(reason="stale")
        return ran

    def _do(self, method: str) -> None:
        path = self.path
        try:
            length = int(self.headers.get("content-length") or 0)
        except ValueError:
            length = -1
        if length < 0:
            # Unparseable or negative, on any route: there is no telling where this
            # request ends, and `rfile.read(-1)` waits for a close that may never come.
            self.close_connection = True
            self._refuse(method, path, errors.ProtocolError(
                "MALFORMED_REQUEST", "the Content-Length header is not a length"))
            return

        owner = owner_of(path)
        if owner == "status" and method != "GET":
            owner = "test"          # only GET is served; anything else is an unknown test route
        refreshed = self._maybe_refresh_index(method, path, owner)
        if owner == "test":
            self._do_test_route(method, length, refreshed)
            return

        # Read even where it is not needed: on a keep-alive connection an unread body
        # is the first bytes of the next request, and behind a proxy that reuses
        # connections "next" may be somebody else's.
        if owner == "protocol-small" and self.server.small is not None:
            self._do_protocol(method, length, self.server.small, path[len(SMALL_PREFIX):])
            return
        if owner in ("protocol", "protocol-small"):
            self._do_protocol(method, length, self.server.peer, path)
            return
        # None of the routes below takes a body, so none of them buffers one: drained for
        # framing while that is cheap, else the connection is given up (`MAX_DRAIN`).
        self._discard(length)
        if method == "GET" and owner == "page":
            out = render_page(self.server.peer, self.server.index).encode("utf-8")
            self._finish(method, path, 200,
                        {"content-type": "text/html; charset=utf-8",
                         "cache-control": "no-store"}, out)
            return
        if method == "GET" and owner in ("jwks", "jwks-small"):
            # Unauthenticated, like `/health`: it is what a peer reaches for before
            # it can verify anything, and it carries only public halves -- both
            # identities' at both paths, each pinned under its own row.
            keys = [peer.jwks()["keys"][0] for peer in (self.server.peer, self.server.small)
                    if peer is not None]
            out = json.dumps({"keys": keys}).encode()
            self._finish(method, path, 200, {"content-type": "application/json"}, out)
            return
        if method == "GET" and owner == "status":
            http_status, document = status_document(self.server.peer, self.server.index,
                                                     now=self.server.peer.clock())
            out = json.dumps(document, separators=(",", ":"), sort_keys=True).encode()
            self._finish(method, path, http_status,
                        {"content-type": "application/json", "cache-control": "no-store"}, out)
            return
        self._refuse(method, path, errors.ProtocolError(
            "MALFORMED_REQUEST", f"no route for {method} {path}"))

    def _do_protocol(self, method: str, length: int, peer: MockPeer, path: str) -> None:
        """The reference's routes, answered by `peer` for `path` -- the second identity's
        with its prefix stripped. Every answer is `peer.handle`'s but one: a body larger
        than its claimed sender could lawfully send (`body_limit`, the same registrations
        and so the same bound for both identities)."""
        headers = dict(self.headers)
        operator, limit = body_limit(self.server.peer, headers)
        if operator is None:
            self._discard(length)
            body = b""
        elif length > limit:
            self._discard(length)
            # Signed as the addressed identity signs, over the path as sent.
            status, answer_headers, out = peer._error(errors.ProtocolError(
                "MALFORMED_REQUEST",
                f"a {length}-byte body is more than {operator}'s published cap allows: "
                f"at most {limit} bytes"), method, path, b"")
            self._finish(method, self.path, status, answer_headers, out, sender=operator)
            return
        else:
            body = self.rfile.read(length) if length else b""
        with self.server.lock:
            status, answer_headers, out = peer.handle(method, path, headers, body)
        self._finish(method, self.path, status, answer_headers, out)

    def do_GET(self) -> None:
        self._do("GET")

    def do_POST(self) -> None:
        self._do("POST")

    def log_message(self, *_args) -> None:
        """Silence the per-request line: it carries the full path, and the
        structured log this handler emits itself is the one worth keeping."""


def make_server(peer: MockPeer, *, port: int, host: str = "0.0.0.0", registry: dict | None = None,
               transport=None, allow_loopback_http: bool = False,
               lock: threading.RLock | None = None,
               index: mock_index.IndexRegistry | None = None, fetch=None,
               smallest_client_timeout_s=None) -> _MockServer:
    """`mock.serve`, but bound where a container can be reached, with a shared lock
    around the reference's mutable state and the test interface wired in beside it.

    ⚠️ The reference's own `mock.serve` binds `127.0.0.1`, which is right for its
    tests and makes the published mock impossible to host: a Cloud Run container
    that does not listen on `0.0.0.0:$PORT` never receives a request and fails its
    health check with nothing in the log to say why (the reference after `v1.0-rc.2`
    takes a `host`; this wrapper binds it until the release in service does).

    The lock exists because `ThreadingHTTPServer` answers concurrent requests on
    separate threads and nothing else here serialises them: two requests landing
    together could interleave `prune()` deleting a record with a handler reading
    it, or race two `peer.handle()` calls on `Party.sessions` itself. `lock` may be
    supplied so an `IndexRegistry` built beforehand shares the same one.
    """
    return _MockServer((host, port), peer, lock or threading.RLock(), registry=registry,
                       transport=transport, allow_loopback_http=allow_loopback_http,
                       index=index, fetch=fetch,
                       smallest_client_timeout_s=smallest_client_timeout_s)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    peer = build_peer(os.environ)
    print(json.dumps({"severity": "INFO", "message": "reference mock starting",
                      **describe(peer)}), flush=True)
    if "--describe" in argv:
        return 0
    allow_loopback_http = _flag(os.environ, "MOCK_ALLOW_LOOPBACK_HTTP")
    joiners = registry_from(load_peers(os.environ))
    lock = threading.RLock()
    # Built before the server, never fetching yet (`IndexRegistry` is inert until
    # `refresh_if_due` is called): a cold start must not depend on GitHub.
    index_registry = mock_index.IndexRegistry(
        peer, lock, joiners, index_url=os.environ.get("MOCK_INDEX_URL"),
        token=load_index_token(os.environ),
        max_peer_cap=_positive_int(os.environ, "MOCK_MAX_PEER_CAP", mock_client.MAX_PEER_CAP),
        allow_loopback_http=allow_loopback_http)
    make_server(peer, port=int(os.environ.get("PORT", "8080")), registry=joiners,
               transport=mock_client.requests_transport,
               allow_loopback_http=allow_loopback_http, lock=lock,
               index=index_registry, fetch=mock_index.requests_fetch,
               smallest_client_timeout_s=index_registry.smallest_client_timeout_s).serve_forever()
    return 0


if __name__ == "__main__":                       # pragma: no cover - entry point
    raise SystemExit(main())
