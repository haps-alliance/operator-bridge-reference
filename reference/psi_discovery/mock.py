"""§13.2 — the published reference mock.

"A reference mock any party can run locally", which §13.3 step 4 gates going
live on. Standard library only: a party that has to install a web framework to
check its conformance has been given a reason not to.

The division of labour is deliberate. `party.py` holds the exchange and is free of
I/O; this module is the HTTP envelope around it — transport authentication,
parsing, the version and freshness checks, and the mapping from a `ProtocolError`
to a status and a body. That split is why the byte-exact parts are testable
without a socket, and why `handle()` below is a pure function that the tests call
directly rather than over a port.

`api.EVAL_ORDER` is split across the two, and the split follows the order itself:
stages 1 and 2 are transport and parsing and live here, stages 8 through 10 need
session state and live in `party.py`, and the envelope stages 3 through 7 run here
**in the table's order**. Stage 3 is reserved for the `authz-v1` extension: it
runs only when the party holds that profile, and the evaluation order is a
property of the *composition*, so the suite pins the composed behaviour rather
than either half.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Callable, Mapping

from cryptography.hazmat.primitives.asymmetric import ec

from . import errors, pairs, signing
from .assertion import (
    AuthorizationExpired, AuthorizationInvalid, AuthorizationMissing,
)
from .party import Party
from .wire import from_rfc3339

BASE = "/hatm/v1"
#: Where this mock serves its JWKS. Outside BASE on purpose: §8.1 makes `jwks_url` a
#: per-operator locator rather than a fixed route, and every entry in the participant
#: index uses this well-known path, so a joiner that guesses is right.
JWKS_PATH = "/.well-known/hatm-jwks.json"

#: §7.1 — `timestamp` is refused outside this window. Distinct from §8's window on
#: `created`, which is a property of the signature and is checked one stage earlier.
TIMESTAMP_WINDOW_S = 60


@dataclass
class MockPeer:
    """One operator, reachable over HTTP."""

    party: Party
    signing_key: ec.EllipticCurvePrivateKey
    authority: str                                  # our own §8 @authority
    #: `keyid` is the RFC 7638 thumbprint of `signing_key` (`auth.KEYID`).
    #: Computed rather than configured, so it cannot disagree with the key.
    keyid: str = ""
    #: thumbprint -> public key, from the peers' annex rows (`auth.PINNING`).
    pinned: dict[str, ec.EllipticCurvePublicKey] = field(default_factory=dict)
    key_owner: dict[str, str] = field(default_factory=dict)   # thumbprint -> operator id
    clock: Callable[[], int] = lambda: 0
    rate_limit_per_minute: int | None = None       # §7.7, annex
    _rate: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.keyid = signing.jwk_thumbprint(self.signing_key.public_key())

    def jwks(self) -> dict:
        """§8.1 — what this operator serves at its `jwks_url`."""
        return {"keys": [signing.jwks_entry(self.signing_key.public_key())]}

    # -- the pure entry point ------------------------------------------------

    def handle(self, method: str, path: str, headers: Mapping[str, str],
               body: bytes) -> tuple[int, dict[str, str], bytes]:
        try:
            return self._handle(method, path, headers, body)
        except errors.ProtocolError as exc:
            return self._error(exc, method, path, body)
        except Exception as exc:                     # never leak a stack trace
            return self._error(
                errors.ProtocolError("INTERNAL_ERROR", type(exc).__name__),
                method, path, body)

    def _handle(self, method, path, headers, body):
        now = self.clock()
        if path == f"{BASE}/health" and method == "GET":
            # §7.4 is unauthenticated — it is the diagnostic surface a party reaches
            # for precisely when signing or parameters are what is broken.
            return self._ok(self.party.health(now), method, path, sign_it=False)
        if path == JWKS_PATH and method == "GET":
            # `jwks()` existed but nothing reached it, so an index entry naming a
            # `jwks_url` answered MALFORMED_REQUEST and no peer could fetch the keys
            # §8.1 sends them for. Unsigned, like `/health`: it is a public key
            # document, and a party fetching it has nothing to verify a signature
            # with yet — that is the whole reason it is fetching.
            return self._ok(self.jwks(), method, path, sign_it=False)
        if method != "POST" or path not in (f"{BASE}/psi/initiate", f"{BASE}/psi/complete"):
            raise errors.ProtocolError("MALFORMED_REQUEST", f"no route for {method} {path}")
        is_initiate = path.endswith("/initiate")

        # -- stage 1: transport auth -----------------------------------------
        sender = self._verify(method, path, headers, body)

        # -- stage 2: parse ---------------------------------------------------
        try:
            request = json.loads(body)
            if not isinstance(request, dict):
                raise ValueError
        except Exception:
            raise errors.ProtocolError(
                "MALFORMED_REQUEST", "body is not a JSON object") from None
        # Appendix D is normative for structure: a body missing a required field
        # or carrying the wrong type is malformed *here*, at stage 2 — not a
        # KeyError three stages later answered as a retryable 500.
        self.party.validate_body(request, route="initiate" if is_initiate else "complete",
                                 signer=sender)

        # -- stage 3: reserved for authz-v1 -----------------------------------
        # Above version, freshness, cycle and session, because the table says so.
        # Only on round 1: round 3 carries no credential in either profile; what
        # it needs is `api.COMPLETE_SENDER`, checked in `party.finish`.
        claims = None
        if is_initiate and self.party.profile_active:
            claims = self._authorize(request, sender, now)

        # -- stage 4: version -------------------------------------------------
        if request.get("wire_version") != self.party.params.wire_version:
            raise errors.ProtocolError(
                "UNSUPPORTED_VERSION",
                f"I speak {self.party.params.wire_version}, you sent "
                f"{request.get('wire_version')!r}")

        # -- stage 5: rate limit ----------------------------------------------
        self._rate_limit(sender, now)

        # -- stage 6: freshness -----------------------------------------------
        # Syntax was stage 2 (`validate_body`); only the window is decided here.
        ts = from_rfc3339(request["timestamp"])
        if abs(now - ts) > TIMESTAMP_WINDOW_S:
            raise errors.ProtocolError(
                "TIMESTAMP_INVALID",
                f"your timestamp is {abs(now - ts)}s from my clock")

        # -- stage 7: cycle ---------------------------------------------------
        # `api.CYCLE_WINDOW` is defined for round 1 only: §6.7 promises round 3
        # may be retried until the *session* expires, which outlives the window.
        if is_initiate:
            current = pairs.cycle_of(now, self.party.interval_for(sender))
            if request.get("cycle") not in (current, current - 1):
                raise errors.ProtocolError(
                    "CYCLE_INVALID",
                    f"cycle {request.get('cycle')} is neither {current} nor {current - 1}")

        # -- stages 8-10 belong to the party ---------------------------------
        if is_initiate:
            return self._ok(self.party.respond(request, now, claims=claims, signer=sender),
                            method, path)
        return self._ok(self.party.finish(request, now, sender=sender), method, path)

    def _authorize(self, request: Mapping, sender: str, now: int):
        """Stage 3 under `authz-v1`, with the extension's exception families
        mapped to their codes. Letting these reach `handle`'s catch-all answers
        `500 INTERNAL_ERROR`, retryable, for every authorization failure."""
        try:
            return self.party.authorize(
                request.get("sender"), request.get("authorization"), now,
                key_identity=sender)
        except AuthorizationMissing as exc:
            raise errors.ProtocolError("AUTHORIZATION_MISSING", str(exc)) from None
        except AuthorizationExpired as exc:
            raise errors.ProtocolError("AUTHORIZATION_EXPIRED", str(exc)) from None
        except AuthorizationInvalid as exc:
            raise errors.ProtocolError("AUTHORIZATION_INVALID", str(exc)) from None

    def _rate_limit(self, sender: str, now: int) -> None:
        """§7.7 — stage 5. A fixed-window counter, which is all the annex specifies.

        Present mainly so the stage exists in the composed order: an unimplemented
        stage is a silent reordering of every stage below it.
        """
        if self.rate_limit_per_minute is None:
            return
        slot = (sender, now // 60)
        self._rate[slot] = self._rate.get(slot, 0) + 1
        for old_slot in [k for k in self._rate if k[1] < now // 60 - 1]:
            del self._rate[old_slot]
        if self._rate[slot] > self.rate_limit_per_minute:
            raise errors.ProtocolError(
                "RATE_LIMITED",
                f"{self._rate[slot]} requests this minute is above "
                f"{self.rate_limit_per_minute}")

    # -- transport auth ------------------------------------------------------

    def _verify(self, method, path, headers, body) -> str:
        lower = {k.lower(): v for k, v in headers.items()}
        si, sig = lower.get("signature-input"), lower.get("signature")
        if not si or not sig:
            raise errors.ProtocolError(
                "SIGNATURE_INVALID", "no RFC 9421 signature on the request")
        # auth.AUTHORITY_FROM_ANNEX: our own annex row, because we are the addressee.
        message = signing.Message(method, self.authority, path, body)
        try:
            keyid = signing.verify(message, si, sig, now=self.clock(), pinned=self.pinned)
        except signing.KeyUnknown as exc:
            raise errors.ProtocolError("KEY_UNKNOWN", str(exc)) from None
        except signing.SignatureInvalid as exc:
            raise errors.ProtocolError("SIGNATURE_INVALID", str(exc)) from None
        owner = self.key_owner.get(keyid)
        if owner is None:
            raise errors.ProtocolError("KEY_UNKNOWN", f"{keyid!r} is bound to no operator")
        return owner

    # -- responses -----------------------------------------------------------

    def _ok(self, payload: dict, method: str, path: str, *, sign_it: bool = True):
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        headers = {"content-type": "application/json"}
        if sign_it:
            headers.update(self._sign_response(method, path, body, 200))
        return 200, headers, body

    def _error(self, exc: errors.ProtocolError, method: str, path: str, _body: bytes):
        body = json.dumps(exc.envelope(), separators=(",", ":"),
                          sort_keys=True).encode()
        headers = {"content-type": "application/json"}
        if exc.code.name == "RATE_LIMITED":
            headers["retry-after"] = "60"          # §7.7 makes this mandatory
        try:
            headers.update(self._sign_response(method, path, body, exc.code.status))
        except Exception:
            pass          # a signing failure must not replace the real error
        return exc.code.status, headers, body

    def _sign_response(self, method: str, path: str, body: bytes, status: int) -> dict:
        message = signing.Message(method, self.authority, path, body, status=status)
        si, sig = signing.sign(message, self.signing_key,
                               created=self.clock(), keyid=self.keyid)
        return {"signature-input": si, "signature": sig,
                "content-digest": signing.content_digest(body)}

    # -- §13.2 test.INJECTION (SHOULD) ---------------------------------------

    def inject(self, craft: list[tuple[str, float]]) -> None:
        """Accept a synthetic fleet, so a cross-implementation exchange can run on
        known inputs with a known expected intersection — against a test
        deployment, never production. Deliberately not routed over HTTP here: a
        mock that could be given a fleet by anyone who can reach it is a mock that
        will eventually be pointed at something real."""
        self.party.craft = list(craft)


def serve(peer: MockPeer, port: int = 8080, host: str = "127.0.0.1"):   # pragma: no cover - I/O wrapper
    """Run the mock on a port. Standard library only.

    `host` defaults to loopback, which is right for a test on a developer's machine and
    wrong for a container: a process bound to 127.0.0.1 inside one never receives a
    request from outside it, and the symptom is a health check that times out with
    nothing in the log to explain why. Pass `host="0.0.0.0"` to serve a hosted mock.
    """
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _do(self, method: str) -> None:
            length = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(length) if length else b""
            status, headers, out = peer.handle(method, self.path, dict(self.headers), body)
            self.send_response(status)
            for k, v in {**headers, "content-length": str(len(out))}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(out)

        def do_GET(self) -> None:
            self._do("GET")

        def do_POST(self) -> None:
            self._do("POST")

        def log_message(self, *_args) -> None:
            pass

    return ThreadingHTTPServer((host, port), Handler)
