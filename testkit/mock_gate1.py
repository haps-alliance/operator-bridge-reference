"""Gate 1 evidence: a signed attestation from the reference mock, verifiable by anyone.

A joiner's own account of an exchange is a claim. This tool fetches the other half: the
reference mock's account of the same exchange, signed with the key it answered the
exchange with. A separate `verify` step — the one a maintainer runs on a join request —
checks that signature against an authority and a thumbprint obtained *out of band*, from
the mock's published page, never from a field inside the response being verified.
Trusting a response to name its own signer is not a signature check; it is asking the
response whether it should be believed.

    python testkit/mock_gate1.py attestation --mock-url https://<mock host> \\
        --mock-authority <mock host>:443 --operator-id <your operator id> \\
        --signing-key-file you.pem --save evidence

    python testkit/mock_gate1.py verify --body evidence.body --headers evidence.headers.json \\
        --mock-authority <mock host>:443 --thumbprint=<thumbprint from the mock's page>

`conformance --suite health` has the mock check your own `/health` and JWKS;
`conformance --suite responder --accept-alerts --wait --save PREFIX` has it send your test
responder the negative cases and the requests it must accept, over about an hour, and
leaves two records at your side that alert (it says which, and when); `report` tells it
your own record of one cycle -- once, since the first report of a cycle is the one kept --
and made before you fetch an attestation covering the cycle, it is blind: report each
cycle a `report_now` line names as soon as it is printed. `gate1 --dir` verifies one
operator's saved evidence and prints the four checks.

Note the `=` in `--thumbprint=<value>`, everywhere above and on the command line: a
thumbprint is base64url, so about one in 64 begins with `-`, and `--thumbprint <value>`
with a space would then be read by argparse as another option rather than as this one's
argument.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from psi_discovery import signing
from psi_discovery.wire import from_rfc3339, to_rfc3339, unb64u

#: This tool's own format tags and the routes it knows how to verify. Stated here rather
#: than imported from the mock's side: whoever runs this holds the reference package and
#: this one file, nothing else. `/1` is evidence already committed; `/2` adds the
#: `health`, `responder`, `faults` and `reports` sections.
LEGACY_FORMAT = "hatm-mock-gate1/1"
ATTESTATION_FORMAT = "hatm-mock-gate1/2"
KNOWN_FORMATS = (LEGACY_FORMAT, ATTESTATION_FORMAT)
#: `subject.keyid_digest`'s prefix in every format, frozen at the first: a thumbprint
#: verified at Gate 2 checks against evidence of any vintage.
KEYID_DIGEST_PREFIX = "hatm-mock-gate1/1:"
ATTESTATION_PATH = "/hatm-mock/v1/attestation"
REQUEST_EXCHANGE_PATH = "/hatm-mock/v1/request-exchange"
CONFORMANCE_PATH = "/hatm-mock/v1/conformance"
REPORT_PATH = "/hatm-mock/v1/report"
KNOWN_ROUTES = (ATTESTATION_PATH, REQUEST_EXCHANGE_PATH, CONFORMANCE_PATH, REPORT_PATH)
#: §10's outcomes: what `report --outcome` accepts. `UNFINISHED` did not complete, so
#: `gate1` asks no agreement of them; explain them on the join request.
OUTCOMES = ("OK", "DEGRADED", "CANARY_FAILED", "FAILED", "FAILED_INCONSISTENT", "INCOMPLETE",
            "UNKNOWN")
UNFINISHED = ("FAILED", "UNKNOWN", "INCOMPLETE")
_SECTIONS = (("health", dict), ("responder", dict), ("faults", list), ("reports", list))

#: `request-exchange --wait` gives up after this long rather than looping for ever
#: against a mock that never reaches its send time.
REQUEST_EXCHANGE_WAIT_BUDGET_S = 12 * 60
#: `conformance --suite responder --wait` likewise: a run is about an hour for a responder
#: limited to four requests a minute, most of it waiting for the cycles it needs.
CONFORMANCE_WAIT_BUDGET_S = 60 * 60

_CREATED_RE = re.compile(r";created=(\d+)")
_KEYID_RE = re.compile(r';keyid="([^"]*)"')


def keyid_digest(thumbprint: str) -> str:
    """What an attestation's `subject.keyid_digest` must be for the key with this
    thumbprint. A sponsor holds the thumbprint — they verified it with the joiner
    directly — and the join request deliberately does not, so this is how the evidence
    is tied to the key being vouched for without the evidence publishing a pin."""
    return hashlib.sha256(f"{KEYID_DIGEST_PREFIX}{thumbprint}".encode("ascii")).hexdigest()


class VerificationFailed(Exception):
    """Any reason `verify_attestation` refuses a document. The message is the reason,
    and the CLI prints it as `REFUSED: <message>` rather than a traceback."""


@dataclass(frozen=True)
class Raw:
    """What came back over the wire, before anything about it is trusted."""

    status: int
    headers: dict[str, str]
    body: bytes


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """`call` and the JWKS fetch both refuse a redirect rather than follow it: this
    tool signs a request for one exact `(authority, path)`, and a redirect changes at
    least one of those without asking the signer."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise VerificationFailed(f"refusing a {code} redirect to {newurl!r}")


class PemSigner:
    """A local P-256 private key. `keyid` and `sign_message` are the whole of what
    `main` asks of a signer, so a key held in a hardware module plugs in the same way:
    sign `signing.signature_base(message, created, keyid)` there and wrap the result
    with `signing.signature_header`."""

    def __init__(self, private_key: ec.EllipticCurvePrivateKey) -> None:
        self._private_key = private_key
        self.keyid = signing.jwk_thumbprint(private_key.public_key())

    def sign_message(self, message: signing.Message, created: int) -> tuple[str, str]:
        return signing.sign(message, self._private_key, created=created, keyid=self.keyid)


def load_pem_signer(path) -> PemSigner:
    """A P-256 PEM, and nothing else — the profile is ES256 over P-256, and a key on
    another curve would sign happily here and fail to verify anywhere. Raises
    `ValueError` rather than exiting: this is library code a wrapper may call with
    its own key source, and only the CLI edge decides how a refusal is reported.
    """
    pem = pathlib.Path(path).read_bytes()
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except Exception as exc:                                        # noqa: BLE001
        raise ValueError(f"{path}: not a PEM private key ({exc})") from None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError(f"{path}: not a P-256 (secp256r1) private key")
    return PemSigner(key)


# -- the HTTP call, and the parsing that has no library of its own --------------------

def _require_https(url: str, *, allow_loopback_http: bool):
    """The one scheme check `call` and `_fetch_jwks` both need: only https is
    trusted outside a loopback rehearsal, so a copy-pasted `http://` production
    host fails here rather than sending a signed request in the clear."""
    parsed = urlsplit(url)
    loopback = parsed.hostname in ("127.0.0.1", "localhost")
    if parsed.scheme != "https" and not (allow_loopback_http and loopback):
        raise VerificationFailed(
            f"refusing to call {url!r} over {parsed.scheme or '(no scheme)'}: "
            f"only https is trusted outside 127.0.0.1/localhost")
    return parsed


def call(signer, *, mock_url: str, mock_authority: str, path: str, body: bytes, now: int,
        timeout_s: float = 65.0,  # outlasts the mock's 60 s cutoff: a slow reply is still its own
        allow_loopback_http: bool = False) -> Raw:
    """POST `body` to `mock_url + path`, signed for `mock_authority`.

    `mock_url` carries the scheme and host actually dialled; `mock_authority` is the
    annex value the signature covers, which may differ from it behind a proxy. An HTTP
    error status comes back as a `Raw`, not raised: a 401 or a 429 is this tool's
    business to report, not to treat as failure to communicate at all.
    """
    _require_https(mock_url, allow_loopback_http=allow_loopback_http)

    message = signing.Message("POST", mock_authority, path, body)
    si, sig = signer.sign_message(message, now)
    headers = {"content-type": "application/json", "signature-input": si,
              "signature": sig, "content-digest": signing.content_digest(body)}
    request = urllib.request.Request(mock_url.rstrip("/") + path, data=body,
                                     headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout_s) as response:
            return Raw(response.status, {k.lower(): v for k, v in response.headers.items()},
                      response.read())
    except urllib.error.HTTPError as exc:
        return Raw(exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read())


def public_key_from_jwk(jwk: dict) -> ec.EllipticCurvePublicKey:
    """RFC 7518 §6.2, the two coordinates only — `cryptography` has no JWK reader of
    its own, so this is the whole of it."""
    try:
        x = int.from_bytes(unb64u(jwk["x"], expect=32), "big")
        y = int.from_bytes(unb64u(jwk["y"], expect=32), "big")
    except (KeyError, TypeError, ValueError) as exc:
        raise VerificationFailed(f"malformed JWK entry: {exc}") from None
    try:
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    except ValueError as exc:
        raise VerificationFailed(f"JWK is not a point on P-256: {exc}") from None


def created_and_keyid(signature_input: str) -> tuple[int, str]:
    """`created` and `keyid` out of a `Signature-Input` value, by regex: there is no
    public RFC 9421 structured-field parser here, and this profile's grammar is fixed
    enough that a full one would be answering a question nobody is asking."""
    created = _CREATED_RE.search(signature_input)
    keyid = _KEYID_RE.search(signature_input)
    if not created or not keyid:
        raise VerificationFailed(f"unparseable Signature-Input: {signature_input!r}")
    return int(created.group(1)), keyid.group(1)


def verify_attestation(body: bytes, headers, *, mock_authority: str, thumbprint: str,
                       jwks: dict) -> dict:
    """Every check §8 and this tool's own format need, in the order a caller must not
    reorder: each one narrows what could still be wrong, and a later one assumes an
    earlier one already held. Raises `VerificationFailed(reason)` on the first that
    does not.
    """
    lower = {k.lower(): v for k, v in headers.items()}

    # (1) some JWKS key's COMPUTED thumbprint equals the pinned one -- never a `kid`
    # field, which is the document's own claim about itself and proves nothing.
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list):
        raise VerificationFailed("the JWKS document carries no 'keys' array")
    matching_key = None
    for entry in keys:
        try:
            candidate = public_key_from_jwk(entry)
        except VerificationFailed:
            continue
        if signing.jwk_thumbprint(candidate) == thumbprint:
            matching_key = candidate
            break
    if matching_key is None:
        raise VerificationFailed(
            f"no key in the JWKS document has computed thumbprint {thumbprint!r}")

    # (2) the `keyid` the signature itself claims must be the same pinned thumbprint.
    si, sig = lower.get("signature-input"), lower.get("signature")
    if not si or not sig:
        raise VerificationFailed("the response carries no RFC 9421 signature")
    created, keyid = created_and_keyid(si)
    if keyid != thumbprint:
        raise VerificationFailed(
            f"Signature-Input names keyid {keyid!r}, not the pinned thumbprint {thumbprint!r}")

    # (3) the body is this tool's format, on a route it knows how to verify.
    try:
        document = json.loads(body)
    except ValueError as exc:
        raise VerificationFailed(f"the body is not valid JSON: {exc}") from None
    if not isinstance(document, dict):
        raise VerificationFailed("the body is not a JSON object")
    if document.get("attestation") not in KNOWN_FORMATS:
        raise VerificationFailed(
            f"attestation is {document.get('attestation')!r}, expected one of {KNOWN_FORMATS}")
    route = document.get("route")
    if route not in KNOWN_ROUTES:
        raise VerificationFailed(f"route {route!r} is not one this tool can verify")
    for name, kind in _SECTIONS if document["attestation"] != LEGACY_FORMAT else ():
        if name in document and not isinstance(document[name], kind):
            raise VerificationFailed(f"the {name!r} section is not a JSON "
                                     f"{'object' if kind is dict else 'array'}")

    # (4) the body's own claim about the mock agrees with what was checked out of band.
    mock_block = document.get("mock")
    mock_block = mock_block if isinstance(mock_block, dict) else {}
    if mock_block.get("authority") != mock_authority:
        raise VerificationFailed(
            f"the attestation names authority {mock_block.get('authority')!r}, not "
            f"{mock_authority!r}")
    if mock_block.get("keyid") != thumbprint:
        raise VerificationFailed(
            f"the attestation names keyid {mock_block.get('keyid')!r}, not the pinned "
            f"thumbprint {thumbprint!r}")

    # (5) the signature verifies over the RAW bytes -- never a re-serialisation, which
    # would pass even if the bytes on the wire were not what was signed.
    message = signing.Message("POST", mock_authority, route, body, status=200)
    try:
        signing.verify(message, si, sig, now=created, pinned={thumbprint: matching_key})
    except (signing.KeyUnknown, signing.SignatureInvalid) as exc:
        raise VerificationFailed(f"signature does not verify: {exc}") from None

    # (6) `issued_at` must be exactly the rendering of the `created` the signature
    # carries -- the one internal-consistency check this format asks for.
    expected_issued_at = to_rfc3339(created)
    if document.get("issued_at") != expected_issued_at:
        raise VerificationFailed(
            f"issued_at is {document.get('issued_at')!r}, expected {expected_issued_at!r} "
            f"for created={created}")
    return document


def _fetch_jwks(url: str, *, allow_loopback_http: bool, timeout_s: float = 20.0) -> dict:
    """A plain, unauthenticated GET: `auth.PINNING` starts from a key fetched in the
    clear and checked against a thumbprint verified separately, never the reverse."""
    _require_https(url, allow_loopback_http=allow_loopback_http)
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(urllib.request.Request(url, method="GET"), timeout=timeout_s) as resp:
            return json.loads(resp.read())
    except VerificationFailed:
        raise
    except Exception as exc:                                        # noqa: BLE001
        raise VerificationFailed(f"could not fetch {url}: {exc}") from None


def _default_jwks_url(mock_authority: str) -> str:
    return f"https://{mock_authority.split(':', 1)[0]}/.well-known/hatm-jwks.json"


# -- reporting --------------------------------------------------------------------

def _error_of(body: bytes) -> tuple[str, str]:
    try:
        error = json.loads(body).get("error", {})
        return str(error.get("code", "?")), str(error.get("message", ""))
    except Exception:                                                # noqa: BLE001
        return "?", body[:200].decode("utf-8", "replace")


def _timing_suffix(record: dict) -> str:
    """` declared=<n>` and whichever of round1/round3 the mock measured -- never a
    default for a round that was not attempted."""
    parts = []
    if record.get("mock_declared") is not None:
        parts.append(f"declared={record['mock_declared']}")
    for name in ("round1_ms", "round3_ms"):
        if record.get(name) is not None:
            parts.append(f"{name.removesuffix('_ms')}={record[name]}ms")
    return "".join(f" {p}" for p in parts)


def _print_record(record: dict) -> None:
    print(f"  cycle {record.get('cycle')}: mock={record.get('mock_role')} "
         f"outcome={record.get('outcome')} "
         f"counts=({record.get('count_mock')}, {record.get('count_subject')}) "
         f"canary_ok={record.get('canary_ok')}{_timing_suffix(record)}")


def _print_health(document: dict) -> None:
    """The `/health` run a document carries, row by row; nothing for one never run."""
    health = document.get("health") if isinstance(document.get("health"), dict) else {}
    if health.get("verdict") in (None, "not_run"):
        return
    print(f"health: {health['verdict']} build_id={health.get('build_id')} "
          f"checked_at={health.get('checked_at')}")
    for row in health.get("rows") or []:
        print(f"  {row.get('check')}: {row.get('verdict')}"
              + (f" got={row['got']}" if row.get("got") else ""))


def _print_responder(document: dict) -> None:
    """The responder run a document carries, every row; nothing for one never run."""
    run = document.get("responder") if isinstance(document.get("responder"), dict) else {}
    if run.get("verdict") in (None, "not_run"):
        return
    print(f"responder: {run['verdict']} run_id={run.get('run_id')} "
          f"completed_at={run.get('completed_at')} "
          f"build_id={run.get('build_id_before')}->{run.get('build_id_after')}")
    for row in run.get("rows") or []:
        extra = "".join(f" {name}={row[name]}" for name in ("note", "columns_failed")
                        if row.get(name))
        print(f"  {row.get('case')}: {row.get('verdict')} expected={row.get('expected')} "
              f"got={row.get('got')}{extra}")


def _print_reports(document: dict) -> None:
    for report in document.get("reports") or []:
        print(f"  report cycle {report.get('cycle')}: {report.get('outcome')} "
              f"agrees={report.get('agrees')} "
              f"reported_after_attestation={report.get('reported_after_attestation')}")


def gate1_checks(documents: list[dict]) -> dict[int, str]:
    """The four checks over one operator's verified documents, each `satisfied`, `not
    satisfied` or `not attested`: (1) the latest `/health` run has no fail; (2) an `OK`
    exchange with the mock in each role; (3) the latest responder run has no fail;
    (4) every exchanged cycle a current-format document carries has a report that
    agrees, and at least one of those reports was blind -- made before any attestation
    of its cycle. Only blind can be asked of one: a cycle the mock initiated is attested
    by the very answer that ends it, so its numbers are in your hands before you can
    report it. A `FAILED`, `UNKNOWN` or `INCOMPLETE` record asks nothing.
    """
    current = [d for d in documents if d.get("attestation") != LEGACY_FORMAT]
    records = [r for d in documents for r in d.get("records") or [] if isinstance(r, dict)]
    agreeing = [r for d in current for r in d.get("reports") or []
                if isinstance(r, dict) and r.get("agrees") is True]
    blind = any(r.get("reported_after_attestation") is False for r in agreeing)

    def latest(section: str, stamp: str) -> str:
        runs = sorted((str(run.get(stamp)), run.get("verdict")) for d in current
                      if isinstance(run := d.get(section), dict)
                      and run.get("verdict") in ("pass", "fail"))
        return "not attested" if not runs else "satisfied" if runs[-1][1] == "pass" else \
            "not satisfied"

    roles = {r.get("mock_role") for r in records if r.get("outcome") == "OK"}
    finished = [r for d in current for r in d.get("records") or []
                if isinstance(r, dict) and r.get("outcome") not in UNFINISHED]
    reported = {r.get("cycle") for r in agreeing}
    return {1: latest("health", "checked_at"),
            2: "satisfied" if {"initiator", "responder"} <= roles else "not satisfied",
            3: latest("responder", "completed_at"),
            4: "not attested" if not current else "satisfied"
               if blind and all(r.get("cycle") in reported for r in finished) else "not satisfied"}


# -- the CLI, reusable by a wrapper that swaps in a different signer -------------------

def _default_signer_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--signing-key-file", required=True, help="a P-256 PEM, registered "
                     "with the mock under the operator id in --operator-id")


def _default_make_signer(args: argparse.Namespace) -> PemSigner:
    return load_pem_signer(args.signing_key_file)


def _caller(sub, name: str, help_text: str, add_signer_args, *, save: bool = True):
    """A subcommand that signs a request to the mock, with what every one of them takes."""
    command = sub.add_parser(name, help=help_text)
    command.add_argument("--mock-url", required=True,
                         help="the mock's origin, e.g. https://host[:port]")
    command.add_argument("--mock-authority", required=True,
                         help="the mock's annex authority, host[:port]")
    command.add_argument("--operator-id", required=True,
                         help="your own operator id (printed only; identity is the key)")
    command.add_argument("--allow-loopback-http", action="store_true",
                         help="rehearsal only: allow plain http to 127.0.0.1/localhost")
    if save:
        command.add_argument("--save", metavar="PREFIX",
                             help="write PREFIX.body and PREFIX.headers.json")
    add_signer_args(command)
    return command


def build_parser(add_signer_args=_default_signer_args) -> argparse.ArgumentParser:
    """Every subcommand. `add_signer_args` adds whatever a command that signs needs to
    build a signer, so a wrapper with a different kind of key reuses this whole parser —
    `verify` and `gate1` included, which need no signer at all."""
    parser = argparse.ArgumentParser(prog="mock_gate1", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    attestation = _caller(sub, "attestation", "fetch a signed attestation of this pair's "
                          "records", add_signer_args)
    attestation.add_argument("--cycle", type=int,
                             help="only this cycle's record; default is every record held")

    request_exchange = _caller(sub, "request-exchange", "ask the mock to initiate an exchange "
                               "to your registered test endpoint", add_signer_args)
    request_exchange.add_argument("--wait", action="store_true",
                                  help="on 'scheduled', sleep until send_at and ask again")

    conformance = _caller(sub, "conformance", "ask the mock to check your own /health and "
                          "JWKS, or your test responder", add_signer_args)
    conformance.add_argument("--suite", required=True, choices=("health", "responder"))
    conformance.add_argument("--accept-alerts", action="store_true",
                             help="responder: consent to the two records the run leaves at "
                                  "your side, both of which alert")
    conformance.add_argument("--wait", action="store_true",
                             help="responder: call again at each next_at until the run "
                                  "completes; saves only the completed document")

    report = _caller(sub, "report", "tell the mock your own record of one cycle; the first "
                     "report of a cycle is the one kept, and it is blind if made before you "
                     "fetch an attestation covering the cycle", add_signer_args, save=False)
    report.add_argument("--cycle", type=int, required=True)
    report.add_argument("--outcome", required=True, choices=OUTCOMES)
    for count in ("sent", "received"):
        report.add_argument(f"--intersections-found-{count}", type=int,
                            help=f"the intersections_found you {count}, canary included; "
                                 f"omit for null")
    report.add_argument("--matched-count", type=int,
                        help="your record's matches, canary excluded; omit for null")
    report.add_argument("--canary-ok", choices=("true", "false"), help="omit for null")

    gate1 = sub.add_parser("gate1", help="verify one operator's saved evidence and print "
                                         "the four checks")
    gate1.add_argument("--dir", required=True, help="every X.body beside its X.headers.json, "
                       "in a directory named for the operator they are about")
    gate1.add_argument("--mock-authority", required=True,
                       help="the mock's annex authority, host[:port]")
    gate1.add_argument("--thumbprint", required=True, help="the mock's key thumbprint, as "
                       "for verify. Pass it as --thumbprint=VALUE")
    gate1.add_argument("--jwks-file", required=True, help="a saved copy of the mock's JWKS")
    gate1.add_argument("--accept-format", action="append", default=[], choices=KNOWN_FORMATS,
                       help="also accept evidence in this format; a directory holding only "
                            "the first format needs check 2 alone")

    verify = sub.add_parser("verify", help="verify a saved attestation")
    verify.add_argument("--body", required=True, help="the saved response body file")
    verify.add_argument("--headers", required=True,
                        help="the saved response headers JSON file")
    verify.add_argument("--mock-authority", required=True,
                        help="the mock's annex authority, host[:port]")
    verify.add_argument("--thumbprint", required=True,
                        help="the mock's key thumbprint, verified out of band, from its "
                             "published page. Pass it as --thumbprint=VALUE: see the "
                             "module docstring")
    jwks_source = verify.add_mutually_exclusive_group()
    jwks_source.add_argument("--jwks-url", help="default: https://<mock-authority "
                             "host>/.well-known/hatm-jwks.json")
    jwks_source.add_argument("--jwks-file", help="a previously saved JWKS document")
    verify.add_argument("--subject-thumbprint",
                        help="for a sponsor: the joiner's key thumbprint, as verified with "
                             "them directly; checked against the attestation's "
                             "subject.keyid_digest. Pass it as --subject-thumbprint=VALUE")
    verify.add_argument("--allow-loopback-http", action="store_true",
                        help="rehearsal only: allow plain http to 127.0.0.1/localhost")
    return parser


def _post(args: argparse.Namespace, signer, path: str, body: bytes, *,
          save_if=None) -> dict | None:
    """One signed POST to the mock: the parsed answer, saved exactly as received when
    `--save` asks (and `save_if`, given the answer, agrees), or `None` once the reason has
    been printed."""
    try:
        raw = call(signer, mock_url=args.mock_url, mock_authority=args.mock_authority,
                   path=path, body=body, now=int(time.time()),
                   allow_loopback_http=args.allow_loopback_http)
    except VerificationFailed as exc:
        print(f"error: {exc}", file=sys.stderr)
        return None
    except OSError as exc:
        print(f"error: could not reach {args.mock_url}: {exc}", file=sys.stderr)
        return None
    if raw.status != 200:
        code, message = _error_of(raw.body)
        print(f"{raw.status} {code}: {message}", file=sys.stderr)
        return None
    try:
        document = json.loads(raw.body)
    except ValueError:
        print("error: the response body is not valid JSON", file=sys.stderr)
        return None
    if getattr(args, "save", None) and (save_if is None or save_if(document)):
        pathlib.Path(f"{args.save}.body").write_bytes(raw.body)
        pathlib.Path(f"{args.save}.headers.json").write_text(json.dumps({
            "status": raw.status,
            "signature-input": raw.headers.get("signature-input"),
            "signature": raw.headers.get("signature"),
            "content-digest": raw.headers.get("content-digest"),
        }, indent=2))
    return document


def _signer(args: argparse.Namespace, make_signer):
    try:
        return make_signer(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return None


def _run_attestation(args: argparse.Namespace, make_signer) -> int:
    body_obj = {"cycle": args.cycle} if args.cycle is not None else {}
    body = (json.dumps(body_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
           if body_obj else b"")
    signer = _signer(args, make_signer)
    document = signer and _post(args, signer, ATTESTATION_PATH, body)
    if document is None:
        return 1
    records = document.get("records", [])
    print(f"{args.operator_id}: {len(records)} record(s) from "
         f"{document.get('mock', {}).get('operator_id', '?')}")
    for record in records:
        _print_record(record)
    return 0


def _run_conformance(args: argparse.Namespace, make_signer) -> int:
    """One call, or with `--wait` every call of a responder run: each at the `next_at` the
    last answer gave, the `run_id` echoed, each `report_now` printed for you to report."""
    request: dict = {"suite": args.suite}
    if args.suite == "responder":
        request["accept_alerts"] = args.accept_alerts
    signer = _signer(args, make_signer)
    deadline = time.time() + CONFORMANCE_WAIT_BUDGET_S
    while True:
        body = json.dumps(request, separators=(",", ":"), sort_keys=True).encode()
        document = signer and _post(args, signer, CONFORMANCE_PATH, body,
                                    save_if=lambda d: d.get("status") not in ("started",
                                                                               "in_progress"))
        if document is None:
            return 1
        status = document.get("status")
        progress = "".join(f" {name}={document[name]}" for name in ("next_at", "done", "total")
                           if document.get(name) is not None)
        print(f"{args.operator_id}: {status} run_id={document.get('run_id')}{progress}",
              flush=True)
        if document.get("report_now"):
            print(f"report_now: {document['report_now']}", flush=True)
        if status not in ("started", "in_progress") or not args.wait:
            break
        if time.time() >= deadline:
            print("error: the run did not complete within the wait budget", file=sys.stderr)
            return 1
        request["run_id"] = document["run_id"]
        time.sleep(max(0.0, from_rfc3339(document["next_at"]) - time.time()))
    _print_health(document)
    _print_responder(document)
    return 0 if status in ("completed", "started", "in_progress") else 1


def _run_report(args: argparse.Namespace, make_signer) -> int:
    fields = {"cycle": args.cycle, "outcome": args.outcome,
              "intersections_found_sent": args.intersections_found_sent,
              "intersections_found_received": args.intersections_found_received,
              "matched_count": args.matched_count,
              "canary_ok": {"true": True, "false": False}.get(args.canary_ok)}
    body = json.dumps(fields, separators=(",", ":"), sort_keys=True).encode()
    signer = _signer(args, make_signer)
    document = signer and _post(args, signer, REPORT_PATH, body)
    if document is None:
        return 1
    print(f"{args.operator_id}: {document.get('status')} cycle {document.get('cycle')} "
          f"agrees={document.get('agrees')} "
          f"reported_after_attestation={document.get('reported_after_attestation')}")
    return 0


def _run_request_exchange(args: argparse.Namespace, make_signer) -> int:
    signer = _signer(args, make_signer)
    if signer is None:
        return 1
    deadline = time.time() + REQUEST_EXCHANGE_WAIT_BUDGET_S
    while True:
        document = _post(args, signer, REQUEST_EXCHANGE_PATH, b"")
        if document is None:
            return 1
        status = document.get("status")
        print(f"{args.operator_id}: {status}")
        if status != "scheduled" or not args.wait:
            break
        if time.time() >= deadline:
            print("error: still scheduled after the wait budget", file=sys.stderr)
            return 1
        time.sleep(max(0.0, from_rfc3339(document["send_at"]) + 1 - time.time()))

    if status == "completed":
        for record in document.get("records", []):
            _print_record(record)
    return 0


def _load_evidence(body_path, headers_path) -> tuple[bytes, dict]:
    body = pathlib.Path(body_path).read_bytes()
    saved = json.loads(pathlib.Path(headers_path).read_text())
    return body, {k: v for k, v in saved.items()
                  if k in ("signature-input", "signature", "content-digest")}


def _run_verify(args: argparse.Namespace) -> int:
    try:
        body, headers = _load_evidence(args.body, args.headers)
    except (OSError, ValueError, AttributeError) as exc:
        # Evidence that cannot be read is evidence that does not verify, and whoever
        # runs this on a join request should be told so rather than shown a traceback.
        print(f"REFUSED: the saved evidence cannot be read: {exc}", file=sys.stderr)
        return 1

    try:
        if args.jwks_file:
            jwks = json.loads(pathlib.Path(args.jwks_file).read_text())
        else:
            url = args.jwks_url or _default_jwks_url(args.mock_authority)
            jwks = _fetch_jwks(url, allow_loopback_http=args.allow_loopback_http)
    except VerificationFailed as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        # A garbled or unreadable local JWKS file is exactly as unusable as a
        # garbled evidence file above, and must be refused the same way rather
        # than raising past this function.
        print(f"REFUSED: the JWKS file cannot be read: {exc}", file=sys.stderr)
        return 1

    try:
        document = verify_attestation(body, headers, mock_authority=args.mock_authority,
                                      thumbprint=args.thumbprint, jwks=jwks)
    except VerificationFailed as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1

    if args.subject_thumbprint is not None:
        claimed = (document.get("subject") or {}).get("keyid_digest")
        if claimed != keyid_digest(args.subject_thumbprint):
            print("REFUSED: the signature verifies, but this attestation is about another "
                  "key than the one whose thumbprint was given", file=sys.stderr)
            return 1

    print("verified")
    if document.get("status"):
        print(f"status: {document['status']}")
    records = document.get("records", [])
    if not records:
        print("warning: this attestation carries no records; it attests nothing")
    for record in records:
        _print_record(record)
    _print_reports(document)
    _print_health(document)
    _print_responder(document)
    return 0


def _run_gate1(args: argparse.Namespace) -> int:
    """Every document in the directory verified, and about the operator the directory is
    named for; then the four checks. Exit 0 when all four are satisfied -- or, for a
    directory holding only the first format, when 2 is."""
    folder = pathlib.Path(args.dir).absolute()
    accepted = {ATTESTATION_FORMAT, *args.accept_format}
    where, documents = args.jwks_file, []
    try:
        jwks = json.loads(pathlib.Path(args.jwks_file).read_text())
        for body_path in sorted(folder.glob("*.body")):
            where = body_path.name
            body, headers = _load_evidence(body_path, body_path.with_suffix(".headers.json"))
            document = verify_attestation(body, headers, mock_authority=args.mock_authority,
                                          thumbprint=args.thumbprint, jwks=jwks)
            if document["attestation"] not in accepted:
                raise VerificationFailed(f"format {document['attestation']!r} is not accepted "
                                         f"without --accept-format")
            if (document.get("subject") or {}).get("operator_id") != folder.name:
                raise VerificationFailed(f"this is evidence about another operator than "
                                         f"{folder.name!r}, the directory's name")
            documents.append(document)
        if not documents:
            raise VerificationFailed("no *.body evidence in the directory")
    except (OSError, ValueError, AttributeError, VerificationFailed) as exc:
        print(f"REFUSED: {where}: {exc}", file=sys.stderr)
        return 1
    checks = gate1_checks(documents)
    for number, name in enumerate(("health", "exchange", "responder", "reports"), start=1):
        print(f"check {number} {name}: {checks[number]}")
    if all(d["attestation"] == LEGACY_FORMAT for d in documents):
        return 0 if checks[2] == "satisfied" else 1
    return 0 if all(checks[n] == "satisfied" for n in (1, 2, 3, 4)) else 1


def main(argv: list[str] | None = None, *, add_signer_args=_default_signer_args,
        make_signer=_default_make_signer) -> int:
    parser = build_parser(add_signer_args)
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    signed = {"attestation": _run_attestation, "request-exchange": _run_request_exchange,
              "conformance": _run_conformance, "report": _run_report}
    if args.command in signed:
        return signed[args.command](args, make_signer)
    return _run_gate1(args) if args.command == "gate1" else _run_verify(args)


if __name__ == "__main__":                                  # pragma: no cover - entry point
    raise SystemExit(main())
