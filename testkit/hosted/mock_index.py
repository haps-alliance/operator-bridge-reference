"""Registration for the reference mock, read from the participant index.

Per operator, `operator_id` and `cap` come from the index; the
keys come from THAT operator's own test deployment's JWKS, never from the index
and never from its `jwks_url` (which names a production endpoint). This is a
test-identity registry, not a pin store — the specification forbids pinning a key
from a JWKS, and all that is decided here is who may test against a test target.
A joiner's evidence binds to the key it signed with; its sponsors verify that key
directly, later and elsewhere.

`IndexRegistry` holds the only state: what the last good refresh registered, so a
network fault -- or one row's JWKS answering late or not at all -- leaves that row
registered as it was rather than dropped. The bootstrap file (`MOCK_PEERS_FILE`)
always wins over the index on a conflicting id or key.
"""
from __future__ import annotations

import concurrent.futures
import json
import threading
import time
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives.asymmetric import ec
from psi_discovery import signing
from psi_discovery.directory import Directory
from psi_discovery.wire import unb64u

from testkit.hosted import mock_client

#: `(url, headers, timeout_s, max_bytes) -> (status, body, response_headers)`, header
#: NAMES lower-cased, so a reader of the result need not guess the server's casing.
Fetch = Callable[[str, Mapping[str, str], float, int], tuple[int, bytes, Mapping[str, str]]]

INDEX_MAX_BYTES = 1_048_576
JWKS_MAX_BYTES = 65_536
INDEX_TIMEOUT_S = 5
#: A test deployment that scales to zero answers its JWKS only after a cold start: 8.07 s,
#: measured 2026-09-20, against the 3 s this used to allow — so that joiner's first signed
#: request was refused KEY_UNKNOWN. Fetched concurrently: one slow row costs no other row.
JWKS_TIMEOUT_S = 15
#: When nobody in the request is waiting for a key (the page, /health, a registered caller),
#: do not make them wait for the slowest row: a warm JWKS answers well inside this, and a
#: cold one has been woken by the attempt and is read on the next pass.
JWKS_QUIET_WAIT_S = 3
#: Once the caller's key is in hand, how long the other rows still get. Without it a second
#: joiner, 50 ms slower than the first, is left unregistered by the pass that read it and is
#: refused KEY_UNKNOWN until the throttle lets the next one run.
JWKS_GRACE_S = 1
STALE_AFTER_S = 3600
UNKNOWN_KEY_EVERY_S = 60
#: How long a key that a COMPLETE pass did not find is left alone. Usually a production
#: deployment's key, sent to the mock by mistake: without this every one of its requests
#: would cost every registered test deployment a JWKS read, once a minute, for nothing.
UNKNOWN_KEYID_REMEMBER_S = 3600

_JWKS_WELL_KNOWN_PATH = "/.well-known/hatm-jwks.json"


def requests_fetch(url: str, headers: Mapping[str, str], timeout_s: float,
                   max_bytes: int) -> tuple[int, bytes, Mapping[str, str]]:
    """The one live `Fetch`: no redirect followed, and a body read no further than
    `max_bytes` — an endpoint that streams without end costs a refused refresh, not
    this process's memory."""
    with requests.get(url, headers=dict(headers), timeout=timeout_s,
                      allow_redirects=False, stream=True) as response:
        content = response.raw.read(max_bytes + 1, decode_content=True)
        if len(content) > max_bytes:
            raise ValueError(f"response larger than {max_bytes} bytes")
        return (response.status_code, content,
               {k.lower(): v for k, v in response.headers.items()})


def jwks_url_for(test_endpoint: str) -> str:
    """The JWKS of the deployment actually named by `test_endpoint` — never
    `base_url` or `jwks_url`, which name the operator's production identity."""
    parsed = urlsplit(test_endpoint)
    return f"{parsed.scheme}://{parsed.netloc}{_JWKS_WELL_KNOWN_PATH}"


def keys_from_jwks(document: object) -> dict[str, ec.EllipticCurvePublicKey]:
    """Usable P-256 keys keyed by thumbprint. An entry is skipped, never raised on,
    if it is not `"EC"`/`"P-256"`, its coordinates are not 32 bytes on the curve, or
    its `kid` is not the COMPUTED thumbprint of its own coordinates."""
    if not isinstance(document, Mapping) or not isinstance(document.get("keys"), list):
        return {}
    out: dict[str, ec.EllipticCurvePublicKey] = {}
    for entry in document["keys"]:
        if not isinstance(entry, Mapping) or entry.get("kty") != "EC" \
                or entry.get("crv") != "P-256":
            continue
        try:
            x = unb64u(entry.get("x"), expect=signing.COORD_BYTES)
            y = unb64u(entry.get("y"), expect=signing.COORD_BYTES)
            key = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
            ).public_key()
        except ValueError:
            continue
        if entry.get("kid") == signing.jwk_thumbprint(key):
            out[entry["kid"]] = key
    return out


@dataclass(frozen=True)
class Registration:
    operator_id: str
    cap: int
    keys: Mapping[str, ec.EllipticCurvePublicKey]
    joiner: mock_client.Joiner
    rate_limit_rpm: int | None = None       # the row's; None for a bootstrap-file entry
    client_timeout_s: int | None = None


def _fetch_keys(test_endpoint: str, fetch: Fetch) -> dict[str, ec.EllipticCurvePublicKey] | None:
    """`None` when the JWKS was NOT READ (fetch raised, status != 200, not JSON); a
    dict, possibly empty, when it WAS read. Never raises."""
    try:
        status, body, _headers = fetch(jwks_url_for(test_endpoint), {"Accept": "application/json"},
                                       JWKS_TIMEOUT_S, JWKS_MAX_BYTES)
        if status != 200:
            return None
        document = json.loads(body)
    except Exception:                                                # noqa: BLE001
        return None
    return keys_from_jwks(document)


def _read_one(test_endpoint: str, fetch: Fetch,
             allow_loopback_http: bool) -> tuple[str, dict | None]:
    """One row's unit of work, run on a worker thread. Never raises: an exception
    from the policy check is indistinguishable from an unread JWKS."""
    try:
        refused = mock_client.endpoint_refusal(
            test_endpoint, allow_loopback_http=allow_loopback_http, resolve=True)
    except Exception:                                                # noqa: BLE001
        return "unread", None
    if refused is not None:
        return "refused", None
    keys = _fetch_keys(test_endpoint, fetch)
    return ("read", keys) if keys is not None else ("unread", None)


def _read_all(eligible: list[tuple[str, str]], fetch: Fetch, *, allow_loopback_http: bool,
             wanted_keyid: str | None, wait_s: float) -> dict[str, tuple[str, dict | None]]:
    """Every eligible row's `_read_one`, run concurrently. Ends when every fetch has
    ended, `JWKS_GRACE_S` after a completed row's keys contain `wanted_keyid`, or after
    `wait_s` -- whichever is first; a row not collected by then is `("pending", None)`.
    """
    if not eligible:
        return {}
    results: dict[str, tuple[str, dict | None]] = {}
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=min(32, len(eligible)))
    try:
        futures = {executor.submit(_read_one, test_endpoint, fetch, allow_loopback_http): op_id
                  for op_id, test_endpoint in eligible}
        try:
            for future in concurrent.futures.as_completed(futures, timeout=wait_s):
                results[futures[future]] = kind, keys = future.result()
                if wanted_keyid is not None and kind == "read" and wanted_keyid in keys:
                    done, _ = concurrent.futures.wait(
                        [f for f in futures if futures[f] not in results],
                        timeout=JWKS_GRACE_S)
                    results.update({futures[f]: f.result() for f in done})
                    break
        except concurrent.futures.TimeoutError:
            pass
    finally:
        # Never joined: a still-running fetch has cost the caller nothing, and a `with`
        # block would wait for it anyway, defeating the point of `wanted_keyid`/`wait_s`.
        executor.shutdown(wait=False, cancel_futures=True)
    for op_id, _test_endpoint in eligible:
        results.setdefault(op_id, ("pending", None))
    return results


def registrations(directory: Directory, *, mock_id: str, reserved: Collection[str],
                  max_peer_cap: int, fetch: Fetch, allow_loopback_http: bool, log,
                  owned: Mapping[str, str] | None = None,
                  prior: Mapping[str, "Registration"] | None = None,
                  wanted_keyid: str | None = None,
                  wait_s: float = JWKS_TIMEOUT_S) -> tuple[list[Registration], bool]:
    """`(registrations, complete)`. The first is the complete desired state, in index
    order: every operator the index names a `test_endpoint` for, less the rows `log`-ed
    and skipped -- withdrawn, this mock's own id, a `reserved` (bootstrap-file) id, no
    `test_endpoint`, a policy-refused endpoint, an unusable JWKS, or a key already
    claimed -- plus a row `prior` registered under the SAME `test_endpoint` whose JWKS
    this pass did not read. JWKS reads run concurrently (`_read_all`), bounded by
    `wanted_keyid`/`wait_s`. `complete` is False when any eligible row's JWKS was unread
    or still pending: only a complete pass can say a key is published nowhere. Pure
    apart from `fetch`.
    """
    owned = owned or {}
    prior = prior or {}
    eligible: list[tuple[str, str]] = []
    row_of: dict[str, object] = {}
    for op in directory.operators:
        if op.status == "withdrawn":
            log("INFO", "operator_skipped", operator_id=op.operator_id, reason="withdrawn")
            continue
        if op.operator_id == mock_id:
            log("INFO", "operator_skipped", operator_id=op.operator_id, reason="is_mock_id")
            continue
        if op.operator_id in reserved:
            log("INFO", "operator_skipped", operator_id=op.operator_id,
               reason="reserved_by_bootstrap")
            continue
        test_endpoint = dict(op.informational).get("test_endpoint")
        if not test_endpoint:
            log("INFO", "operator_skipped", operator_id=op.operator_id,
               reason="no_test_endpoint")
            continue
        eligible.append((op.operator_id, test_endpoint))
        row_of[op.operator_id] = op

    read = _read_all(eligible, fetch, allow_loopback_http=allow_loopback_http,
                     wanted_keyid=wanted_keyid, wait_s=wait_s)

    out: list[Registration] = []
    # A key has one owner, and the bootstrap file's come first: a row whose JWKS repeats
    # one would otherwise take `key_owner` for it, and every request that key signs would
    # resolve to the wrong operator — wrong pair, wrong canary, wrong cap.
    claimed: dict[str, str] = dict(owned)
    for op_id, test_endpoint in eligible:
        kind, keys = read[op_id]
        if kind == "refused":
            log("WARNING", "operator_skipped", operator_id=op_id, reason="endpoint_refused")
            continue
        if kind == "read" and not keys:
            log("WARNING", "operator_skipped", operator_id=op_id, reason="jwks_unusable")
            continue

        kept_log: tuple[str, str] | None = None
        if kind != "read":
            prior_reg = prior.get(op_id)
            if prior_reg is None or prior_reg.joiner.test_endpoint != test_endpoint:
                severity, reason = (("WARNING", "jwks_unavailable") if kind == "unread"
                                    else ("INFO", "not_waited_for"))
                log(severity, "operator_skipped", operator_id=op_id, reason=reason)
                continue
            keys = prior_reg.keys
            kept_log = (("WARNING", "jwks_unavailable") if kind == "unread"
                       else ("INFO", "not_waited_for"))

        # Checked only now: a kept row claims at its OWN position in index order, so an
        # earlier row wins over it exactly as a freshly read one would.
        if set(keys) & set(claimed):
            log("WARNING", "operator_skipped", operator_id=op_id, reason="key_claimed")
            continue
        if kept_log is not None:
            log(kept_log[0], "operator_kept", operator_id=op_id, reason=kept_log[1])
        claimed.update(dict.fromkeys(keys, op_id))
        op = row_of[op_id]
        terms = {"rate_limit_rpm": op.rate_limit_rpm, "client_timeout_s": op.client_timeout_s}
        joiner = mock_client.Joiner(
            operator_id=op_id, test_endpoint=test_endpoint,
            test_authority=mock_client.default_test_authority(test_endpoint), **terms)
        out.append(Registration(operator_id=op_id, cap=min(op.cap, max_peer_cap),
                                keys=keys, joiner=joiner, **terms))
    return out, all(kind not in ("unread", "pending") for kind, _keys in read.values())


def print_json_line(severity: str, event: str, **fields) -> None:
    print(json.dumps({"severity": severity, "message": event, **fields}, sort_keys=True),
         flush=True)


#: GitHub's `github-authentication-token-expiration` header comes in either shape.
_EXPIRY_FORMATS = ("%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%d %H:%M:%S %z")


def parse_token_expiry(value: str | None) -> int | None:
    """`value` as epoch seconds (UTC), or `None` for anything that is not one of
    GitHub's two header shapes. Never raises."""
    if not value:
        return None
    for fmt in _EXPIRY_FORMATS:
        try:
            parsed = datetime.strptime(value, fmt)
        except (ValueError, TypeError):
            continue
        return int(parsed.replace(tzinfo=parsed.tzinfo or timezone.utc).timestamp())
    return None


class IndexRegistry:
    """Refreshes `joiners`, `peer.pinned`, `peer.key_owner` and
    `peer.party.peer_caps` from the participant index, leaving whatever the
    bootstrap file registered untouched. `index_url` falsy means inert: no fetch,
    ever. One refresh runs at a time; a concurrent caller waits up to
    `INDEX_TIMEOUT_S + JWKS_TIMEOUT_S + 2` s and then does not start a second.
    """

    def __init__(self, peer, lock, joiners: dict[str, mock_client.Joiner], *,
                index_url: str | None, token: str | None, fetch: Fetch = requests_fetch,
                max_peer_cap: int = mock_client.MAX_PEER_CAP, allow_loopback_http: bool = False,
                clock=None, log=print_json_line) -> None:
        self._peer = peer
        self._lock = lock
        self._joiners = joiners
        self.index_url = index_url
        self._token = token
        self._fetch = fetch
        self._max_peer_cap = max_peer_cap
        self._allow_loopback_http = allow_loopback_http
        self._clock = clock if clock is not None else (lambda: int(time.time()))
        self._log = log
        self._refresh_lock = threading.Lock()
        #: What the bootstrap file registered, before any refresh: the file wins. Read off
        #: the peer and not off `joiners`, which only holds entries WITH a test endpoint.
        self._bootstrap_ids = frozenset(peer.key_owner.values())
        self._owned: dict[str, str] = dict(peer.key_owner)
        #: What THIS class added on the last successful refresh, so the next one
        #: knows what it may remove without touching the bootstrap file's own.
        self._added_ids: frozenset[str] = frozenset()
        self._added_keyids: frozenset[str] = frozenset()
        #: What the last SUCCESSFUL pass returned; passed back in as `prior` so a row
        #: not read this time keeps its registration instead of losing it.
        self._registered: dict[str, Registration] = {}
        #: Keyed by trigger reason, never shared: a page view's "stale" attempt must not
        #: spend the "unknown_keyid" throttle, or the signed request that follows it
        #: finds a refresh "not due" and reads KEY_UNKNOWN for a full period.
        self._last_attempt: dict[str, int] = {}
        self.refreshed_at: int | None = None
        self.failed_at: int | None = None
        #: The negative cache: keyid -> when a complete pass last failed to find it.
        self._unknown: dict[str, int] = {}
        self._unknown_logged: set[str] = set()
        self._smallest_timeout: int | None = None
        #: Set only from the INDEX response's own headers (`_refresh`), never a JWKS
        #: response's -- the credential this class holds is the index token.
        self.token_expires_at: int | None = None

    @property
    def last_read_failed(self) -> bool:
        """`True` iff the latest attempt did not end in the latest success. Read by
        both `serve_mock.render_page` and `status_document`, so the two cannot
        disagree about what a failure is."""
        return self.failed_at is not None and (
            self.refreshed_at is None or self.failed_at > self.refreshed_at)

    def refresh_if_due(self, *, reason: str, keyid: str | None = None) -> bool:
        """Refresh when overdue for `reason` (`"stale"` or `"unknown_keyid"`, each on
        its own throttle: see `_due`). Returns whether this call ran the refresh. A
        failed attempt still counts, so a broken token is retried on a schedule, not
        on every request that finds it broken.
        """
        if not self.index_url:
            return False
        if reason == "unknown_keyid" and self._remembered(keyid):
            return False
        if not self._due(reason):
            return False
        if not self._refresh_lock.acquire(timeout=INDEX_TIMEOUT_S + JWKS_TIMEOUT_S + 2):
            return False
        try:
            if not self._due(reason):
                return False           # the caller we waited on just did this
            wanted_keyid = keyid if reason == "unknown_keyid" else None
            wait_s = JWKS_TIMEOUT_S if reason == "unknown_keyid" else JWKS_QUIET_WAIT_S
            self._refresh(reason, wanted_keyid=wanted_keyid, wait_s=wait_s)
            return True
        finally:
            self._refresh_lock.release()

    def _remembered(self, keyid: str | None) -> bool:
        """Whether a complete pass missed `keyid` within the hour. Said once per miss, by
        digest: the keyid of an unregistered deployment is not this log's to publish."""
        missed_at = self._unknown.get(keyid)
        if missed_at is None or self._clock() - missed_at >= UNKNOWN_KEYID_REMEMBER_S:
            return False
        if keyid not in self._unknown_logged:
            self._unknown_logged.add(keyid)
            self._log("INFO", "unknown_key_ignored", keyid_digest=mock_client.keyid_digest(keyid),
                      hint="no index row's test deployment publishes this key; "
                           "a production deployment?")
        return True

    def _remember(self, keyid: str | None, complete: bool, now: int) -> None:
        """After a successful pass: forget what is now known or older than the hour, and
        remember `keyid` only if the pass read every eligible JWKS -- a pass that left one
        unread or pending proves nothing, so "ask again after a minute" still holds."""
        self._unknown = {k: t for k, t in self._unknown.items()
                         if k not in self._peer.key_owner and now - t < UNKNOWN_KEYID_REMEMBER_S}
        if keyid is not None and complete and keyid not in self._peer.key_owner:
            self._unknown[keyid] = now
            self._unknown_logged.discard(keyid)
        self._unknown_logged &= set(self._unknown)

    def unknown_keys_seen(self) -> int:
        """Keys a complete pass failed to find within the hour, for the status route."""
        now = self._clock()
        return sum(1 for t in self._unknown.values() if now - t < UNKNOWN_KEYID_REMEMBER_S)

    def smallest_client_timeout_s(self) -> int | None:
        """The smallest `client_timeout_s` of any live row at the last good read: the
        soonest a production initiator gives up on a joiner's round 1."""
        return self._smallest_timeout

    def _due(self, reason: str) -> bool:
        """`"unknown_keyid"` only ever checks its own last attempt. `"stale"` checks
        the LATER of its own last attempt and the last successful refresh of either
        reason, so a page view can never make the registry look staler than a request
        that just rebuilt it from scratch."""
        last = self._last_attempt.get(reason)
        if reason == "unknown_keyid":
            return last is None or self._clock() - last >= UNKNOWN_KEY_EVERY_S
        floor = [v for v in (last, self.refreshed_at) if v is not None]
        return not floor or self._clock() - max(floor) >= STALE_AFTER_S

    def _refresh(self, reason: str, *, wanted_keyid: str | None, wait_s: float) -> None:
        now = self._clock()
        self._last_attempt[reason] = now
        skipped = 0
        kept = 0

        def counting_log(severity: str, event: str, **fields) -> None:
            nonlocal skipped, kept
            if event == "operator_skipped":
                skipped += 1
            elif event == "operator_kept":
                kept += 1
            self._log(severity, event, **fields)

        fail_reason, regs, complete, smallest = None, [], False, None
        try:
            headers = {"Accept": "application/vnd.github.raw+json, application/json"}
            if self._token:
                headers["Authorization"] = f"Bearer {self._token}"
            status, body, resp_headers = self._fetch(self.index_url, headers, INDEX_TIMEOUT_S,
                                                     INDEX_MAX_BYTES)
            if status != 200:
                fail_reason = f"status_{status}"
            else:
                # Only THIS response's headers: a JWKS fetch inside `registrations`
                # below answers for a different credential, or none at all.
                raw_expiry = resp_headers.get("github-authentication-token-expiration")
                self.token_expires_at = parse_token_expiry(raw_expiry)
                if raw_expiry is not None and self.token_expires_at is None:
                    self._log("WARNING", "index_token_expiry_unparsed")
                directory = Directory.from_json(body.decode("utf-8"))
                smallest = min((op.client_timeout_s for op in directory.operators
                                if op.is_live), default=None)
                regs, complete = registrations(
                    directory, mock_id=self._peer.party.operator_id,
                    reserved=self._bootstrap_ids, owned=self._owned,
                    max_peer_cap=self._max_peer_cap,
                    fetch=self._fetch, allow_loopback_http=self._allow_loopback_http,
                    log=counting_log, prior=self._registered,
                    wanted_keyid=wanted_keyid, wait_s=wait_s)
        except Exception as exc:                                     # noqa: BLE001
            fail_reason = type(exc).__name__

        if fail_reason is not None:
            self.failed_at = now
            self._log("ERROR", "index_refresh_failed", reason=fail_reason)
            return
        self._apply(regs)
        self._registered = {r.operator_id: r for r in regs}
        self._smallest_timeout = smallest
        self._remember(wanted_keyid, complete, now)
        self.refreshed_at, self.failed_at = now, None
        self._log("INFO", "index_refreshed", registered=len(regs), skipped=skipped, kept=kept)

    def _apply(self, regs: list[Registration]) -> None:
        new_ids = {r.operator_id for r in regs}
        new_keyids = {kid for r in regs for kid in r.keys}
        with self._lock:
            for stale in self._added_ids - new_ids:
                self._joiners.pop(stale, None)
                self._peer.party.peer_caps.pop(stale, None)
            for stale_kid in self._added_keyids - new_keyids:
                self._peer.pinned.pop(stale_kid, None)
                self._peer.key_owner.pop(stale_kid, None)
            for r in regs:
                self._joiners[r.operator_id] = r.joiner
                self._peer.party.peer_caps[r.operator_id] = r.cap
                for kid, key in r.keys.items():
                    self._peer.pinned[kid] = key
                    self._peer.key_owner[kid] = r.operator_id
        self._added_ids, self._added_keyids = frozenset(new_ids), frozenset(new_keyids)
