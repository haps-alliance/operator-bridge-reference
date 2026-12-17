"""The fake joiner: the reference `MockPeer` registered with the mock, with one switch per
thing the mock's conformance run checks.

A check that cannot fail is found by a switch whose row still passes: each switch breaks
exactly one thing, and every other row must stay green (`tests/hosted/test_mock_conformance.py`).
One fake clock for both sides; the mock reaches the joiner through `transport` and
`fetch`, the joiner the mock through `send` -- in process, or over the mock's socket once
`mock_port` is set.

    PYTHONPATH=. python tests/hosted/fake_joiner.py --port 9444 --key-file joiner.pem --mock-public-pem mock.pub.pem

serves it, switches off, for a local rehearsal against `testkit/hosted/serve_mock.py`.
"""
from __future__ import annotations

import json
import pathlib
import re
import threading
import time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes                         # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec                  # noqa: E402
from psi_discovery import canary, errors, pairs, signing                    # noqa: E402
from psi_discovery.mock import MockPeer                                     # noqa: E402
from psi_discovery.params import SharedParameters                           # noqa: E402
from psi_discovery.party import DEFAULT_CAP, REQUIRED_FIELDS, Party         # noqa: E402
from psi_discovery.vectors import SUITE_ID                                  # noqa: E402
from psi_discovery.wire import from_rfc3339, to_rfc3339                     # noqa: E402

from test_mock_exchange import FakeClock, RecordingSleep                  # noqa: E402
from testkit import mock_gate1                                            # noqa: E402
from testkit.hosted import gate1_cases, mock_client, serve_mock           # noqa: E402

NOW = 1_735_689_600            # an even cycle: "joiner" sorts first, so it initiates this one
MOCK_AUTHORITY = "127.0.0.1:9443"
CLIENT_TIMEOUT_S = 20          # the smallest live `client_timeout_s` the world publishes

#: The joiner's published limit: the mock paces the responder run by it, and the burst
#: exceeds it once.
RPM = 4
#: The two mock identities, as fixed scalars, so that a separate process serving a
#: responder under test and this one derive the same keys unasked.
MOCK_KEY_SCALARS = {"refmock": 0x5EC7E5C0FFEE0000000000000000000000000000000000000000000000000001,
                    "refmock-small": 0x5EC7E5C0FFEE0000000000000000000000000000000000000000000000000002}
#: Past this a body meets `proxy_413_on_large_body`'s proxy: only the over-cap rows' do.
PROXY_LIMIT = 16_384

HEALTH_SWITCHES = (
    "health_unreachable", "health_requires_auth", "health_wrong_content_type",
    "health_drop_field", "health_wrong_type", "health_wrong_digest", "health_wrong_suite",
    "health_omits_our_wire_version", "health_skewed_clock_31s", "health_skewed_clock_61s",
    "health_build_id_changes", "health_not_ready", "health_cache_public",
    "health_empty_peers", "jwks_private_member", "jwks_wrong_kid", "jwks_long_cache",
    "slow_round1", "report_lies", "report_after_attestation")
#: What the responder gets wrong around a right answer: each breaks a column of the run.
COLUMN_SWITCHES = ("no_retry_after", "message_restates_code", "unsigned_errors",
                   "response_profile_short", "retryable_from_status", "flat_error_body",
                   "high_s_signatures")
#: What the responder refuses, or accepts, wrongly: each breaks rows of the run.
ROW_SWITCHES = ("strict_top_level_fields", "rerenders_params", "refuses_rfc3339_offset",
                "derives_canary_from_own_clock", "deletes_expired_sessions", "not_idempotent",
                "fingerprints_the_count", "cross_check_refuses", "no_rate_limit",
                "proxy_413_on_large_body")
SWITCHES = HEALTH_SWITCHES + COLUMN_SWITCHES + ROW_SWITCHES
#: switch -> (field, value): one `/health` field set to what breaks one row and no other.
_FIELDS = {"health_wrong_type": ("wire_version", 1),
           "health_wrong_digest": ("params_digest", "0" * 16),
           "health_wrong_suite": ("vector_suite_passed", "hatm-v1-vectors-0.0"),
           "health_omits_our_wire_version": ("supported_wire_versions", ["9.9"]),
           "health_not_ready": ("status", "not_ready"),
           "health_empty_peers": ("peers", {})}
_SKEWS = {"health_skewed_clock_31s": 31, "health_skewed_clock_61s": 61}


def _json(document: object) -> bytes:
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode()


def joiner_peer(key, clock, *, operator_id: str, mock_id: str, mock_key, mock_cap: int) -> MockPeer:
    """A reference peer that has pinned the mock, publishing a build id and the reference's
    suite id as a released build would."""
    peer = MockPeer(party=Party(operator_id, params=SharedParameters(), cap=400,
                                peer_caps={mock_id: mock_cap}),
                    signing_key=key, authority="", clock=clock)
    peer.party.build_id, peer.party.vector_suite_passed = "fake-joiner-1", SUITE_ID
    mock_keyid = signing.jwk_thumbprint(mock_key)
    peer.pinned[mock_keyid], peer.key_owner[mock_keyid] = mock_key, mock_id
    return peer


def pin(peer: MockPeer, key, operator_id: str, cap: int) -> None:
    """`peer` registers `operator_id`: its key, whose owner it is, and its published cap."""
    keyid = signing.jwk_thumbprint(key)
    peer.pinned[keyid], peer.key_owner[keyid] = key, operator_id
    peer.party.peer_caps[operator_id] = cap


class FakeJoiner:
    def __init__(self, clock, mock: MockPeer, registry: dict, *, operator_id: str = "joiner",
                 port: int = 9444, answer: dict | None = None, **switches) -> None:
        unknown = set(switches) - set(SWITCHES)
        if unknown:
            raise TypeError(f"no such switch: {sorted(unknown)}")
        self.on = {name for name, value in switches.items() if value}
        #: case name -> `(status, body, headers)`: the one generic override, answered while
        #: the mock's responder run has that row on the wire; `headers` None signs it.
        self.answer = dict(answer or {})
        self.clock, self.mock, self.registry = clock, mock, registry
        self.operator_id, self.mock_id = operator_id, mock.party.operator_id
        key = signing.generate_key()
        self.key = key
        self.peer = joiner_peer(key, clock, operator_id=operator_id, mock_id=self.mock_id,
                                mock_key=mock.signing_key.public_key(), mock_cap=mock.party.cap)
        self.peer.authority = f"127.0.0.1:{port}"
        self.peer.party.craft = list(mock.party.craft)            # a planted overlap
        self.peer.rate_limit_per_minute = None if "no_rate_limit" in self.on else RPM
        small = getattr(mock, "small", None)
        if small is not None:                                      # both identities registered
            pin(self.peer, small.signing_key.public_key(), small.party.operator_id, small.party.cap)
        if "derives_canary_from_own_clock" in self.on:
            party = self.peer.party
            party.canary_for = lambda peer, _cycle: canary.canary_string(
                pairs.pair_id(operator_id, peer), pairs.cycle_of(clock()))
        pin(mock, key.public_key(), operator_id, self.peer.party.cap)
        registry[operator_id] = mock_client.Joiner(operator_id, f"http://127.0.0.1:{port}/hatm/v1/",
                                                   f"127.0.0.1:{port}", rate_limit_rpm=RPM)
        self.pair = pairs.pair_id(self.mock_id, operator_id)
        self.answers: list[dict] = []                               # every responder answer
        self._first_count: dict[str, int] = {}
        self.signer = mock_gate1.PemSigner(key)
        self.sleep = RecordingSleep(clock)
        self.interface: mock_client.TestInterface | None = None    # the mock's, in process
        self.mock_port: int | None = None                           # or the mock's socket
        self._elapsed, self._health_reads = 0.0, 0

    # -- the mock reaching the joiner --------------------------------------------------

    def timer(self) -> float:
        return self._elapsed

    def transport(self, method, url, body, headers, timeout_s):
        """`slow_round1`: round 1 takes longer, on the mock's own timer, than the smallest
        live `client_timeout_s`. The P switches: what the responder answers, row by row."""
        slow = "slow_round1" in self.on and url.endswith("psi/initiate")
        self._elapsed += 1.25 * CLIENT_TIMEOUT_S if slow else 0.1
        path, case = urlsplit(url).path, self.current_case()
        if case in self.answer:
            status, out, sent = self.answer[case]
            return status, sent if sent is not None else self._signed(path, status, out), out
        if "proxy_413_on_large_body" in self.on and len(body) > PROXY_LIMIT:
            return 413, {"content-type": "text/html"}, b"<html>413 Request Entity Too Large</html>"
        refusal = self._refusal(path, headers, body)
        if refusal is not None:
            out = json.dumps(errors.envelope(refusal, "refused by a switch")).encode()
            return errors.BY_NAME[refusal].status, self._signed(path, errors.BY_NAME[refusal].status, out), out
        if "deletes_expired_sessions" in self.on:
            for sid in [s for s, v in self.peer.party.sessions.items() if self.clock() >= v.expires_at()]:
                del self.peer.party.sessions[sid]
        status, sent, out = self.peer.handle(method, path, headers, body)
        if status == 200 and path.endswith("psi/complete"):
            request = json.loads(body)
            session = self.peer.party.sessions[request["session_id"]]
            self._first_count.setdefault(session.session_id, request["intersections_found"])
            if "cross_check_refuses" in self.on and session.status == "failed":
                out = json.dumps(errors.envelope("SESSION_STATE_INVALID", "counts disagree")).encode()
                return 409, self._signed(path, 409, out), out
        return self._shaped(path, status, sent, out)

    def current_case(self) -> str | None:
        """The row the mock's responder run has on the wire, in process."""
        run = self.interface.runs.get(self.pair) if self.interface is not None else None
        return run.current_case if run is not None else None

    def _refusal(self, path: str, headers, body: bytes) -> str | None:
        """A joiner that refuses what the protocol has it accept."""
        try:
            request = json.loads(body)
        except ValueError:
            return None
        lower = {k.lower(): v for k, v in headers.items()}
        params = re.findall(r";([a-z]+)=", lower.get("signature-input", ""))
        if "rerenders_params" in self.on and params and params != ["created", "keyid", "alg"]:
            return "SIGNATURE_INVALID"
        if not isinstance(request, dict):
            return None
        if ("strict_top_level_fields" in self.on and path.endswith("psi/initiate")
                and set(request) - {name for name, _t in REQUIRED_FIELDS["initiate"]}):
            return "MALFORMED_REQUEST"
        if ("refuses_rfc3339_offset" in self.on
                and not str(request.get("timestamp", "Z")).endswith("Z")):
            return "MALFORMED_REQUEST"
        session = self.peer.party.sessions.get(request.get("session_id"))
        if session is not None and session.status == "complete" and path.endswith("psi/complete"):
            if "not_idempotent" in self.on or ("fingerprints_the_count" in self.on and request.get(
                    "intersections_found") != self._first_count.get(session.session_id)):
                return "SESSION_STATE_INVALID"
        return None

    def _shaped(self, path: str, status: int, sent: dict, out: bytes):
        """The column switches: what a responder gets wrong around a right answer."""
        lower = {k.lower(): v for k, v in sent.items()}
        error = json.loads(out).get("error") if status != 200 else None
        if error is not None and self.on & {"message_restates_code", "retryable_from_status",
                                            "flat_error_body"}:
            if "message_restates_code" in self.on:
                error["message"] = error["code"]
            if "retryable_from_status" in self.on:
                error["retryable"] = status >= 404
            out = json.dumps(error if "flat_error_body" in self.on else {"error": error}).encode()
            lower = {**lower, **self._signed(path, status, out)}
        if status == 429 and "no_retry_after" in self.on:
            lower.pop("retry-after", None)
        if status != 200 and "unsigned_errors" in self.on:
            lower = {k: v for k, v in lower.items() if k not in ("signature", "signature-input")}
        if "response_profile_short" in self.on and "signature" in lower:
            lower = {**lower, **self._signed(path, status, out, short=True)}
        if "high_s_signatures" in self.on and "signature" in lower:
            raw = gate1_cases.raw_signature(lower["signature"])
            high = signing.P256_ORDER - int.from_bytes(raw[32:], "big")
            lower["signature"] = signing.signature_header(raw[:32] + high.to_bytes(32, "big"))
        return status, lower, out

    def _signed(self, path: str, status: int, out: bytes, *, short: bool = False) -> dict:
        """Response headers as this joiner signs; `short` covers one component fewer."""
        message = signing.Message("POST", self.peer.authority, path, out, status=status)
        if not short:
            si, sig = signing.sign(message, self.key, created=self.clock(), keyid=self.peer.keyid)
        else:
            covered = signing.RESPONSE_COMPONENTS[:-1]
            inner = " ".join(f'"{c.removesuffix(";req")}";req' if c.endswith(";req") else f'"{c}"'
                             for c in covered)
            si = f'{signing.LABEL}=({inner});created={self.clock()};keyid="{self.peer.keyid}";alg="{signing.ALG}"'
            lines = [f'{name}: {message.component_value(c)}' for c, name in zip(covered, inner.split(" "))]
            base = "\n".join([*lines, f'"@signature-params": {si[len(signing.LABEL) + 1:]}'])
            sig = signing.signature_header(signing.der_to_raw(
                self.key.sign(base.encode(), ec.ECDSA(hashes.SHA256()))))
        return {"content-type": "application/json", "signature-input": si, "signature": sig,
                "content-digest": signing.content_digest(out)}

    def fetch(self, url, headers, timeout_s, max_bytes):
        """`/health` and the JWKS as the mock reads them."""
        if "health_unreachable" in self.on:
            raise ConnectionError("switched off")
        if url.endswith("/.well-known/hatm-jwks.json"):
            entry = dict(self.peer.jwks()["keys"][0])
            if "jwks_private_member" in self.on:
                entry["d"] = "a-private-member-and-not-a-real-scalar"
            if "jwks_wrong_kid" in self.on:
                entry["kid"] = "not-its-thumbprint"
            cache = ({"cache-control": "public, max-age=86400"}
                     if "jwks_long_cache" in self.on else {})
            return 200, _json({"keys": [entry]}), {"content-type": "application/json", **cache}
        if "health_requires_auth" in self.on:
            refusal = errors.ProtocolError("SIGNATURE_INVALID", "credentials required").envelope()
            return 401, _json(refusal), {"content-type": "application/json"}
        self._health_reads += 1
        document = json.loads(self.peer.handle("GET", "/hatm/v1/health", {}, b"")[2])
        document.update(_FIELDS[switch] for switch in self.on & set(_FIELDS))
        for switch in self.on & set(_SKEWS):
            document["server_time"] = to_rfc3339(self.clock() + _SKEWS[switch])
        if "health_drop_field" in self.on:
            del document["pending_params_change"]
        if "health_build_id_changes" in self.on and self._health_reads > 1:
            document["build_id"] = "fake-joiner-2"
        headers = {"content-type": "text/plain" if "health_wrong_content_type" in self.on
                   else "application/json"}
        if "health_cache_public" in self.on:
            headers["cache-control"] = "public, max-age=300"
        return 200, _json(document), headers

    # -- the joiner reaching the mock --------------------------------------------------

    def send(self, path: str, body: bytes = b"") -> tuple[int, dict, bytes]:
        """One signed POST to the mock."""
        if self.mock_port is not None:
            raw = mock_gate1.call(self.signer, mock_url=f"http://127.0.0.1:{self.mock_port}",
                                  mock_authority=self.mock.authority, path=path, body=body,
                                  now=self.clock(), allow_loopback_http=True)
            return raw.status, raw.headers, raw.body
        message = signing.Message("POST", self.mock.authority, path, body)
        si, sig = self.signer.sign_message(message, self.clock())
        headers = {"signature-input": si, "signature": sig,
                   "content-digest": signing.content_digest(body)}
        if path.startswith(mock_client.TEST_NAMESPACE):
            answer = self.interface.handle("POST", path, headers, body)
            return answer.status, answer.headers, answer.body
        return self.mock.handle("POST", path, headers, body)

    def initiate(self) -> int:
        """An exchange this joiner initiates, on its own parity; the cycle it used."""
        now, party = self.clock(), self.peer.party
        cycle = pairs.cycle_of(now)
        if pairs.designated_initiator(self.operator_id, self.mock_id, cycle) != self.operator_id:
            cycle -= 1
        status, _h, body = self.send("/hatm/v1/psi/initiate",
                                     _json(party.initiate(self.mock_id, cycle, now)))
        assert status == 200, body
        round3, _matches = party.complete(self.mock_id, json.loads(body), now)
        status, _h, body = self.send("/hatm/v1/psi/complete", _json(round3))
        assert status == 200, body
        party.conclude(json.loads(body), now)
        return cycle

    def request_exchange(self) -> tuple[int, dict, bytes]:
        """The mock initiating to this joiner, at its next cycle's send time."""
        _cycle, send_at, _closes = mock_client.choose_cycle(
            self.clock(), self.mock_id, self.operator_id, pairs.DEFAULT_INTERVAL_S)
        self.clock.now = max(self.clock.now, send_at)
        return self.send(mock_client.REQUEST_EXCHANGE_PATH)

    def report(self, cycle: int) -> dict:
        """This joiner's own record of `cycle`, told to the mock."""
        if "report_after_attestation" in self.on:
            self.send(mock_client.ATTESTATION_PATH)
        record = self.peer.party.records[(self.pair, cycle)]
        sent, received = mock_client.counts_for(record)        # (its own, the mock's)
        status, _h, body = self.send(mock_client.REPORT_PATH, _json({
            "cycle": cycle, "outcome": record.outcome,
            "intersections_found_sent": None if sent is None else sent + ("report_lies" in self.on),
            "intersections_found_received": received, "matched_count": len(record.matched),
            "canary_ok": record.canary_ok}))
        assert status == 200, body
        return json.loads(body)

    def conformance(self, suite: str | dict = "health") -> dict:
        status, _h, body = self.send(mock_client.CONFORMANCE_PATH,
                                     _json(suite if isinstance(suite, dict) else {"suite": suite}))
        assert status == 200, body
        return json.loads(body)

    def run_responder(self, *, report: bool = True, max_calls: int = 400) -> dict:
        """A whole `responder` run on the shared fake clock: each call at the `next_at`
        the last answer gave, each `report_now` cycle reported when asked. Returns the
        `completed` document; every answer is kept in `answers`."""
        request: dict = {"suite": "responder", "accept_alerts": True}
        for _ in range(max_calls):
            answer = self.conformance(request)
            self.answers.append(answer)
            if answer["status"] not in ("started", "in_progress"):
                return answer
            request["run_id"] = answer["run_id"]
            for cycle in answer.get("report_now", []) if report else ():
                self.report(cycle)
            self.clock.now = max(self.clock.now, from_rfc3339(answer["next_at"]))
        raise AssertionError("the run never completed")


def small_identity(mock: MockPeer, *, cap: int = serve_mock.DEFAULT_SMALL_CAP,
                   key=None) -> serve_mock.SmallMockPeer:
    """The mock's second identity as `serve_mock.build_small_peer` makes one: the same
    registrations, its own key, cap, party and limiter, and a control declaration as large
    as its cap admits."""
    party = Party(serve_mock.DEFAULT_SMALL_OPERATOR_ID, params=mock.party.params, cap=cap)
    party.peer_caps, party.craft = mock.party.peer_caps, list(mock.party.craft)
    small = serve_mock.SmallMockPeer(party=party, signing_key=key or signing.generate_key(),
                                     authority=mock.authority, clock=mock.clock,
                                     rate_limit_per_minute=mock.rate_limit_per_minute)
    small.pinned, small.key_owner, small.main = mock.pinned, mock.key_owner, mock
    small.control_craft = list(mock.party.craft) + serve_mock.filler_craft(
        party.params.h3_resolution, serve_mock.filler_count(cap, len(mock.party.craft)))
    mock.small = small
    return small


def world(clock=None, *, lock=None, quota_suites=mock_client.QUOTA_SUITES, small: bool = True,
          answer: dict | None = None, operator_id: str = "joiner", **switches) -> FakeJoiner:
    """A mock in process with its second identity, one fake joiner registered with both,
    one fake clock."""
    clock = clock or FakeClock(NOW)
    mock = MockPeer(party=Party("refmock", params=SharedParameters(), cap=400),
                    signing_key=signing.generate_key(), authority=MOCK_AUTHORITY, clock=clock)
    mock.party.craft = [("830800fffffffff", 20_000.0)]
    second = small_identity(mock) if small else None
    fake = FakeJoiner(clock, mock, {}, answer=answer, operator_id=operator_id, **switches)
    fake.interface = mock_client.TestInterface(
        mock, lock or threading.RLock(), registry=fake.registry, transport=fake.transport,
        fetch=fake.fetch, allow_loopback_http=True, sleep=fake.sleep, timer=fake.timer,
        smallest_client_timeout_s=lambda: CLIENT_TIMEOUT_S, quota_suites=quota_suites,
        small=second)
    return fake



def run(fake: FakeJoiner) -> dict:
    """Both roles, this joiner's report of the cycle it initiated, then the health suite."""
    fake.report(fake.initiate())
    status, _h, body = fake.request_exchange()
    assert status == 200 and json.loads(body)["status"] == "completed", body
    return fake.conformance()


def main(argv: list[str] | None = None) -> int:
    import argparse

    import h3
    from cryptography.hazmat.primitives import serialization

    from testkit.hosted import serve_mock

    parser = argparse.ArgumentParser(description="Serve the fake joiner, switches off.")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--key-file", required=True, help="its own throwaway P-256 PEM")
    parser.add_argument("--mock-public-pem", required=True, help="the mock's key, to pin")
    parser.add_argument("--operator-id", default="joiner")
    parser.add_argument("--mock-cap", type=int, default=DEFAULT_CAP)
    args = parser.parse_args(argv)
    key = serialization.load_pem_private_key(pathlib.Path(args.key_file).read_bytes(), None)
    mock_key = serialization.load_pem_public_key(pathlib.Path(args.mock_public_pem).read_bytes())
    peer = joiner_peer(key, lambda: int(time.time()), operator_id=args.operator_id,
                       mock_id=serve_mock.DEFAULT_OPERATOR_ID, mock_key=mock_key,
                       mock_cap=args.mock_cap)
    peer.authority = f"127.0.0.1:{args.port}"
    resolution = peer.party.params.h3_resolution            # plant the mock's published craft
    peer.party.craft = [(h3.latlng_to_cell(lat, lon, resolution), height)
                        for lat, lon, height in serve_mock.FLEET_POSITIONS]
    print(json.dumps({"message": "fake joiner", "operator_id": args.operator_id,
                      "keyid": peer.keyid, "port": args.port}), flush=True)
    serve_mock.make_server(peer, port=args.port, host="127.0.0.1").serve_forever()
    return 0


if __name__ == "__main__":                                  # pragma: no cover - entry point
    raise SystemExit(main())
