"""A reference mock for tests: registered, and served on a real socket when the socket is
the property. One copy, for every test here that needs one.
"""
from __future__ import annotations

import contextlib
import json
import socket
import threading
import time
import urllib.error
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from psi_discovery import pairs, signing
from psi_discovery.params import SharedParameters
from psi_discovery.party import Party

from testkit import mock_gate1
from testkit.hosted import mock_client
from testkit.hosted.serve_mock import build_peer, load_peers, make_server, registry_from


def pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def public_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def peers_file(tmp_path, entries) -> str:
    path = tmp_path / "peers.json"
    path.write_text(json.dumps(entries))
    return str(path)


@contextlib.contextmanager
def serving(peer, *, host: str = "127.0.0.1", registry=None, transport=None, lock=None,
           index=None, fetch=None, smallest_client_timeout_s=None):
    """Bind `peer` on a real socket and serve it on a daemon thread, yielding the
    port. The one place a live peer's `authority` is assigned: the port is only
    known after the bind, so reserving one ahead of it would race whatever else
    might claim it in between.

    `poll_interval=0.02` rather than `serve_forever`'s 0.5 s default: `shutdown()`
    blocks until the next poll, so the default taxes every socket test here for a
    connection it holds open for milliseconds -- measured at 24 tests x 0.52 s,
    about 12 s added to a 9 s suite that also runs inside the image build.
    """
    server = make_server(peer, port=0, host=host, registry=registry, transport=transport,
                        allow_loopback_http=True, lock=lock, index=index, fetch=fetch,
                        smallest_client_timeout_s=smallest_client_timeout_s)
    port = server.server_address[1]
    peer.authority = f"127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever,
                              kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()


def _peer_and_registry(tmp_path, *, joiners, rate_limit=None, clock=None, caps=None,
                       authority="mock.test:443", endpoints=None, cap: int = 6):
    """The `MockPeer` `registered()` and `running()` both build, plus the
    `request-exchange` registry an `endpoints` map (operator id -> URL) asks for.
    `cap` is the MOCK's own published cap; 7 gives it one filler craft, so a test that
    does not care about size stays on today's small mock instead of `DEFAULT_CAP`'s."""
    environ = {"MOCK_AUTHORITY": authority,
              "MOCK_SIGNING_KEY_PEM": pem(ec.generate_private_key(ec.SECP256R1())),
              "MOCK_ALLOW_LOOPBACK_HTTP": "1", "MOCK_CAP": str(cap)}
    if joiners:
        environ["MOCK_PEERS_FILE"] = peers_file(tmp_path, [
            {"operator_id": operator_id, "public_key_pem": public_pem(key),
             "cap": (caps or {}).get(operator_id, 400),
             **({"test_endpoint": endpoints[operator_id]}
                if endpoints and operator_id in endpoints else {})}
            for operator_id, key in joiners.items()])
    if rate_limit is not None:
        environ["MOCK_RATE_LIMIT_RPM"] = str(rate_limit)
    peer = build_peer(environ, clock=clock)
    registry = registry_from(load_peers(environ)) if endpoints else None
    return peer, registry


def registered(tmp_path, *, transport=None, **kwargs):
    """`(peer, interface)`: a mock with `joiners` registered and nothing listening.
    `endpoints` (operator id -> `test_endpoint` URL) registers one for
    `request-exchange` too; `allow_loopback_http` is always on here."""
    peer, registry = _peer_and_registry(tmp_path, **kwargs)
    interface = mock_client.TestInterface(peer, threading.RLock(), registry=registry,
                                          transport=transport, allow_loopback_http=True)
    return peer, interface


@contextlib.contextmanager
def running(tmp_path, *, transport=None, lock=None, index=None, **kwargs):
    """`registered`, on a real socket. Yields `(peer, port)`."""
    peer, registry = _peer_and_registry(tmp_path, **kwargs)
    with serving(peer, registry=registry, transport=transport, lock=lock, index=index) as port:
        yield peer, port


def run_exchange(port: int, authority: str, operator_id: str, key, peer_cap: int,
                 mock_craft, *, now: int | None = None,
                 interval_s: int | None = None) -> tuple[Party, int, dict]:
    """A real two-round exchange over the socket, `operator_id` initiating against
    the mock served at `port`. Returns the joiner's own `Party` (so its records are
    inspectable), the cycle used, and round 3's own request body (so a caller can
    check what the wire actually carried, which is not what a plaintext element
    looks like). Built on `mock_gate1.PemSigner` / `mock_gate1.call` rather than a
    second HTTP client, so these tests exercise the published client too.
    """
    now = int(time.time()) if now is None else now
    interval_s = pairs.DEFAULT_INTERVAL_S if interval_s is None else interval_s
    joiner = Party(operator_id, params=SharedParameters(), cap=400,
                   peer_caps={"refmock": peer_cap})
    joiner.craft = list(mock_craft)
    cycle = pairs.cycle_of(now, interval_s)
    if pairs.designated_initiator(operator_id, "refmock", cycle) != operator_id:
        cycle -= 1          # the preceding cycle is inside the window and flips parity

    signer = mock_gate1.PemSigner(key)
    mock_url = f"http://127.0.0.1:{port}"

    r1 = joiner.initiate("refmock", cycle, now)
    raw1 = mock_gate1.call(signer, mock_url=mock_url, mock_authority=authority,
                          path="/hatm/v1/psi/initiate",
                          body=json.dumps(r1, separators=(",", ":"), sort_keys=True).encode(),
                          now=now, allow_loopback_http=True)
    assert raw1.status == 200, raw1.body

    r3, _matches = joiner.complete("refmock", json.loads(raw1.body), now)
    raw2 = mock_gate1.call(signer, mock_url=mock_url, mock_authority=authority,
                          path="/hatm/v1/psi/complete",
                          body=json.dumps(r3, separators=(",", ":"), sort_keys=True).encode(),
                          now=now, allow_loopback_http=True)
    assert raw2.status == 200, raw2.body
    joiner.conclude(json.loads(raw2.body), now)
    return joiner, cycle, r3


def unsigned(port: int, method: str, path: str, body: bytes = b"") -> tuple[int, dict, bytes]:
    """A request carrying no RFC 9421 signature at all, for the routes that must
    refuse it on sight. Returns rather than raises on a 4xx -- the refusal is the
    thing under test here, not a reason to abort it.
    """
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method,
        data=body if method != "GET" else None)
    try:
        with urllib.request.urlopen(request) as response:
            return (response.status, {k.lower(): v for k, v in response.headers.items()},
                   response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def signed_headers(key, *, method: str, path: str, body: bytes, authority: str,
                   now: int) -> dict[str, str]:
    """RFC 9421 headers for a direct `TestInterface.handle` call, which has no live
    connection to generate them the way a socket test does."""
    message = signing.Message(method, authority, path, body)
    si, sig = signing.sign(message, key, created=now,
                           keyid=signing.jwk_thumbprint(key.public_key()))
    return {"signature-input": si, "signature": sig,
            "content-digest": signing.content_digest(body)}


def raw(port: int, request: bytes) -> tuple[bytes, bytes]:
    """`(head, body)` of the answer to a request written by hand, for what `http.client`
    refuses to send. Reads until the server closes — so it also proves the server did."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(request)
        chunks = []
        while chunk := sock.recv(65536):
            chunks.append(chunk)
    head, _, body = b"".join(chunks).partition(b"\r\n\r\n")
    return head, body
