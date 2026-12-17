# The reference mock

Gate 1 of [`JOINING.md`](https://github.com/haps-alliance/operator-bridge-implementation/blob/main/JOINING.md) asks for an exchange with the reference mock. This
file is what it declares, how an exchange with it runs, and how the evidence of that
exchange is produced and checked. Where the hosted instance is, the key to pin and how you
register are in the implementation repository's [`TESTING_INSTANCE.md`](https://github.com/haps-alliance/operator-bridge-implementation/blob/main/TESTING_INSTANCE.md).

It is the mock peer of the reference implementation (`psi_discovery.mock`, the one you can
run locally), hosted at a stable address so that every joiner is measured against the same
thing. The code that serves it there is [`hosted/`](hosted/)
(`python -m testkit.hosted.serve_mock`), tested in `tests/hosted/`. It is **a test target, not an operator**: its key is a test key and carries no
operational meaning, its fleet is synthetic and fixed, and nothing it holds is persisted.
It is hosted by the authoring operator until the custodian takes it over; the address does
not change when that happens.

## Where it is

In [`TESTING_INSTANCE.md`](https://github.com/haps-alliance/operator-bridge-implementation/blob/main/TESTING_INSTANCE.md), in the implementation repository: the
hosted instance's address, its key thumbprint — **pin it from there**, not from the JWKS —
its settings, and its row in index format for your test deployment's peer table.

## What it declares

Two synthetic craft, over open ocean where nobody flies, so that nothing you plant against
them can be mistaken for a real one:

| Position | Height (WGS84 ellipsoidal) | H3 cell, resolution 3 |
|---|---|---|
| 45.0° S, 90.0° E — southern Indian Ocean | 20,500 m | `83cd1efffffffff` |
| 20.0° S, 140.0° W — south Pacific | 19,500 m | `83a029fffffffff` |

Inject a synthetic craft at one of these into your test deployment (core §13.2) and the
exchange must find the overlap; inject one anywhere else and it must find none. Run both.
The canary proves the machinery and the planted match proves the intersection, and an
empty result is also what this protocol returns when it is broken — so the control is the
half that makes the first half mean something. The fleet cannot be changed over HTTP.

**It also fills its declaration to its published cap**, in both roles, as any peer may:
4,997 synthetic filler craft in the cells around those two points, at heights of 60–69 km,
where nothing flies. They match nothing you can plant at an operating height, so the counts
below are unchanged; what changes is the size of what you receive and must answer — 9,999
elements with the canary in an ordinary cycle, 5,000 in the cycle that starts on the hour,
about half a megabyte on the wire. The cap is sized to the largest cap any operator has
published or proposed, because that is the largest declaration a peer may ever send you
(core `size.CAP_PUBLISHED`), and a responder that has only ever seen five elements has not
been exercised. **Record `cap: 10000` for `refmock` in your test peer table**: with a smaller
number your responder will refuse its declaration `DECLARATION_TOO_LARGE`, correctly. And
make sure your responder has reloaded that table before you ask. One that still holds the
old number in memory refuses a body it is entitled to — ours did, within minutes of the
change — and if it refuses without reading the body, its hosting layer may answer a bare
`502`, which the mock can only record as `FAILED`, `RESPONSE_UNVERIFIED`.

**How many to expect.** Each craft is declared once per hour bucket the cycle's window
touches (core §4.1, `spatial.COVERAGE`: the window is one hour from the cycle's start, over
absolute hours). That is two buckets in eleven cycles of twelve — so one planted craft
matches twice, and both counts read 3 with the canary — and **one bucket in the cycle that
starts exactly on the hour**, where the same craft matches once and both counts read 2. Both
are correct; what must hold in every cycle is that the two counts agree with each other and
with your own record.

## Registering

In [`TESTING_INSTANCE.md`](https://github.com/haps-alliance/operator-bridge-implementation/blob/main/TESTING_INSTANCE.md), "Registering": being in the participant
index with a `test_endpoint` is the registration.

## The exchange

You initiate, as you would with any peer, on a cycle where you are the designated
initiator (core `flow.INITIATOR`: the id that sorts first initiates on even cycles, so an
id that sorts before `refmock` initiates on even cycles and one that sorts after it on
odd). Expect outcome `OK`, the canary verified, the planted overlap found and both
counts agreeing.

That is your initiator role. For your responder role, **ask the mock to initiate**:

```
POST https://hatm-psi-mock.web.app/hatm-mock/v1/request-exchange
```

signed like the attestation request below, with an empty body. The mock never initiates
unprompted, and nothing in the request chooses where it dials: the addressee is your
registered `test_endpoint`, the cycle comes from the clock.

- Before the send time the answer is a signed receipt: `"status": "scheduled"`, the
  `cycle` the mock will name — the next one it is the designated initiator for — its
  `send_at` (the core's call offset, 60–179 s into that cycle, so up to about eight
  minutes away), and `will_sign_as`, the `@authority` and `@path` its request will carry.
  If those are not what your deployment expects, fix the registration before the send.
- Call again at or after `send_at` and the mock runs the whole exchange inside that
  request — allow it 45 s, and give your client more than the 60 s at which the mock's
  address cuts a request — and answers `"status": "completed"` with its record of the
  cycle. **That answer is an attestation**: save it as received; it verifies like any other.
- A `scheduled` answer whose `send_at` has already passed means that request was spent
  reading the index (the mock had restarted, or its copy was an hour old): ask again at
  once. A request never does both.
- The mock waits 20 s for each of your answers, the `client_timeout_s` of its own row.
  **Wake your test deployment first** (a `GET` of its `/health` will do): a responder that
  starts cold and builds its declaration on demand can take most of that.
- `completed` means the cycle is settled, not that it went well: read `outcome`. When the
  mock initiated, a record also carries `attempts`, and on failure a `cause` —
  `PEER_TIMEOUT`, `PEER_UNREACHABLE`, `PEER_REFUSED`, `RESPONSE_UNVERIFIED`,
  `RESPONSE_INVALID` or `ROUND3_UNCONFIRMED` — with `peer_code`, the error code your
  responder returned, when the error table lists it. Nothing else your responder says is kept.
- A round 1 that gets no answer is **not retried**: your deployment may have accepted it,
  and a second session for a cycle it has claimed would be refused for good. The record
  stays `UNKNOWN` and you may ask again, five attempts per cycle at most. If the second
  ask comes back `FAILED`, `PEER_REFUSED`, `SESSION_DUPLICATE_CYCLE`, that is your own
  one-session rule answering: your responder did accept the first request, more slowly
  than the mock waited. The next chance is `next_send_at`.
- A refusal your responder marks retryable (`DECLARATION_UNAVAILABLE`, `RATE_LIMITED`) is
  retried as the core allows, with a fresh session each time.
- `"status": "no_test_endpoint"`: you are registered without one.

`testkit/mock_gate1.py request-exchange --wait --save evidence-responder` makes both calls.

## The conformance run: your `/health` and JWKS

After you have exchanged with the mock in both roles, ask it to check your `/health` and
your JWKS:

```
POST https://hatm-psi-mock.web.app/hatm-mock/v1/conformance
{"suite": "health"}
```

signed exactly as the attestation request below is, with `@path` =
`/hatm-mock/v1/conformance`. The mock reads `<your test_endpoint>health` and
`<scheme>://<host of test_endpoint>/.well-known/hatm-jwks.json` — a plain GET each, the way
any peer would — and checks the first against Appendix D's `Health` schema and the second
against `auth.PINNING` (core §8.1), then the rows below. `api.HEALTH` forbids refusing an
*exchange* on a `/health` value; checking that the document conforms is a different thing,
and it is what this does. The answer is an attestation (the format below, its `health`
section filled): save it as received — `testkit/mock_gate1.py conformance --suite health
--save health`, with the same arguments as `attestation` — and attach it with the rest.

| Row | What passes | If not |
|---|---|---|
| `reachable`, `unauthenticated_json` | a plain GET answers `200 application/json` | fail |
| `schema` | Appendix D's `Health` schema | fail |
| `params_digest` | `31bad0235353d93c` | fail |
| `vector_suite_passed` | `hatm-v1-vectors-1.0-rc.2` (core §13.3, step 2) | fail |
| `wire_versions` | `supported_wire_versions` contains `1.0` | fail |
| `server_time` | within 60 s of the mock's clock — `flow.CLOCK_DISCIPLINE` is ±30 s of UTC, and neither clock is UTC | fail beyond 60 s, warn beyond 30 s |
| `build_id` | non-empty, and the same at the start and the end of the run | fail; a placeholder word such as `unknown` or `dev` warns |
| `ready` | `status: ready` and `declaration_ready: true` | warn |
| `no_store` | not cached publicly for more than a minute | warn |
| `peers_after_exchange` | your pair with the mock — `refmock~<you>` or `<you>~refmock`, as `flow.OPERATOR_ID`'s sort gives it — carries `last_canary_ok: true` and a `last_canary_at` within a minute of the mock's record of your last `OK` exchange (`canary.HEALTH`) | fail; not applicable before an `OK` exchange |
| `jwks_shape`, `jwks_no_private_member` | every key P-256 with `kid` equal to its own thumbprint; no `d` member anywhere | fail |
| `jwks_cache_lifetime` | cached for an hour at most | warn |
| `cold_round1_vs_timeouts` | the mock's measurement of your round 1 (`round1_ms` in your record) against the smallest `client_timeout_s` any live operator publishes | warn |

A row's `got` is a token, or a token and a JSON pointer into your document with pair ids
redacted — never a value out of it: the attestation is signed and committed, and your
`/health` names other operators' pairs. A `fail` is a row to fix before you rely on the
run; what Gate 1 requires is `JOINING.md`'s to say. A row you believe the mock got wrong is a
defect: open an issue with the attestation.

The mock reads your `/health` with a 15 s timeout, once more after 5 s if the first read gave
nothing (a deployment that scales to zero is awake by then), and your JWKS and your `/health`
again with 5 s each: the whole check stays inside the mock's one-request budget.

## The conformance run: your responder

```
POST https://hatm-psi-mock.web.app/hatm-mock/v1/conformance
{"suite": "responder", "accept_alerts": true}
```

signed as the health run is. The mock sends your test responder **55 requests**: the
negative cases of `JOINING.md`, seven more of the same kind, and forty that exercise the
request signing profile, the stage-2 grammar and round 3's rules. Each expects exactly the
code the error table gives; nine must be *accepted*. Every answer, a `200` included, is also
judged on: the §7.5 envelope, `retryable` as the table says, a real `message`, a response
signature over the §8 profile with a low `s`, `Retry-After` on a 429, never a `500`, and an
answer from your responder rather than a proxy in front of it.

- **It leaves two alerting records at your end, on purpose:** `FAILED_INCONSISTENT` (a
  round 3 whose count is one off) and `UNKNOWN` (a session the mock never completes). That
  is why it needs `"accept_alerts": true`. The attestation marks both `injected: true`.
  Tell your operations contact first.
- **It takes about an hour,** paced by your published `rate_limit_rpm`.
  `testkit/mock_gate1.py conformance --suite responder --accept-alerts --wait --save
  responder-run` makes the calls and saves the result. When an answer carries `report_now`,
  report that cycle within five minutes.
- **Before you start:** pause your own scheduled exchanges with the mock, don't call
  `request-exchange` during the run, and size your ingress body limit from the *sender's*
  cap: at least 1,288,192 bytes for `refmock` (`testkit/hosted/mock_client.py`,
  `max_body_bytes`).
- **The second identity.** Four rows come from `refmock-small`, which publishes a cap of 50.
  It sends you 51 elements, which you must refuse `DECLARATION_TOO_LARGE`, and 50, which you
  must accept; and it completes one of `refmock`'s sessions under its own key, which you must
  refuse (`SESSION_STATE_INVALID`, or `MALFORMED_REQUEST` when it names `refmock` as sender).
  A receiver that checks its *own* cap instead of the sender's passes every
  case from a sender whose cap equals its own; a small sender is the only way to catch it.
  Add `refmock-small` as a second peer in your test peer table and pin its thumbprint, both
  from [`TESTING_INSTANCE.md`](https://github.com/haps-alliance/operator-bridge-implementation/blob/main/TESTING_INSTANCE.md).

A row is `pass`, `fail`, `warn` or `not_run`, with a short note saying why. At most three
runs per operator per UTC day; a run the mock loses to a restart answers `restarted` and
does not count.

## Reporting your own record

The attestation compares the mock's record of a cycle with yours when you tell it yours:

```
POST https://hatm-psi-mock.web.app/hatm-mock/v1/report
{"cycle": N, "outcome": "OK", "intersections_found_sent": 3,
 "intersections_found_received": 3, "matched_count": 2, "canary_ok": true}
```

signed exactly as the attestation request is, with `@path` = `/hatm-mock/v1/report`.
`outcome` is one of §10's seven; the two `intersections_found` are the values that crossed
the wire, the one you sent and the one you received, canary included; `matched_count` is
what your record holds, canary excluded. For a cycle that reached no result send `null` for
the counts and the canary — never `0`. `testkit/mock_gate1.py report --cycle N --outcome OK
--intersections-found-sent 3 --intersections-found-received 3 --matched-count 2 --canary-ok
true`, with the same arguments as `attestation`, makes the call; omit a count for `null`.

The first report of a cycle is the one kept: a second is answered `already_reported` with
the first's verdict. Each report carries its own `agrees` in the answer and in the
attestation, beside the mock's own record of the cycle and a digest of the report you
signed, so a third party can check the comparison. **Report a cycle before you fetch an
attestation that covers it.** A report made afterwards is recorded as such and does not
count as blind, since the mock's numbers were already in your hands — and a cycle the mock
initiated is attested by the `request-exchange` answer that ends it, so only a cycle you
initiated can be reported blind. The `gate1` command below checks that every finished
cycle was reported and agrees, and that at least one report was blind. A report for a cycle the mock
holds no record of is kept as your statement alone (`self_reported`); one for a cycle more
than one past the current is refused.

If your deployment treats its `refmock` pair as a scheduled live pair, it will record
`UNKNOWN` and alert on every cycle the mock does not dial — the mock never dials unprompted.
Most operators run the pair only for a Gate 1 window.

## The evidence: a signed attestation

Your own record of the exchange is a claim. The mock's record of it, signed with the key
above, is evidence a third party can check. Fetch it straight after the exchange — the
mock keeps records in memory, for 24 cycles at most:

```
POST https://hatm-psi-mock.web.app/hatm-mock/v1/attestation
```

signed exactly as a protocol request is (core §8): the key you exchanged with,
`@authority` = `hatm-psi-mock.web.app:443`, `@path` = `/hatm-mock/v1/attestation`. The body
is empty, `{}`, or `{"cycle": N}` for one cycle. The route is outside `/hatm/v1/` on
purpose: the core makes every undocumented path under it a `400`, and the mock models that.

The answer is signed by the mock as a protocol response is, and carries only your own
pair's records:

```json
{
  "attestation": "hatm-mock-gate1/2",
  "route": "/hatm-mock/v1/attestation",
  "issued_at": "2026-09-20T12:00:00Z",
  "mock": {"operator_id": "refmock", "authority": "hatm-psi-mock.web.app:443",
           "keyid": "h5pSvndPx-sw8adlZj216mhjMHWOM8DQbBGIoD0uX9s", "build_id": "...",
           "vector_suite_passed": "hatm-v1-vectors-1.0-rc.2",
           "params_digest": "31bad0235353d93c", "wire_version": "1.0", "interval_s": 300},
  "subject": {"operator_id": "<you>", "keyid_digest": "<hex>"},
  "records": [{"pair_id": "refmock~<you>", "cycle": 5966351, "outcome": "OK",
               "mock_role": "responder", "subject_role": "initiator",
               "count_mock": 3, "count_subject": 3, "canary_ok": true,
               "canaries_only": false, "closed_at": 1790000000,
               "mock_declared": 9999, "injected": false}],
  "health": {"verdict": "pass", "build_id": "<yours>", "checked_at": "2026-09-20T12:00:00Z",
             "rows": [{"check": "schema", "verdict": "pass", "got": null}, "..."]},
  "responder": {"verdict": "not_run"},
  "faults": [],
  "reports": [{"cycle": 5966351, "outcome": "OK", "agrees": true, "self_reported": false,
               "reported_after_attestation": false, "report_digest": "<hex>"}]
}
```

`pair_id` is the two operator ids as `flow.OPERATOR_ID` sorts them, so it reads
`<you>~refmock` for an id that sorts before `refmock` and `refmock~<you>` for one that sorts
after. `health` is the conformance run above (`not_run` until you ask for it); `responder`
is the responder run above; `reports` are your own reports of your cycles. A
record a run caused on purpose carries `injected: true`.

`count_mock` and `count_subject` are each side's `intersections_found`, canary included.
Compare the record with your own audit record for that cycle: outcome, both counts and the
canary verdict must agree. No element ever appears in an attestation — not a declared one,
not a matched one, not the canary — and nothing you wrote, and no value out of your
`/health` or JWKS: verdicts are tokens.

`mock_declared` is the number of elements the mock put on the wire in that exchange, canary
included. When the mock initiated, the record also carries `round1_ms` and `round3_ms`: how
long your responder took to answer each of its two requests, measured by the mock around the
call and nothing else, the last attempt's if a round was retried; a round that was never
sent has none. **They are a measurement, not a pass mark.** The bound your responder has to
meet is each initiator's own published `client_timeout_s` — compare `round1_ms`, from a
deployment that started cold, with the smallest one in the index.

There is a record for every exchange you start, finished or not. One you abandon after
round 1 — the clean request a negative-case script sends as its control, for instance —
stays `UNKNOWN` with no counts: the core never turns an unfinished exchange into "no
overlap". Such records are not a fault in your evidence; Gate 1 needs one `OK` record in
each role.

`subject.keyid_digest` is `SHA-256("hatm-mock-gate1/1:" ‖ thumbprint)` of the key that
signed your request — your test deployment's — in hex, whatever the document's format: the
prefix is frozen at the first format's string, so a thumbprint verified at Gate 2 checks
against evidence of any vintage. No thumbprint goes into a join
request (`JOINING.md`, Step 1); the digest lets your sponsors confirm at Gate 2, from the
test key they pin to exchange with you, that the deployment in front of them is the one
this evidence is about.

[`testkit/mock_gate1.py`](mock_gate1.py) does the call and saves the answer exactly as
received. It needs this package and nothing else:

```
python testkit/mock_gate1.py attestation --mock-url https://hatm-psi-mock.web.app \
    --mock-authority hatm-psi-mock.web.app:443 --operator-id <you> \
    --signing-key-file <your test key>.pem --save evidence
```

If your test key lives in a hardware module, sign
`psi_discovery.signing.signature_base(message, created, keyid)` there and wrap the result
with `signing.signature_header`; `PemSigner` in the script shows the two members a signer
needs.

Save each answer under the name of what it is — `health` for the conformance run,
`exchange` for the attestation of your exchanges, and the `request-exchange` answer under
its own name — as `<name>.body` and `<name>.headers.json`, unmodified: a re-serialised
body no longer matches its signature. Attach them to your join request; `JOINING.md` says
where they are committed.

## Verifying one

For the maintainer merging a `qualified` status, or anyone else:

```
python testkit/mock_gate1.py verify --body evidence.body --headers evidence.headers.json \
    --mock-authority hatm-psi-mock.web.app:443 \
    --thumbprint=h5pSvndPx-sw8adlZj216mhjMHWOM8DQbBGIoD0uX9s
```

Write `--thumbprint=VALUE` with the `=`: a thumbprint is base64url, so one in 64 begins
with `-`. The authority and the thumbprint come **from [`TESTING_INSTANCE.md`](https://github.com/haps-alliance/operator-bridge-implementation/blob/main/TESTING_INSTANCE.md)**,
never from the response being verified. What the script checks, in order: a JWKS key whose *computed* thumbprint
is the one given; the signature names that key; the document is this format, on a known
route, and names the same authority and key; the signature verifies over the bytes as
received, as the response to `POST` on that route with status `200`; and `issued_at`
equals the signature's `created`. The response profile's freshness window is not applied —
evidence is read after the fact — so read `issued_at` yourself.

Sponsors, at Gate 2: add `--subject-thumbprint=<the joiner's test key thumbprint>` and the
`keyid_digest` is checked too. `verify` accepts both `hatm-mock-gate1/1` and
`hatm-mock-gate1/2`; a copy of the tool older than this section refuses a `/2` document as
the wrong format, so take `testkit/mock_gate1.py` from this repository's `main`.

For a whole directory of evidence, one command verifies every document in it and prints
four checks:

```
python testkit/mock_gate1.py gate1 --dir <evidence directory, named for the operator> \
    --mock-authority hatm-psi-mock.web.app:443 \
    --thumbprint=h5pSvndPx-sw8adlZj216mhjMHWOM8DQbBGIoD0uX9s \
    --jwks-file mock-jwks.json --accept-format hatm-mock-gate1/1
```

`mock-jwks.json` is a saved copy of the mock's JWKS (`curl -s
https://hatm-psi-mock.web.app/.well-known/hatm-jwks.json`), so the check needs no network;
the thumbprint on the command line — from this file — is what selects the key in it. Every
document must be about the operator the directory is named for. The checks: (1) the latest
`/health` run has no `fail`; (2) an `OK` record in each role; (3) the responder run has no
`fail` — `not attested` if you have not run it, which does not fail the command; (4)
every finished cycle a current-format document carries was reported and agrees, and at
least one report was blind. A `FAILED`, `UNKNOWN` or `INCOMPLETE` record asks nothing;
explain those on the join request. Evidence in the first format, `hatm-mock-gate1/1`, is
accepted with `--accept-format` and needs check 2 alone.

## Behaviour to expect

- **Nothing is persisted.** Sessions and records live in the process's memory and the
  process is recycled when idle. `404 SESSION_UNKNOWN` on round 3, or an attestation with
  no records, means it restarted: run the exchange again. It is never a wrong answer about
  an exchange that happened.
- **The first request after a quiet spell is slow.** The mock starts, reads the index and
  reads your JWKS before it answers: a few seconds if your test deployment is awake, and
  as long as your own cold start if it is not. When you initiate, that comes out of your
  own client timeout — wake both ends first, or expect one `UNKNOWN` cycle.
- **A request body is bounded by your own published cap**: at most
  `(max(your cap, 10000) × 64 + 4096) × 2` bytes, which leaves room for a declaration well
  over the cap to reach the reference and be refused `DECLARATION_TOO_LARGE` by it.
- The rate limit counts every signed request, the attestation route included.

## Reporting a defect

Open an issue in this repository. A mock that fails joiners for its own faults is the most
expensive way it can be wrong.
