"""The participant index: a directory, read out of band, that authenticates nothing.

One JSON document listing every operator that signed the participation agreement.
It is read at startup or on a schedule — never while handling an exchange — to
learn who exists, where to send and on what terms. Three properties are what make
it safe to read at all, and each is enforced here rather than asserted in prose.

**Pairs are implicit.** Every two `live` operators form a pair; the `pairs` array
lists only the exceptions. The alternative — one row per pair — is `n(n-1)/2` rows
that must be added in lockstep with every join, and the failure mode is not a
parse error but a *missing* pair: two operators both live, both configured, both
believing the other will call, and no exchange between them for as long as nobody
looks. An implicit pair cannot be forgotten, and a pair that must genuinely not
run says so with `"suspended": true`, which is a statement someone wrote down.

**The index never carries a bare thumbprint.** A thumbprint appears only inside a
`keys[]` entry, under the introductions that vouch for it (§8.1
`auth.INTRODUCTION`), or as the `keyid` naming the key that signed one. A loose
`"thumbprint"` field beside an operator's `base_url` would be a pin the index
itself asserts — exactly the thing `auth.PINNING` refuses, and indistinguishable
at a glance from an endorsed one. `_forbid_stray_thumbprints` is that rule made
mechanical, because the difference is one JSON key deep in a large file.

**The cap is carried, not derived.** `cap` is the one number an operator commits
to (§5 `size.CAP_PUBLISHED`): its peers refuse anything longer, and its sponsors
judge the sizing from the `coverage_policy` row. The validator checks that it is a
positive integer and leaves the judgement to the people who read the row, which
is the point of publishing it.

Validation is strict about unknown keys, which is not fussiness. A row nobody
reads is a row somebody wrote expecting an effect — a `"suspended"` on an
operator, a `"retention_days"` on a contact block — and ignoring it silently is
how a deliberate instruction becomes a no-op.
"""
from __future__ import annotations

import datetime as _dt
import json
import pathlib
import re
from collections.abc import Mapping as _Mapping, Sequence as _Sequence
from dataclasses import dataclass, field
from typing import Iterable

from . import introduction, pairs
from .introduction import AcceptedKey, IntroductionInvalid, KeyResolver
from .params import SharedParameters

#: An operator's progress through the joining gates. `withdrawn` stays listed:
#: deleting the row would delete the introductions that other operators' pins
#: still name, and a pin that vanishes with no record is the failure this
#: directory exists to prevent.
STATUSES = ("candidate", "qualified", "live", "withdrawn")

#: `audit.RETENTION_FLOOR` — at least 183 days, one value per pair.
MIN_RETENTION_DAYS = 183

#: The exception rows a pair may carry. Closed, so a row that reads as an
#: instruction and does nothing is a parse error instead.
PAIR_FIELDS = ("interval_s", "retention_days", "profiles", "wire_version", "suspended")

_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
#: The one place a `thumbprint` key is allowed to appear.
_THUMBPRINT_PATH = re.compile(r"\Aoperators/\d+/keys/\d+/thumbprint\Z")


class DirectoryInvalid(Exception):
    """The index does not parse, or does not mean what it appears to mean."""


# -- small typed checks ------------------------------------------------------

def _require(obj: _Mapping, key: str, where: str):
    if key not in obj:
        raise DirectoryInvalid(f"{where}: missing {key!r}")
    return obj[key]


def _str(value: object, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise DirectoryInvalid(f"{where}: expected a non-empty string, got {value!r}")
    return value


def _int(value: object, where: str, *, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DirectoryInvalid(f"{where}: expected an integer, got {value!r}")
    if value < minimum:
        raise DirectoryInvalid(f"{where}: must be at least {minimum}, got {value}")
    return value


def _date(value: object, where: str) -> str:
    text = _str(value, where)
    if not _DATE_RE.match(text):
        raise DirectoryInvalid(f"{where}: expected an ISO date YYYY-MM-DD, got {text!r}")
    try:
        _dt.date.fromisoformat(text)
    except ValueError as exc:
        raise DirectoryInvalid(f"{where}: {exc}") from None
    return text


def _profiles(value: object, where: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, _Sequence):
        raise DirectoryInvalid(f"{where}: profiles must be an array, got {value!r}")
    return tuple(_str(p, f"{where}.profiles") for p in value)


def _object(value: object, where: str) -> _Mapping:
    if not isinstance(value, _Mapping):
        raise DirectoryInvalid(f"{where}: expected an object, got {type(value).__name__}")
    return value


def _array(value: object, where: str) -> _Sequence:
    if isinstance(value, (str, bytes)) or not isinstance(value, _Sequence):
        raise DirectoryInvalid(f"{where}: expected an array, got {type(value).__name__}")
    return value


def _no_unknown(obj: _Mapping, allowed: Iterable[str], where: str) -> None:
    extra = sorted(k for k in obj if k not in set(allowed) and k != "_comment")
    if extra:
        raise DirectoryInvalid(
            f"{where}: unknown field(s) {', '.join(extra)}. A row nothing reads is a "
            f"row somebody wrote expecting an effect")


def _forbid_stray_thumbprints(node: object, path: str = "") -> None:
    """A `thumbprint` key anywhere but `operators[i].keys[j]` is refused.

    The index is still a locator. A thumbprint it presents outside an endorsed
    `keys[]` entry is a pin asserted by the repository, which is the single
    thing `auth.PINNING` was written to prevent.
    """
    if isinstance(node, _Mapping):
        for key, value in node.items():
            here = f"{path}/{key}" if path else str(key)
            if key == "thumbprint" and not _THUMBPRINT_PATH.match(here):
                raise DirectoryInvalid(
                    f"{here}: a thumbprint may appear only inside an operator's "
                    f"keys[] entry, endorsed by its introductions. The index "
                    f"locates; it does not pin [hatm.v1.auth.PINNING]")
            _forbid_stray_thumbprints(value, here)
    elif isinstance(node, _Sequence) and not isinstance(node, (str, bytes)):
        for i, value in enumerate(node):
            _forbid_stray_thumbprints(value, f"{path}/{i}" if path else str(i))


# -- the rows ----------------------------------------------------------------

@dataclass(frozen=True)
class Defaults:
    """The terms every pair takes unless an exception row says otherwise."""

    interval_s: int
    retention_days: int
    profiles: tuple[str, ...]
    wire_version: str

    @classmethod
    def parse(cls, raw: object) -> "Defaults":
        obj = _object(raw, "defaults")
        _no_unknown(obj, ("interval_s", "retention_days", "profiles", "wire_version"),
                    "defaults")
        return cls(
            interval_s=_interval(_require(obj, "interval_s", "defaults"), "defaults"),
            retention_days=_int(_require(obj, "retention_days", "defaults"),
                                "defaults.retention_days", minimum=MIN_RETENTION_DAYS),
            profiles=_profiles(_require(obj, "profiles", "defaults"), "defaults"),
            wire_version=_str(_require(obj, "wire_version", "defaults"),
                              "defaults.wire_version"),
        )


def _interval(value: object, where: str) -> int:
    """§6.1's floor, with the specification's own message.

    Delegated to `pairs.validate_interval` rather than re-checked, so an index
    and a running party cannot disagree about what 300 s protects.
    """
    try:
        return pairs.validate_interval(value)
    except ValueError as exc:
        raise DirectoryInvalid(f"{where}.interval_s: {exc}") from None


@dataclass(frozen=True)
class Operator:
    """One operator's row: the per-operator half of Appendix B, plus its keys."""

    operator_id: str
    status: str
    since: str
    authority: str
    base_url: str
    jwks_url: str
    cap: int
    rate_limit_rpm: int
    staleness_warn_s: int
    staleness_max_s: int
    client_timeout_s: int
    contacts: tuple[tuple[str, str], ...]
    keys: tuple[_Mapping, ...] = field(default=(), repr=False)
    #: Appendix B.2's informational rows, in the order they appeared.
    informational: tuple[tuple[str, object], ...] = ()

    FIELDS = ("operator_id", "status", "since", "authority", "base_url", "jwks_url",
              "cap", "rate_limit_rpm",
              "staleness_warn_s", "staleness_max_s", "client_timeout_s",
              "contacts", "keys")
    #: Appendix B.2's informational rows: recorded for cap review and pairing
    #: decisions, computed from by nothing, read during no exchange. Optional,
    #: but typed, so a row that is present means what it says.
    OPTIONAL_FIELDS = ("altitude_source", "time_source", "coverage_policy",
                       "altimetry_accuracy_m", "max_speed_mps", "test_endpoint",
                       "max_craft")
    _STRING_OPTIONALS = ("altitude_source", "time_source", "coverage_policy",
                         "test_endpoint")

    @property
    def is_live(self) -> bool:
        return self.status == "live"

    @property
    def contact(self) -> dict[str, str]:
        return dict(self.contacts)

    @classmethod
    def parse(cls, raw: object, index: int) -> "Operator":
        obj = _object(raw, f"operators[{index}]")
        try:
            operator_id = pairs.validate_operator_id(obj.get("operator_id"))
        except ValueError as exc:
            raise DirectoryInvalid(f"operators[{index}]: {exc}") from None
        where = f"operators[{operator_id}]"
        _no_unknown(obj, cls.FIELDS + cls.OPTIONAL_FIELDS, where)

        status = _str(_require(obj, "status", where), f"{where}.status")
        if status not in STATUSES:
            raise DirectoryInvalid(
                f"{where}.status: {status!r} is not one of {', '.join(STATUSES)}")

        # §5 `size.CAP_PUBLISHED`: the party's own ceiling, canary included, taken
        # as published. `_int` already refuses anything below one, which would
        # leave no room for the canary.
        cap = _int(_require(obj, "cap", where), f"{where}.cap")

        warn = _int(_require(obj, "staleness_warn_s", where), f"{where}.staleness_warn_s")
        maximum = _int(_require(obj, "staleness_max_s", where), f"{where}.staleness_max_s")
        if maximum < warn:
            raise DirectoryInvalid(
                f"{where}: staleness_max_s ({maximum}) is below staleness_warn_s "
                f"({warn}); the warning must come first or it never comes")

        contacts = _object(_require(obj, "contacts", where), f"{where}.contacts")
        _no_unknown(contacts, ("technical", "operations"), f"{where}.contacts")
        for role in ("technical", "operations"):
            _str(_require(contacts, role, f"{where}.contacts"),
                 f"{where}.contacts.{role}")

        keys = tuple(_parse_key(k, i, where)
                     for i, k in enumerate(_array(obj.get("keys", ()), f"{where}.keys")))
        seen: set[str] = set()
        for key in keys:
            if key["thumbprint"] in seen:
                raise DirectoryInvalid(
                    f"{where}.keys: {key['thumbprint']} is listed twice")
            seen.add(key["thumbprint"])

        return cls(
            operator_id=operator_id, status=status,
            since=_date(_require(obj, "since", where), f"{where}.since"),
            authority=_str(_require(obj, "authority", where), f"{where}.authority"),
            base_url=_str(_require(obj, "base_url", where), f"{where}.base_url"),
            jwks_url=_str(_require(obj, "jwks_url", where), f"{where}.jwks_url"),
            cap=cap,
            rate_limit_rpm=_int(_require(obj, "rate_limit_rpm", where),
                                f"{where}.rate_limit_rpm"),
            staleness_warn_s=warn, staleness_max_s=maximum,
            client_timeout_s=_int(_require(obj, "client_timeout_s", where),
                                  f"{where}.client_timeout_s"),
            contacts=tuple((role, contacts[role]) for role in ("technical", "operations")),
            keys=keys,
            informational=cls._informational(obj, where),
        )

    @classmethod
    def _informational(cls, obj: _Mapping, where: str) -> tuple[tuple[str, object], ...]:
        out = []
        for name in cls.OPTIONAL_FIELDS:
            if name not in obj:
                continue
            value = obj[name]
            if name in cls._STRING_OPTIONALS:
                value = _str(value, f"{where}.{name}")
            elif (isinstance(value, bool) or not isinstance(value, (int, float))
                  or value < 0):
                raise DirectoryInvalid(
                    f"{where}.{name}: {value!r} is not a non-negative number")
            out.append((name, value))
        return tuple(out)


def _parse_key(raw: object, index: int, where: str) -> dict:
    """Structure only. Signatures are checked in `keys_for`, where the pins are.

    A sponsor that names no operator in this file is not rejected here: it can
    never be `live`, so `accept_key` discards it with a stated reason. Refusing
    the whole document instead would make removing an operator's row an
    unparseable index rather than a weakened introduction.
    """
    obj = _object(raw, f"{where}.keys[{index}]")
    _no_unknown(obj, ("thumbprint", "introductions"), f"{where}.keys[{index}]")
    try:
        thumbprint = introduction.validate_thumbprint(obj.get("thumbprint"))
        intros = []
        for i, entry in enumerate(_array(obj.get("introductions", ()),
                                         f"{where}.keys[{index}].introductions")):
            item = _object(entry, f"{where}.keys[{index}].introductions[{i}]")
            _no_unknown(item, ("sponsor", "keyid", "sig"),
                        f"{where}.keys[{index}].introductions[{i}]")
            intros.append({
                "sponsor": pairs.validate_operator_id(_require(
                    item, "sponsor", f"{where}.keys[{index}].introductions[{i}]")),
                "keyid": introduction.validate_thumbprint(
                    _require(item, "keyid",
                             f"{where}.keys[{index}].introductions[{i}]"),
                    field="keyid"),
                "sig": _str(_require(item, "sig",
                                     f"{where}.keys[{index}].introductions[{i}]"),
                            f"{where}.keys[{index}].introductions[{i}].sig"),
            })
    except (IntroductionInvalid, ValueError) as exc:
        raise DirectoryInvalid(f"{where}.keys[{index}]: {exc}") from None
    return {"thumbprint": thumbprint, "introductions": intros}


@dataclass(frozen=True)
class Pair:
    """One pair in effect: implicit unless an exception row changed its terms."""

    pair_id: str
    a: str
    b: str
    interval_s: int
    retention_days: int
    profiles: tuple[str, ...]
    wire_version: str
    implicit: bool

    def peer_of(self, operator_id: str) -> str:
        if operator_id == self.a:
            return self.b
        if operator_id == self.b:
            return self.a
        raise KeyError(f"{operator_id!r} is not in {self.pair_id}")


# -- the document ------------------------------------------------------------

@dataclass(frozen=True)
class Directory:
    index_version: str
    params_digest: str
    defaults: Defaults
    operators: tuple[Operator, ...]
    exceptions: tuple[tuple[str, _Mapping], ...] = field(default=(), repr=False)

    TOP_LEVEL = ("index_version", "params_digest", "defaults", "operators", "pairs")

    # -- construction --------------------------------------------------------

    @classmethod
    def from_json(cls, text: str) -> "Directory":
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise DirectoryInvalid(f"not JSON: {exc}") from None
        return cls.from_object(doc)

    @classmethod
    def load(cls, path: str | pathlib.Path) -> "Directory":
        path = pathlib.Path(path)
        try:
            return cls.from_json(path.read_text(encoding="utf-8"))
        except DirectoryInvalid as exc:
            raise DirectoryInvalid(f"{path}: {exc}") from None

    @classmethod
    def from_object(cls, doc: object) -> "Directory":
        obj = _object(doc, "index")
        _no_unknown(obj, cls.TOP_LEVEL, "index")
        _forbid_stray_thumbprints(obj)

        digest = _str(_require(obj, "params_digest", "index"), "index.params_digest")
        expected = SharedParameters().params_digest()
        if digest != expected:
            raise DirectoryInvalid(
                f"index.params_digest: {digest!r} is not this build's {expected!r}. "
                f"Two parties with different parameters hash into disjoint element "
                f"spaces, so every exchange between them returns an empty "
                f"intersection that looks healthy [hatm.v1.encoding.PARAMS_DIGEST]")

        operators = tuple(Operator.parse(o, i) for i, o in
                          enumerate(_array(_require(obj, "operators", "index"),
                                           "index.operators")))
        ids = [o.operator_id for o in operators]
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        if duplicates:
            raise DirectoryInvalid(
                f"index.operators: {', '.join(duplicates)} listed more than once")

        known = set(ids)
        exceptions: list[tuple[str, _Mapping]] = []
        seen: set[str] = set()
        for i, raw in enumerate(_array(_require(obj, "pairs", "index"), "index.pairs")):
            pid, row = _parse_pair(raw, i, known)
            if pid in seen:
                raise DirectoryInvalid(f"index.pairs: {pid} listed more than once")
            seen.add(pid)
            exceptions.append((pid, row))

        return cls(
            index_version=_date(_require(obj, "index_version", "index"),
                                "index.index_version"),
            params_digest=digest,
            defaults=Defaults.parse(_require(obj, "defaults", "index")),
            operators=operators,
            exceptions=tuple(exceptions),
        )

    # -- reading it ----------------------------------------------------------

    def operator(self, operator_id: str) -> Operator:
        for op in self.operators:
            if op.operator_id == operator_id:
                return op
        raise KeyError(f"{operator_id!r} is not in this index")

    def live_operators(self) -> tuple[Operator, ...]:
        return tuple(o for o in self.operators if o.is_live)

    def live_ids(self) -> frozenset[str]:
        return frozenset(o.operator_id for o in self.live_operators())

    @property
    def exception_rows(self) -> dict[str, _Mapping]:
        return dict(self.exceptions)

    def pairs_for(self, operator_id: str) -> tuple[Pair, ...]:
        """Every pair this operator is in, exception rows merged over `defaults`.

        Empty for an operator that is not `live`: a pair is two live operators,
        and returning terms for a pair that cannot run would be a schedule
        nothing answers.
        """
        op = self.operator(operator_id)
        if not op.is_live:
            return ()
        rows = self.exception_rows
        out = []
        for other in self.live_operators():
            if other.operator_id == operator_id:
                continue
            pid = pairs.pair_id(operator_id, other.operator_id)
            row = rows.get(pid)
            if row is not None and row.get("suspended"):
                continue
            out.append(self._merge(pid, row))
        return tuple(sorted(out, key=lambda p: p.pair_id))

    def all_pairs(self) -> tuple[Pair, ...]:
        """Every pair in effect across the index — the implicit set, less the
        suspended rows."""
        live = self.live_operators()
        rows = self.exception_rows
        out = []
        for i, a in enumerate(live):
            for b in live[i + 1:]:
                pid = pairs.pair_id(a.operator_id, b.operator_id)
                row = rows.get(pid)
                if row is not None and row.get("suspended"):
                    continue
                out.append(self._merge(pid, row))
        return tuple(sorted(out, key=lambda p: p.pair_id))

    def suspended_pairs(self) -> tuple[str, ...]:
        live = self.live_ids()
        return tuple(sorted(
            pid for pid, row in self.exceptions if row.get("suspended")
            and set(pid.split("~")) <= live))

    def _merge(self, pair_id: str, row: _Mapping | None) -> Pair:
        a, b = pair_id.split("~")
        row = row or {}
        return Pair(
            pair_id=pair_id, a=a, b=b,
            interval_s=row.get("interval_s", self.defaults.interval_s),
            retention_days=row.get("retention_days", self.defaults.retention_days),
            profiles=tuple(row.get("profiles", self.defaults.profiles)),
            wire_version=row.get("wire_version", self.defaults.wire_version),
            implicit=not row,
        )

    def annex_for(self, operator_id: str) -> dict:
        """The per-operator Appendix B rows, as a plain dict. No keys: what a
        party may pin is `keys_for`'s answer, and it depends on the party."""
        op = self.operator(operator_id)
        return {"operator_id": op.operator_id, "status": op.status, "since": op.since,
                "authority": op.authority, "base_url": op.base_url,
                "jwks_url": op.jwks_url, "cap": op.cap,
                "rate_limit_rpm": op.rate_limit_rpm,
                "staleness_warn_s": op.staleness_warn_s,
                "staleness_max_s": op.staleness_max_s,
                "client_timeout_s": op.client_timeout_s,
                "contacts": op.contact, **dict(op.informational)}

    # -- §8.1 ----------------------------------------------------------------

    def key_decisions(self, operator_id: str, *, pinned: _Mapping,
                      resolve_sponsor_key: KeyResolver,
                      jwks_thumbprints: Iterable[str] | None = None
                      ) -> tuple[tuple[str, AcceptedKey | None, str | None], ...]:
        """`(thumbprint, accepted or None, refusal reason or None)` per listed key.

        The refusals are returned rather than dropped: a key this party cannot
        accept is a pair that will not run, and the operator needs to be told
        which sponsor it is missing, not left to discover it as silence.
        """
        op = self.operator(operator_id)
        live = self.live_ids()
        out = []
        for entry in op.keys:
            try:
                accepted = introduction.accept_key(
                    operator_id, entry, pinned=pinned, live=live,
                    resolve_sponsor_key=resolve_sponsor_key,
                    jwks_thumbprints=jwks_thumbprints)
            except IntroductionInvalid as exc:
                out.append((entry["thumbprint"], None, str(exc)))
            else:
                out.append((accepted.thumbprint, accepted, None))
        return tuple(out)

    def keys_for(self, operator_id: str, *, pinned: _Mapping,
                 resolve_sponsor_key: KeyResolver,
                 jwks_thumbprints: Iterable[str] | None = None
                 ) -> tuple[AcceptedKey, ...]:
        """§8.1 — the keys of `operator_id` this party may pin from the index."""
        return tuple(a for _, a, _ in self.key_decisions(
            operator_id, pinned=pinned, resolve_sponsor_key=resolve_sponsor_key,
            jwks_thumbprints=jwks_thumbprints) if a is not None)


def _parse_pair(raw: object, index: int, known: set[str]) -> tuple[str, dict]:
    obj = _object(raw, f"pairs[{index}]")
    _no_unknown(obj, ("pair_id",) + PAIR_FIELDS, f"pairs[{index}]")
    pid = _str(_require(obj, "pair_id", f"pairs[{index}]"), f"pairs[{index}].pair_id")
    a, sep, b = pid.partition("~")
    if not sep:
        raise DirectoryInvalid(
            f"pairs[{index}].pair_id: {pid!r} is not <a>~<b> (§6.2)")
    try:
        canonical = pairs.pair_id(a, b)
    except ValueError as exc:
        raise DirectoryInvalid(f"pairs[{index}].pair_id: {exc}") from None
    if canonical != pid:
        raise DirectoryInvalid(
            f"pairs[{index}].pair_id: {pid!r} is not sorted; the canonical form is "
            f"{canonical!r}, and two spellings of one pair is one too many")
    unknown = sorted({a, b} - known)
    if unknown:
        raise DirectoryInvalid(
            f"pairs[{index}].pair_id: {', '.join(unknown)} is not an operator in this "
            f"index — a pair row for an operator nobody lists configures nothing")

    row: dict = {}
    where = f"pairs[{pid}]"
    if "interval_s" in obj:
        row["interval_s"] = _interval(obj["interval_s"], where)
    if "retention_days" in obj:
        row["retention_days"] = _int(obj["retention_days"], f"{where}.retention_days",
                                     minimum=MIN_RETENTION_DAYS)
    if "profiles" in obj:
        row["profiles"] = _profiles(obj["profiles"], where)
    if "wire_version" in obj:
        row["wire_version"] = _str(obj["wire_version"], f"{where}.wire_version")
    if "suspended" in obj:
        if obj["suspended"] is not True:
            raise DirectoryInvalid(
                f"{where}.suspended: only `true` is meaningful — a pair that is not "
                f"suspended says so by leaving the field out, so there is one "
                f"spelling of the default and not two")
        row["suspended"] = True
    if not row:
        raise DirectoryInvalid(
            f"{where}: an exception row that changes nothing is not an exception; "
            f"every live pair already exists implicitly")
    return pid, row


# -- CLI ---------------------------------------------------------------------

def check(path: str | pathlib.Path) -> str:
    """Validate one index file and return the one-line summary."""
    d = Directory.load(path)
    pairs_in_effect = d.all_pairs()
    implicit = sum(1 for p in pairs_in_effect if p.implicit)
    return (f"{len(d.operators)} operators, {len(pairs_in_effect)} pairs "
            f"({implicit} implicit), params_digest {d.params_digest}")


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys

    ap = argparse.ArgumentParser(
        description="Validate a participant index (JOINING.md, 'The participant index').")
    ap.add_argument("--check", required=True, nargs="+", metavar="FILE",
                    type=pathlib.Path, help="index files to validate")
    args = ap.parse_args(argv)

    failed = False
    for path in args.check:
        try:
            print(f"{path}  {check(path)}")
        except (DirectoryInvalid, OSError) as exc:
            print(f"{path}  REFUSED: {exc}", file=sys.stderr)
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
