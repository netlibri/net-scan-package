# SPDX-License-Identifier: GPL-3.0-or-later
"""Strict loaders for site, approval and check files, and the comparison itself."""
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass

from .eve import instant

ACTIVITIES = ("inventory", "backup", "monitoring")
DIMENSIONS = ("destination", "port", "protocol", "time")
MAX_FILE = 4 << 20
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
REASON = {"destination": "destination_outside_scope", "port": "port_outside_scope",
          "protocol": "protocol_outside_scope", "time": "outside_approved_time"}

AUTHORISED, REVIEW, INSUFFICIENT = "authorised", "review_required", "insufficient_evidence"


class Invalid(ValueError):
    """A definition was refused."""


def need(ok, message):
    if not ok:
        raise Invalid(message)


def _keys(obj, what, required, optional=()):
    need(isinstance(obj, dict), f"{what} must be an object")
    need(not set(required) - set(obj), f"{what} is missing {sorted(set(required) - set(obj))}")
    extra = set(obj) - set(required) - set(optional)
    need(not extra, f"{what} has unknown fields {sorted(map(str, extra))}")


def name(value, what):
    need(isinstance(value, str) and _NAME.fullmatch(value) is not None, f"{what} must be a short plain name")
    return value


def _int(value, what, low, high):
    need(type(value) is int and low <= value <= high, f"{what} must be a whole number from {low} to {high}")
    return value


def _list(value, what, low=1):
    need(isinstance(value, list) and len(value) >= low, f"{what} must be a list with at least {low} item(s)")
    return value


def _time(value, what):
    try:
        return instant(value)
    except ValueError as err:
        raise Invalid(f"{what}: {err}") from None


def _nets(values, what):
    try:
        return tuple(ipaddress.ip_network(v) for v in _list(values, what) if isinstance(v, str) or need(False, what))
    except ValueError as err:
        raise Invalid(f"{what}: {err}") from None


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def load(path):
    with open(path, "rb") as stream:
        data = stream.read(MAX_FILE + 1)
    need(len(data) <= MAX_FILE, f"{path} is too large")
    try:
        return json.loads(data)
    except (ValueError, RecursionError) as err:
        raise Invalid(f"{path}: {err}") from None


@dataclass(frozen=True)
class Site:
    site: str
    sensors: tuple
    activities: dict


def parse_site(obj):
    _keys(obj, "site", ("schema", "site", "sensors", "activities"))
    need(obj["schema"] == 1, "unsupported site schema")
    need(isinstance(obj["activities"], dict), "activities must be an object")
    activities, used = {}, set()
    for activity, spec in obj["activities"].items():
        need(activity in ACTIVITIES, f"unknown activity {activity!r}")
        _keys(spec, activity, ("signature_ids",))
        sids = {_int(s, "signature_id", 1, 2**32) for s in _list(spec["signature_ids"], "signature_ids")}
        need(not sids & used, "a signature_id is mapped to two activities")
        used |= sids
        activities[activity] = frozenset(sids)
    return Site(name(obj["site"], "site"), tuple(name(s, "sensor") for s in _list(obj["sensors"], "sensors")),
                activities)


@dataclass(frozen=True)
class Approval:
    id: str
    activity: str
    sources: tuple
    destinations: tuple
    ports: frozenset | None
    protocol: str
    start: object
    end: object
    recorded_at: object


@dataclass(frozen=True)
class Approvals:
    snapshot: str
    sensors: tuple
    cover: tuple
    grants: tuple
    digest: str


def parse_approvals(obj):
    _keys(obj, "approvals", ("schema", "snapshot", "sensors", "records_cover", "approvals"))
    need(obj["schema"] == 1, "unsupported approvals schema")
    _keys(obj["records_cover"], "records_cover", ("start", "end"))
    cover = tuple(_time(obj["records_cover"][k], k) for k in ("start", "end"))
    need(cover[0] < cover[1], "records_cover must end after it starts")
    grants = []
    for g in _list(obj["approvals"], "approvals", 0):
        _keys(g, "approval", ("id", "activity", "sources", "destinations", "ports", "protocol", "start", "end"),
              ("recorded_at",))
        need(g["activity"] in ACTIVITIES, "unknown activity in approval")
        need(isinstance(g["protocol"], str), "protocol must be text")
        start, end = _time(g["start"], "start"), _time(g["end"], "end")
        need(start < end, "approval must end after it starts")
        ports = None if g["ports"] == "any" else frozenset(
            _int(p, "port", 0, 65535) for p in _list(g["ports"], "ports"))
        grants.append(Approval(name(g["id"], "approval id"), g["activity"], _nets(g["sources"], "sources"),
                               _nets(g["destinations"], "destinations"), ports, g["protocol"].upper(), start, end,
                               _time(g["recorded_at"], "recorded_at") if "recorded_at" in g else None))
    need(len({g.id for g in grants}) == len(grants), "approval ids must be unique")
    return Approvals(name(obj["snapshot"], "snapshot"),
                     tuple(name(s, "sensor") for s in _list(obj["sensors"], "sensors")), cover,
                     tuple(sorted(grants, key=lambda g: g.id)), digest(obj))


@dataclass(frozen=True)
class Check:
    check_id: str
    revision: int
    state: str
    title: str
    activity: str
    compare: tuple
    window_minutes: int
    max_events: int
    expires: object
    digest: str


def parse_check(obj):
    """Checks are closed data: fixed fields, fixed comparisons and a work limit. Nothing is executed."""
    _keys(obj, "check", ("schema", "check_id", "revision", "state", "title", "activity", "compare",
                         "window_minutes", "max_events", "expires"))
    need(obj["schema"] == 1, "unsupported check schema")
    need(obj["state"] in ("active", "withdrawn"), "state must be active or withdrawn")
    title = obj["title"]
    need(isinstance(title, str) and 0 < len(title) <= 120 and title.isprintable(), "title must be short plain text")
    need(obj["activity"] in ACTIVITIES, "unknown activity")
    compare = _list(obj["compare"], "compare")
    need(all(isinstance(c, str) and c in DIMENSIONS for c in compare) and len(set(compare)) == len(compare),
         f"compare may only use {DIMENSIONS}")
    return Check(name(obj["check_id"], "check_id"), _int(obj["revision"], "revision", 1, 10**6), obj["state"], title,
                 obj["activity"], tuple(d for d in DIMENSIONS if d in compare),
                 _int(obj["window_minutes"], "window_minutes", 1, 1440),
                 _int(obj["max_events"], "max_events", 1, 10**6), _time(obj["expires"], "expires"), digest(obj))


def _inside(ip, nets):
    address = ipaddress.ip_address(ip)
    return any(address in n for n in nets)


def assess(event, approvals, compare):
    """Compare one event with the approvals in force at its own time.

    Returns (status, reasons, approval id or None, notes). A source with no approval is
    distinguished from approval records that are absent or do not reach the event.
    """
    if approvals is None:
        return INSUFFICIENT, ("approval_records_unavailable",), None, ()
    if event["sensor"] not in approvals.sensors:
        return INSUFFICIENT, ("approval_records_do_not_cover_sensor",), None, ()
    when = instant(event["ts"])
    best = None
    for g in approvals.grants:
        if g.activity != event["activity"] or not _inside(event["src_ip"], g.sources):
            continue
        wrong, unknown = [], False
        for d in compare:
            if d == "destination":
                ok = _inside(event["dest_ip"], g.destinations)
            elif d == "port":
                unknown = g.ports is not None and event["dest_port"] is None
                ok = g.ports is None or unknown or event["dest_port"] in g.ports
            elif d == "protocol":
                ok = event["proto"] == g.protocol
            else:
                ok = g.start <= when < g.end
            if not ok:
                wrong.append(d)
        rank = (len(wrong), unknown, "time" in wrong, g.id)
        if best is None or rank < best[0]:
            best = (rank, wrong, unknown, g)
    if best and not best[1]:
        _, _, unknown, g = best
        if unknown:
            return INSUFFICIENT, ("event_field_missing:dest_port",), g.id, ()
        late = g.recorded_at is not None and g.recorded_at > when
        return AUTHORISED, (), g.id, ("approval_recorded_after_event",) if late else ()
    if not approvals.cover[0] <= when < approvals.cover[1]:
        return INSUFFICIENT, ("approval_records_do_not_cover_time",), None, ()
    if best is None:
        return REVIEW, ("no_approval_for_source",), None, ()
    return REVIEW, tuple(REASON[d] for d in best[1]), best[3].id, ()
