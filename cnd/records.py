# SPDX-License-Identifier: GPL-3.0-or-later
"""The shared record format, version 2. Closed fields only, checked by the central service, the signer and every client."""
import ipaddress
import re
from datetime import date, datetime, timedelta, timezone

from . import community
from .eve import instant
from .policy import Invalid, _keys, need, parse_check

TYPES = ("indicator", "behaviour", "weakness", "known_good")
DAYS = {"indicator": 90, "behaviour": 180, "weakness": 180, "known_good": 180}  # Longest life before a person renews it.
LEVELS = ("low", "medium", "high")
SITES = ("none", "one", "several", "many")
GOOD_REASONS = ("shared_service", "false_alarm")
CHANNELS = {"public": "published", "testers": "trial"}
ACTIONS = ("update", "watch")
SAY = ("seen_here", "false_alarm", "wrong_details")
FIELDS = ("schema", "id", "version", "type", "state", "title", "body", "severity", "confidence", "sharing", "evidence",
          "references", "valid_from", "valid_until")
LOGIN_PORTS = (21, 22, 23, 139, 445, 1433, 3306, 3389, 5432, 5900)
# Condition: (highest threshold, what the threshold counts). Clients know how to measure these and nothing else.
CONDITIONS = {"many_login_connections": (100000, "connections to sign-in ports of one machine"),
              "many_ports": (65535, "different ports tried on one machine"),
              "many_machines": (65535, "machines inside the network contacted on one port"),
              "large_upload": (10**7, "megabytes sent to one outside address")}
REFERENCES = {"cve": re.compile(r"CVE-\d{4}-\d{4,7}"), "cisa_kev": re.compile(r"CVE-\d{4}-\d{4,7}"),
              "ubuntu": re.compile(r"UBUNTU-CVE-\d{4}-\d{4,7}")}
NUMBER = re.compile(r"CND-\d{4}-(\d{6,9})")
MAX_RECORDS = 30000
_PACKAGE, _VERSION = re.compile(r"[a-z0-9][a-z0-9+.-]{1,99}"), re.compile(r"[0-9A-Za-z][0-9A-Za-z.+:~-]{0,99}")
_RELEASE = re.compile(r"\d\d\.\d\d")


def _pick(value, allowed, what):
    need(isinstance(value, str) and value in allowed, f"{what} has a value outside the approved list")
    return value


def _whole(value, low, high, what):
    need(type(value) is int and low <= value <= high, f"{what} must be a whole number from {low} to {high}")


def _text(value, pattern, what):
    need(isinstance(value, str) and pattern.fullmatch(value), f"{what} is not valid")


def day(value):
    try:
        need(date.fromisoformat(value).isoformat() == value, "dates look like 2026-12-31")
    except (ValueError, TypeError) as err:
        raise Invalid(f"date: {err}") from None
    return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)


def serial(number):
    """The counting part of a record number."""
    found = NUMBER.fullmatch(number) if isinstance(number, str) else None
    need(found, "not a record number")
    return int(found[1])


def check_title(text):
    need(isinstance(text, str) and text.isprintable() and text == text.strip() and 5 <= len(text) <= 100,
         "a title needs 5 to 100 ordinary characters")
    return text


def check_body(kind, body, demo=False):
    """Return the text that identifies the subject. Two records about the same subject give the same text."""
    _pick(kind, TYPES, "type")
    need(isinstance(body, dict), "body must be an object")
    if kind in ("indicator", "known_good"):
        _keys(body, "body", ("kind", "value", "reason"))
        need(community.subject(body["kind"], body["value"], demo) == body["value"], "value is not in its standard form")
        _pick(body["reason"], community.REASONS if kind == "indicator" else GOOD_REASONS, "reason")
        return f"{body['kind']} {body['value']}"
    if kind == "behaviour":
        if body.get("condition") == "approval_scope":
            _keys(body, "body", ("condition", "check"))
            return "approval_scope " + parse_check(body["check"]).check_id
        _keys(body, "body", ("condition", "threshold", "window_hours"))
        _pick(body["condition"], CONDITIONS, "condition")
        _whole(body["threshold"], 2, CONDITIONS[body["condition"]][0], "threshold")
        _whole(body["window_hours"], 1, 24, "window_hours")
        return f"{body['condition']} {body['threshold']} in {body['window_hours']} h"
    _keys(body, "body", ("cve", "exploited", "action", "affected"))
    _text(body["cve"], REFERENCES["cve"], "CVE number")
    need(type(body["exploited"]) is bool, "exploited is true or false")
    _pick(body["action"], ACTIONS, "action")
    need(isinstance(body["affected"], list) and 1 <= len(body["affected"]) <= 400, "list 1 to 400 affected packages")
    for a in body["affected"]:
        _keys(a, "affected package", ("release", "package", "fixed", "pro"))
        _text(a["release"], _RELEASE, "release")
        _text(a["package"], _PACKAGE, "package")
        need(a["fixed"] is None or (isinstance(a["fixed"], str) and _VERSION.fullmatch(a["fixed"])), "fixed version is not valid")
        need(type(a["pro"]) is bool, "pro is true or false")
    return body["cve"]


def check_core(doc, demo=False):
    """The part a reviewer writes. Everything else is added by the service when it builds an update."""
    _keys(doc, "record", ("type", "title", "body", "severity", "confidence", "references", "valid_from", "valid_until"))
    key = check_body(doc["type"], doc["body"], demo)
    check_title(doc["title"])
    _pick(doc["severity"], LEVELS, "severity")
    _pick(doc["confidence"], LEVELS, "confidence")
    need(isinstance(doc["references"], list) and len(doc["references"]) <= 10, "too many references")
    for r in doc["references"]:
        _keys(r, "reference", ("source", "id"))
        _text(r["id"], REFERENCES[_pick(r["source"], REFERENCES, "reference source")], "reference")
    life = (day(doc["valid_until"]) - day(doc["valid_from"])).days
    need(1 <= life <= DAYS[doc["type"]], f"this type of record lasts from 1 to {DAYS[doc['type']]} days")
    return key


def check_record(r, channel="public", demo=False):
    _keys(r, "record", FIELDS)
    need(r["schema"] == 2, "unsupported record format")
    serial(r["id"])
    _whole(r["version"], 1, 10**6, "version")
    need(r["sharing"] == channel and r["state"] == CHANNELS[channel], "this record does not belong in this update")
    _keys(r["evidence"], "evidence", ("sites", "last_seen"))
    _pick(r["evidence"]["sites"], SITES, "evidence")
    if r["evidence"]["last_seen"] is not None:
        day(r["evidence"]["last_seen"])
    need(not (r["type"] == "behaviour" and r["body"].get("condition") == "approval_scope"),
         "approval checks travel in their own list")
    return check_core({k: r[k] for k in ("type", "title", "body", "severity", "confidence", "references", "valid_from",
                                         "valid_until")}, demo)


def check_update(body, demo=False):
    """An update body as signed by the service. Raises Invalid for anything outside the format."""
    _keys(body, "update", ("schema", "channel", "serial", "issued", "expires", "records", "checks"))
    need(body["schema"] == 2, "unsupported update format")
    _pick(body["channel"], CHANNELS, "channel")
    _whole(body["serial"], 1, 10**12, "serial")
    instant(body["issued"]), instant(body["expires"])
    need(isinstance(body["records"], list) and isinstance(body["checks"], list)
         and len(body["records"]) <= MAX_RECORDS and len(body["checks"]) <= 200, "update is too large")
    seen = set()
    for r in body["records"]:
        check_record(r, body["channel"], demo)
        need(r["id"] not in seen, "a record appears twice")
        seen.add(r["id"])
    for c in body["checks"]:
        parse_check(c)
    return body


def check_feedback(obj):
    _keys(obj, "feedback", ("schema", "record", "say", "reason", "severity"))
    need(obj["schema"] == 2, "unsupported feedback format")
    serial(obj["record"])
    _pick(obj["say"], SAY, "feedback")
    for key, allowed in (("reason", community.REASONS), ("severity", LEVELS)):
        need(obj[key] is None or obj["say"] == "wrong_details", f"{key} is only for wrong details")
        if obj[key] is not None:
            _pick(obj[key], allowed, key)
    need(obj["say"] != "wrong_details" or obj["reason"] or obj["severity"], "say which detail is wrong")
    return obj


def loud(record):
    """Whether a match is put in front of the user or only listed."""
    return record["confidence"] == "high" and record["severity"] in ("medium", "high")


def sites_word(count):
    return SITES[0 if count < 1 else 1 if count == 1 else 2 if count < 5 else 3]


def title_for(kind, body):
    """A plain title, so that a reviewer rarely has to write one."""
    if kind == "behaviour":
        return "Approval check from the community" if body["condition"] == "approval_scope" else {
            "many_login_connections": "Many connections to a sign-in service",
            "many_ports": "One machine tried many ports", "many_machines": "One machine contacted many others",
            "large_upload": "Large amount of data sent out"}[body["condition"]]
    if kind == "weakness":
        return f"{'Actively attacked' if body['exploited'] else 'Known'} weakness {body['cve']}"
    what = "Address" if body["kind"] == "ip" else "Domain"
    if kind == "known_good":
        return f"{what} that should not be flagged"
    return what + " linked to " + {"unwanted": "unwanted activity", "other": "suspicious activity"}.get(
        body["reason"], body["reason"].replace("_", " "))


def similar(kind, a, b):
    """Whether two different subjects of one type are close enough to suggest to a reviewer."""
    if kind not in ("indicator", "known_good") or a["kind"] != b["kind"] or a["value"] == b["value"]:
        return False
    if a["kind"] == "ip":
        x, y = ipaddress.ip_address(a["value"]), ipaddress.ip_address(b["value"])
        size = 24 if x.version == 4 else 48
        return x.version == y.version and y in ipaddress.ip_network(f"{x}/{size}", strict=False)
    return a["value"].endswith("." + b["value"]) or b["value"].endswith("." + a["value"])


def until(start, days):
    return (day(start) + timedelta(days=days)).date().isoformat()
