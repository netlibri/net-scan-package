# SPDX-License-Identifier: GPL-3.0-or-later
"""What may be shared, and signed updates. Used by both the client and the central service."""
import base64
import ipaddress
import json
import re
from datetime import timedelta

from . import exchange
from .eve import instant, stamp
from .policy import Invalid, need, parse_check
from .store import LABELS

REASONS = ("scanning", "password_guessing", "malware", "phishing", "data_theft", "unwanted", "other")
SEEN_BY = ("sensor_alert", "community_database", "manual")
FIELDS = {"schema", "kind", "value", "reason", "assessment", "impact", "day_utc", "count_band", "seen_by"}
FRESH = timedelta(days=14)
LOCAL_NAMES = ("local", "lan", "home", "internal", "intranet", "corp", "arpa", "localhost", "invalid", "test", "onion")
DOCUMENTATION = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
_LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")


def public_ip(value, demo=False):
    """Canonical text of a public address. Private and reserved addresses are refused."""
    try:
        ip = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        raise Invalid("not an IP address") from None
    example = demo and any(ip in n for n in DOCUMENTATION)
    need((ip.is_global and not ip.is_multicast) or example, "private and reserved addresses cannot be shared")
    return str(ip)


def public_name(value):
    need(isinstance(value, str) and len(value) <= 253, "not a domain name")
    text = value.strip().rstrip(".").lower()
    parts = text.split(".")
    need(len(parts) >= 2 and all(_LABEL.fullmatch(p) for p in parts) and not parts[-1].isdigit(), "not a domain name")
    need(parts[-1] not in LOCAL_NAMES, "internal names cannot be shared")
    return text


def subject(kind, value, demo=False):
    need(kind in ("ip", "domain"), "kind must be ip or domain")
    return public_ip(value, demo) if kind == "ip" else public_name(value)


def submission(kind, value, reason, assessment, impact, day, count, seen_by, demo=False):
    band = next(b for low, high, b in exchange.BANDS if low <= max(count, 1) <= high)
    return check_submission({"schema": 1, "kind": kind, "value": subject(kind, value, demo), "reason": reason,
                             "assessment": assessment, "impact": impact, "day_utc": day, "count_band": band, "seen_by": seen_by}, demo)


def check_submission(obj, demo=False):
    """Closed list of fields and values, applied by the sender and again by the central service."""
    need(isinstance(obj, dict), "submission must be an object")
    if "rule" in obj:
        return exchange.validate_report(obj)
    need(set(obj) == FIELDS and obj["schema"] == 1, "submission fields do not match the approved list")
    for key, allowed in (("reason", REASONS), ("assessment", LABELS), ("impact", exchange.CHOICES["impact"]),
                         ("count_band", exchange.CHOICES["count_band"]), ("seen_by", SEEN_BY)):
        need(isinstance(obj[key], str) and obj[key] in allowed, f"{key} has a value outside the approved list")
    need(isinstance(obj["day_utc"], str) and re.fullmatch(r"\d{4}-\d\d-\d\d", obj["day_utc"]), "day_utc must be a date")
    try:
        instant(obj["day_utc"] + "T00:00:00+00:00")
    except ValueError as err:
        raise Invalid(f"day_utc: {err}") from None
    need(subject(obj["kind"], obj["value"], demo) == obj["value"], "value is not in its standard form")
    return obj


VERDICTS = ("harmful", "harmless", "unsure")


def check_cases(obj, demo=False):
    """What others reported and nobody has decided yet. Nothing says who reported it."""
    need(isinstance(obj, dict) and set(obj) == {"cases"} and isinstance(obj["cases"], list) and len(obj["cases"]) <= 50, "bad list of cases")
    for c in obj["cases"]:
        need(isinstance(c, dict) and set(c) == {"record", "kind", "value", "reason", "day", "sites"}, "bad case fields")
        need(isinstance(c["record"], str) and re.fullmatch(r"CND-\d{4}-\d{6,9}", c["record"]), "bad record number")
        need(c["reason"] in REASONS and c["sites"] in ("one", "several", "many"), "bad case")
        need(isinstance(c["day"], str) and re.fullmatch(r"\d{4}-\d\d-\d\d", c["day"]), "bad day")
        need(subject(c["kind"], c["value"], demo) == c["value"], "bad case value")
    return obj["cases"]


def check_indicator(obj, demo=False):
    need(isinstance(obj, dict) and set(obj) == {"id", "kind", "value", "reason", "expires"}, "bad indicator fields")
    need(type(obj["id"]) is int and obj["id"] > 0, "bad indicator id")
    need(obj["reason"] in REASONS, "bad indicator reason")
    need(subject(obj["kind"], obj["value"], demo) == obj["value"], "bad indicator value")
    try:
        instant(obj["expires"])
    except ValueError as err:
        raise Invalid(f"indicator expiry: {err}") from None
    return obj


def new_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    b64 = lambda b: base64.b64encode(b).decode()
    return b64(key.private_bytes_raw()), b64(key.public_key().public_bytes_raw())


def sign(private, serial, issued, checks, indicators):
    """Version 1 update, still sent to installed 0.2 clients."""
    return seal(private, {"schema": 1, "serial": serial, "issued": stamp(issued), "expires": stamp(issued + FRESH),
                          "checks": checks, "indicators": indicators})


def seal(private, body):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    text = json.dumps(body, sort_keys=True, separators=(",", ":"))
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private))
    return {"body": text, "signature": base64.b64encode(key.sign(text.encode())).decode()}


def public_of(private):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private))
    return base64.b64encode(key.public_key().public_bytes_raw()).decode()


def check_v1(body, demo=False):
    need(isinstance(body, dict) and set(body) == {"schema", "serial", "issued", "expires", "checks", "indicators"}
         and body["schema"] == 1, "update has unknown fields")
    need(type(body["serial"]) is int, "bad serial")
    need(isinstance(body["checks"], list) and isinstance(body["indicators"], list)
         and len(body["checks"]) <= 200 and len(body["indicators"]) <= 50000, "update is too large")
    for c in body["checks"]:
        parse_check(c)
    for i in body["indicators"]:
        check_indicator(i, demo)
    return body


def verify(envelope, public, now, last_serial=0, last_issued="", demo=False, channel=None, what="records"):
    """Return the update body, or refuse it. Nothing inside is parsed before the signature is checked.

    With a channel, only a version 2 update for that channel is accepted. Without one, only version 1.
    Instructions for the AI model, version 3, and guidance for the detector, version 4, come in updates of their own.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from . import guidance, packs, records
    try:
        need(isinstance(envelope, dict) and set(envelope) == {"body", "signature"}, "update has the wrong shape")
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public, validate=True)).verify(
            base64.b64decode(envelope["signature"], validate=True), envelope["body"].encode())
        body = json.loads(envelope["body"])
        if what == "instructions":
            body = packs.check_update(body)
        elif what == "detector":
            body = guidance.check_update(body, strict=False)
        else:
            body = records.check_update(body, demo) if channel else check_v1(body, demo)
        issued, expires = instant(body["issued"]), instant(body["expires"])
    except InvalidSignature:
        raise Invalid("update signature is wrong") from None
    except (TypeError, AttributeError, KeyError, RecursionError) as err:
        raise Invalid(f"update could not be read ({type(err).__name__})") from None
    except Invalid:
        raise
    except ValueError as err:
        raise Invalid(f"update could not be read ({err})") from None
    need(not channel or body["channel"] == channel, "update is meant for a different group")
    need(body["serial"] >= last_serial and (not last_issued or issued >= instant(last_issued)),
         "update is older than the one already installed")
    need(issued <= now + timedelta(hours=1), "update is dated in the future")
    need(now < expires, "update has expired")
    return body
