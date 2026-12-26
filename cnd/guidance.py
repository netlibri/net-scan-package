# SPDX-License-Identifier: GPL-3.0-or-later
"""What the central service sends for the pattern detector: one set of limits, and patterns of harmful behaviour.

Both are plain numbers. They travel in a signed update of their own, because an older program refuses a whole update of records
if one of them has a form it does not know. The service signs only what it knows in full. A client leaves out what it does not know."""
import re
from datetime import datetime, timezone

from . import patterns, records
from .eve import instant
from .policy import Invalid, _keys, need

# The lowest and highest value a limit can take, so that no update can switch the detector off or flood the user.
RANGES = {"learn_days": (3, 30), "fan_out": (10, 200), "ports": (30, 1000), "unanswered": (20, 100), "beats": (5, 30), "regular": (50, 98),
          "hours": (1, 12), "restless": (1, 50), "restless_hours": (2, 24), "roaming": (3, 100), "failed_names": (5, 500), "asked": (10, 1000),
          "silent": (5, 500), "upload": (1_000_000, 10_000_000_000)}
PERCENT = ("unanswered", "regular")  # Fractions inside the detector, whole percentages on the way.
DAYS = 180   # Longest life before a person renews it.
MOST = 200   # Patterns in one update.
PATTERN = {"port": (1, 65535), "every_from": (1, 86400), "every_to": (1, 86400), "hours": (1, 24)}
TYPES = ("detector_limits", "detector_pattern")
_VERSIONED = ("id", "version", "valid_until")


def _whole(value, low, high, what):
    need(type(value) is int and low <= value <= high, f"{what} has to be a whole number from {low} to {high}")


def sent(limits):
    """Limits as the detector holds them, in the form they travel in."""
    return {k: round(v * 100) if k in PERCENT else v for k, v in limits.items()}


def used(limits):
    """The other way round."""
    return {k: v / 100 if k in PERCENT else v for k, v in limits.items()}


def check_limits(body):
    """Return the text that identifies the subject, or refuse the set. A limit that is not named keeps its built-in value."""
    _keys(body, "limits", ("detector", "limits"))
    _whole(body["detector"], 1, 10**6, "the version of the detector")
    values = body["limits"]
    need(isinstance(values, dict) and values and set(values) <= set(RANGES), "limits has a name outside the approved list, or none")
    for k, v in values.items():
        _whole(v, *RANGES[k], k.replace("_", " "))
    whole = sent(patterns.LIMITS) | values
    need(whole["restless_hours"] >= whole["hours"], "restless hours cannot be less than hours")
    return f"detector_limits {body['detector']}"


def check_pattern(body):
    _keys(body, "pattern", ("kind", "unnamed", *PATTERN))
    need(body["kind"] == "regular_calls", "the kind of pattern has a value outside the approved list")
    need(type(body["unnamed"]) is bool, "unnamed has to be true or false")
    for k, limits in PATTERN.items():
        _whole(body[k], *limits, k.replace("_", " "))
    need(body["every_from"] <= body["every_to"], "the shortest gap cannot be longer than the longest")
    return (f"detector_pattern port {body['port']} every {body['every_from']} to {body['every_to']} s for {body['hours']} h"
            + (" without a name" if body["unnamed"] else ""))


SEEN = {"port": (1, 65535), "every": (1, 86400), "hours": (1, 24), "even": (0, 100)}


def check_seen(obj):
    """How a program behaved, sent after a report about its address: whole numbers, and whether the address had a name."""
    _keys(obj, "behaviour", ("schema", "report", "unnamed", *SEEN))
    need(obj["schema"] == 1, "unsupported format")
    _whole(obj["report"], 1, 10**12, "report")
    need(type(obj["unnamed"]) is bool, "unnamed has to be true or false")
    for k, limits in SEEN.items():
        _whole(obj[k], *limits, k)
    return obj


CHECKS = dict(zip(TYPES, (check_limits, check_pattern)))


def _versioned(item, check):
    need(isinstance(item, dict) and all(k in item for k in _VERSIONED), "a part of the update is not complete")
    records.serial(item["id"])
    _whole(item["version"], 1, 10**6, "version")
    records.day(item["valid_until"])
    check({k: v for k, v in item.items() if k not in _VERSIONED})


def _known(item, check):
    try:
        _versioned(item, check)
        return True
    except (Invalid, ValueError, TypeError, KeyError, AttributeError):
        return False


def check_update(body, strict=True):
    """What the service signs for a channel. A client is not strict: it leaves out parts it does not know, but never uses half a set of limits."""
    _keys(body, "update", ("schema", "channel", "serial", "issued", "expires", "limits", "patterns"))
    need(body["schema"] == 4, "unsupported update format")
    need(isinstance(body["channel"], str) and body["channel"] in records.CHANNELS, "channel has a value outside the approved list")
    _whole(body["serial"], 1, 10**12, "serial")
    instant(body["issued"]), instant(body["expires"])
    need(isinstance(body["patterns"], list) and len(body["patterns"]) <= MOST, f"an update holds {MOST} patterns at most")
    if strict:
        if body["limits"] is not None:
            _versioned(body["limits"], check_limits)
        for p in body["patterns"]:
            _versioned(p, check_pattern)
        return body
    limits = body["limits"] if body["limits"] is not None and _known(body["limits"], check_limits) else None
    return {**body, "limits": limits, "patterns": [p for p in body["patterns"] if _known(p, check_pattern)]}


# On the user's machine
def install(live, body, have):
    live.set("detector_" + body["channel"], {k: body[k] for k in ("serial", "issued", "limits", "patterns")} | {"have": have})


def forget(live, channels=("public", "testers")):
    for channel in channels:
        live.set("detector_" + channel, None)


def current(live):
    """(limits or None, patterns) to use now. A tester's limits come first. Nothing is used after its end date."""
    limits, found = None, {}
    lasting = lambda item: records.day(item["valid_until"]) > datetime.now(timezone.utc)
    for channel in ("public", "testers"):  # The later one wins.
        held = live.get("detector_" + channel) or {}
        one = held.get("limits")
        if one and one["detector"] == patterns.VERSION and lasting(one):
            limits = one
        found |= {p["id"]: p for p in held.get("patterns", ()) if lasting(p)}
    return limits, [found[k] for k in sorted(found)]


def hand_over(live, learner):
    """Give the detector what applies now. It reads its limits again only if something changed."""
    limits, found = current(live)
    new = limits and {"detector": limits["detector"], "limits": used(limits["limits"])}
    if new != learner.get("central"):
        learner.install(new)
    slim = [{k: v for k, v in p.items() if k != "valid_until"} for p in found]
    if slim != learner.get("patterns", []):
        learner.set("patterns", slim)
        learner.changed()


def name(limits):
    return f"{limits['id']} version {limits['version']}" if limits else "built in"


def words(body):
    """A pattern in one sentence."""
    gap = lambda s: f"{s // 60} minutes" if s >= 120 and s % 60 == 0 else f"{s} seconds"
    return (f"A machine calls an {'address without a name' if body['unnamed'] else 'outside address'} on port {body['port']} every "
            f"{gap(body['every_from'])} to {gap(body['every_to'])}, during {body['hours']} hours or more of a day")
