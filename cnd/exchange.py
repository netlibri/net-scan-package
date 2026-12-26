# SPDX-License-Identifier: GPL-3.0-or-later
"""Build outbound community content from closed fields only. This module never sends anything."""
import uuid
from datetime import date

from .policy import ACTIVITIES, DIMENSIONS, Invalid, assess, name, need, parse_approvals, parse_check
from .store import LABELS

CONDITIONS = {"destination_outside_scope": "outside_approved_assets", "port_outside_scope": "outside_approved_ports",
              "protocol_outside_scope": "outside_approved_protocol", "outside_approved_time": "outside_approved_time",
              "no_approval_for_source": "no_approval_for_source"}
BANDS = ((1, 5, "1-5"), (6, 50, "6-50"), (51, 10**9, "over-50"))
CHOICES = {"activity": ACTIVITIES, "condition": tuple(CONDITIONS.values()), "count_band": tuple(b[2] for b in BANDS),
           "assessment": LABELS, "impact": ("low", "medium", "high", "unknown"), "evidence": ("policy_comparison",),
           "origin": ("local_observation", "community_match")}


def report(finding, exception, origin, impact="unknown"):
    """Preview of a sighting report. Needs an operator label, and carries no address, name, time or free text."""
    need(exception["label"] is not None, "label the exception before preparing a report")
    condition = next((CONDITIONS[r] for r in exception["reasons"] if r in CONDITIONS), None)
    need(condition is not None, "missing evidence cannot be reported as an observation")
    out = {"schema": 1, "report_id": str(uuid.uuid4()), "rule": finding["check"], "revision": finding["check_revision"],
           "day_utc": exception["first"][:10], "activity": finding["activity"], "condition": condition,
           "count_band": next(b for low, high, b in BANDS if low <= exception["events"] <= high),
           "assessment": exception["label"], "impact": impact, "evidence": "policy_comparison",
           "origin": "community_match" if origin == "community" else "local_observation"}
    return validate_report(out)


def validate_report(obj):
    """The same closed list is applied by the sender and the receiver."""
    need(isinstance(obj, dict) and set(obj) == {"schema", "report_id", "rule", "revision", "day_utc", *CHOICES},
         "report fields do not match the approved list")
    for key, allowed in CHOICES.items():
        need(obj[key] in allowed, f"{key} has a value outside the approved list")
    try:
        need(str(uuid.UUID(obj["report_id"])) == obj["report_id"], "report_id must be a random reference")
        need(date.fromisoformat(obj["day_utc"]).isoformat() == obj["day_utc"], "day_utc must be a date")
    except (ValueError, TypeError, AttributeError) as err:
        raise Invalid(f"report: {err}") from None
    name(obj["rule"], "rule")
    need(obj["schema"] == 1 and type(obj["revision"]) is int and 0 < obj["revision"] <= 10**6, "bad revision")
    return obj


def proposal(check_id, activity, compare):
    """A general pattern with invented examples. Nothing here is derived from a local record."""
    need(activity in ACTIVITIES and compare and set(compare) <= set(DIMENSIONS), "pattern uses unknown choices")
    invented = {"approved": {"sources": ["192.0.2.10"], "destinations": ["198.51.100.10", "198.51.100.11"],
                             "ports": [443], "protocol": "TCP", "start": "2000-01-01T00:00:00+00:00",
                             "end": "2000-01-01T01:00:00+00:00"},
                "examples": [
                    {"destination": "198.51.100.10", "time": "2000-01-01T00:10:00+00:00", "expect": "authorised"},
                    {"destination": "203.0.113.10", "time": "2000-01-01T00:11:00+00:00", "expect": "review_required"},
                    {"destination": "198.51.100.11", "time": "2000-01-01T00:12:00+00:00", "approval": "withheld",
                     "expect": "insufficient_evidence"}]}
    return {"schema": 1, "check_id": check_id, "activity": activity, "compare": list(compare), "invented": invented}


def review(prop, title):
    """Maintainer step in the simulation: rerun the invented examples, then build the definition."""
    need(set(prop) == {"schema", "check_id", "activity", "compare", "invented"}, "unexpected proposal fields")
    grant = dict(prop["invented"]["approved"], id="example", activity=prop["activity"])
    snapshot = parse_approvals({"schema": 1, "snapshot": "example", "sensors": ["example"],
                                "records_cover": {"start": grant["start"], "end": grant["end"]}, "approvals": [grant]})
    seen = set()
    for e in prop["invented"]["examples"]:
        event = {"sensor": "example", "activity": prop["activity"], "ts": e["time"], "src_ip": "192.0.2.10",
                 "dest_ip": e["destination"], "dest_port": 443, "proto": "TCP"}
        got = assess(event, None if e.get("approval") == "withheld" else snapshot, prop["compare"])[0]
        need(got == e["expect"], f"example expected {e['expect']} but gave {got}")
        seen.add(got)
    need(len(seen) == 3, "a suspicious, an authorised and a missing-context example are all required")
    check = {"schema": 1, "check_id": prop["check_id"], "revision": 1, "state": "active", "title": title,
             "activity": prop["activity"], "compare": prop["compare"], "window_minutes": 60, "max_events": 100000,
             "expires": "2027-12-31T00:00:00+00:00"}
    parse_check(check)
    return check


def independent_sites(received):
    """Count sites, not reports. A match caused by our own update confirms the rule ran, nothing more.

    `origin` is stated by the sender, so a dishonest site can still lie. Enrolment has to limit that.
    """
    return len({site for site, r in received
                if validate_report(r)["origin"] == "local_observation"
                and r["assessment"] in ("suspicious", "confirmed_malicious_here")})
