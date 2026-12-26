# SPDX-License-Identifier: GPL-3.0-or-later
"""One review run: read, retain, assess every retained event, group, then notify once."""
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from . import eve
from .eve import instant, stamp
from .policy import AUTHORISED, INSUFFICIENT, REVIEW, Invalid, assess, name
from .store import QUIET

CAUTION = ("No finding is not evidence that the network is safe. Only alerts written to these files and mapped to "
           "a check were assessed. Encrypted payloads, unmonitored paths and dropped packets are not visible here.")
WITHDRAWN = "check_withdrawn"


def _id(*parts):
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:16]


def _window(ts, minutes):
    """Fixed windows aligned to UTC midnight, so a late record cannot move a group's boundary."""
    when = instant(ts)
    midnight = when.replace(hour=0, minute=0, second=0, microsecond=0)
    start = midnight + timedelta(minutes=(when - midnight) // timedelta(minutes=minutes) * minutes)
    return start, min(start + timedelta(minutes=minutes), midnight + timedelta(days=1))


def _assess_check(store, check, site, approvals, now, span):
    """Add an assessment revision only where the result differs from the last one."""
    sids = sorted(site.activities.get(check.activity, ()))
    marks = ",".join("?" * len(sids))
    rows = [dict(r, activity=check.activity) for r in store.db.execute(
        f"SELECT * FROM events WHERE sid IN ({marks}) AND ts>=? AND ts<? ORDER BY ts, occurrence LIMIT ?",
        (*sids, *span, check.max_events))]
    total = store.db.execute(f"SELECT COUNT(*) FROM events WHERE sid IN ({marks}) AND ts>=? AND ts<?",
                             (*sids, *span)).fetchone()[0]
    prior, new, changed, kept = store.latest(check.check_id), [], [], set()
    for row in rows:
        old = prior.get(row["occurrence"])
        if check.state == "withdrawn":
            if old is None:
                continue
            result = (WITHDRAWN, (), None, ())
        else:
            result = assess(row, approvals, check.compare)
        if (approvals is None and old is not None and old["check_revision"] == check.revision
                and old["status"] in (AUTHORISED, REVIEW)):
            if check.state == "active":
                kept.add(row["occurrence"])  # Losing the records does not undo a comparison already made.
                continue
        status, reasons, approval, notes = result
        body = (status, json.dumps(reasons), approval, json.dumps(notes))
        if old is not None and (old["status"], old["reasons"], old["approval"], old["notes"]) == body:
            continue
        new.append((row["occurrence"], check.check_id, old["revision"] + 1 if old else 1, check.revision, *body,
                    approvals.digest if approvals else None, stamp(now)))
        if old is not None and old["status"] != status:
            changed.append({"check": check.check_id, "occurrence": row["occurrence"], "file": row["file"],
                            "line": row["line"], "from": old["status"], "to": status})
    store.assess(new)
    return changed, kept, total - len(rows)


def _findings(store, check, site, kept, labels):
    """Group from event content. Every exceptional destination keeps its own evidence list."""
    groups = defaultdict(list)
    latest = store.latest(check.check_id)
    sids = site.activities.get(check.activity, ())
    for row in store.db.execute("SELECT * FROM events ORDER BY ts, occurrence"):
        a = latest.get(row["occurrence"])
        if a is None or a["status"] == WITHDRAWN or row["sid"] not in sids:
            continue
        start, end = _window(row["ts"], check.window_minutes)
        groups[(row["sensor"], row["src_ip"], stamp(start), stamp(end))].append((row, a))
    findings = []
    for (sensor, source, start, end), members in sorted(groups.items()):
        group = _id(sensor, check.check_id, check.activity, source, start, end)
        split, seen, notes = defaultdict(list), {}, set()
        for row, a in members:
            notes.update(json.loads(a["notes"]))
            if row["occurrence"] in kept:
                notes.add("assessed_with_earlier_approval_records")
            where = (row["dest_ip"], row["dest_port"], row["proto"])
            seen.setdefault(where, Counter())[a["status"]] += 1
            if a["status"] != AUTHORISED:
                split[(a["status"], *where)].append((row, a))
        items = []
        for (status, ip, port, proto), found in split.items():
            key = _id(group, status, ip, port, proto)
            label = labels.get(key)
            items.append({
                "id": key, "status": status, "destination": ip, "port": port, "protocol": proto,
                "reasons": sorted({r for _, a in found for r in json.loads(a["reasons"])}),
                "closest_approval": found[0][1]["approval"], "events": len(found),
                "first": found[0][0]["ts"], "last": found[-1][0]["ts"],
                "label": label, "needs_attention": label not in QUIET,
                "evidence": [{"file": r["file"], "line": r["line"], "sha256": r["sha256"], "time": r["ts"],
                              "flow_id": r["flow_id"], "occurrence": r["occurrence"]} for r, _ in found]})
        items.sort(key=lambda x: (x["status"] != REVIEW, x["first"], x["id"]))
        states = {a["status"] for _, a in members}
        findings.append({
            "id": group, "check": check.check_id, "check_revision": check.revision, "title": check.title,
            "status": next(s for s in (REVIEW, INSUFFICIENT, AUTHORISED) if s in states),
            "sensor": sensor, "activity": check.activity, "source": source, "window": {"start": start, "end": end},
            "grouping": f"same sensor, source and activity in one fixed {check.window_minutes}-minute UTC window",
            "events": len(members), "approvals_matched": sorted({a["approval"] for _, a in members
                                                                if a["status"] == AUTHORISED}),
            "destinations": [{"destination": ip, "port": port, "protocol": proto, **count}
                             for (ip, port, proto), count in sorted(seen.items(), key=lambda i: str(i[0]))],
            "exceptions": items, "notes": sorted(notes)})
    return findings


def _notify(store, findings, checks, now):
    """Open each exception once. Several new exceptions in one group make one notification."""
    known = {r["id"]: r for r in store.db.execute("SELECT * FROM exceptions")}
    current, out = set(), []
    told = {}  # record -> check that already reported it, so overlapping checks do not repeat each other
    for f in findings:
        for x in f["exceptions"]:
            if x["status"] == REVIEW and x["id"] in known and known[x["id"]]["state"] == "open":
                told.update((e["occurrence"], f["check"]) for e in x["evidence"])
    for f in findings:
        fresh = []
        for x in f["exceptions"]:
            others = {told.get(e["occurrence"]) for e in x["evidence"]} - {f["check"]}
            x["already_reported_by"] = sorted(others) if None not in others and len(others) else []
            current.add(x["id"])
            old = known.get(x["id"])
            if old is None or old["state"] == "closed":
                seq = old["seq"] + 1 if old else 1
                store.db.execute("INSERT OR REPLACE INTO exceptions VALUES(?,?,'open')", (x["id"], seq))
                store.journal("exception_opened", {"exception": x["id"], "seq": seq, "check": f["check"]}, now)
                if x["needs_attention"] and not x["already_reported_by"]:
                    fresh.append((x, seq))
        if fresh:
            out.append({"id": _id(f["id"], sorted([x["id"], seq] for x, seq in fresh)), "finding": f["id"],
                        "status": f["status"], "reopened": all(seq > 1 for _, seq in fresh),
                        "exceptions": [{k: x[k] for k in ("id", "status", "destination", "port", "reasons")}
                                       for x, _ in fresh]})
            told.update((e["occurrence"], f["check"]) for x, _ in fresh if x["status"] == REVIEW
                        for e in x["evidence"])
    return known, current, out


def _close(store, known, current, still_visible, now):
    """Close an open exception only if its own records are still here and now say otherwise."""
    closed = []
    for key, row in known.items():
        if row["state"] == "open" and key not in current and key in still_visible:
            store.db.execute("UPDATE exceptions SET state='closed' WHERE id=?", (key,))
            store.journal("exception_closed", {"exception": key, "seq": row["seq"]}, now)
            closed.append(key)
    return closed


def _possible_ids(store, check, site):
    """Exception ids that the retained records could produce under this check."""
    out = set()
    for r in store.db.execute("SELECT * FROM events"):
        if r["sid"] in site.activities.get(check.activity, ()):
            start, end = _window(r["ts"], check.window_minutes)
            group = _id(r["sensor"], check.check_id, check.activity, r["src_ip"], stamp(start), stamp(end))
            out |= {_id(group, s, r["dest_ip"], r["dest_port"], r["proto"]) for s in (REVIEW, INSUFFICIENT)}
    return out


def _history(store, since, until):
    """Say what the retained records can support. Completeness is never asserted."""
    if since is None:
        return "period_not_specified", "Give a review period to check whether retained records reach it."
    pruned = store.pruned_before()
    if pruned and stamp(since) < pruned:
        return "insufficient_history", f"Records before {pruned} were removed by local retention."
    row = store.db.execute("SELECT MIN(ts) a, COUNT(*) n FROM events WHERE ts>=? AND ts<?",
                           (stamp(since), stamp(until))).fetchone()
    if not row["n"]:
        return "insufficient_history", "No alert is retained for this period. Quiet and missing look the same."
    return "unverified", f"The first retained alert is at {row['a']}. Earlier silence is unexplained."


def run(store, files, sensor, site, approvals, checks, community=(), now=None, since=None, until=None):
    now = now or datetime.now(timezone.utc)
    name(sensor, "sensor")
    if sensor not in site.sensors:
        raise Invalid(f"sensor {sensor!r} is not listed in the site file")
    if (since is None) != (until is None) or (since and since >= until):
        raise Invalid("give both ends of the review period, in order")
    everything = [(c, "local") for c in checks] + [(c, "community") for c in community]
    if len({c.check_id for c, _ in everything}) != len(everything):
        raise Invalid("two definitions share a check_id")
    for check, origin in everything:
        store.register(check, origin, now)

    readings = [eve.read(path, sensor) for path in files]
    events = [e for r in readings for e in r.events]
    added = store.add(events, now)
    span = (stamp(since), stamp(until)) if since else ("", "9999-99")
    labels = store.labels()
    findings, corrections, states, visible = [], [], [], set()
    for check, origin in everything:
        expired = now >= check.expires and check.state == "active"
        state = {"check": check.check_id, "revision": check.revision, "origin": origin, "not_assessed": 0,
                 "applied": "expired" if expired else check.state}
        states.append(state)
        if expired:
            continue
        changed, kept, state["not_assessed"] = _assess_check(store, check, site, approvals, now, span)
        corrections += changed
        visible |= _possible_ids(store, check, site)
        findings += _findings(store, check, site, kept, labels)
    if since:
        findings = [f for f in findings if f["window"]["end"] > span[0] and f["window"]["start"] < span[1]]
    known, current, notifications = _notify(store, findings, everything, now)
    if since:
        visible = set()  # A partial period cannot show that an older exception is resolved.
    closed = _close(store, known, current, visible, now)

    covered = {s for c, _ in everything if c.state == "active" for s in site.activities.get(c.activity, ())}
    uncovered = Counter(str(e.sid) for e in events if e.sid not in covered)
    other = sum((r.other_types for r in readings), Counter())
    drops = [r.capture_drops for r in readings if r.capture_drops is not None]
    history, detail = _history(store, since, until)
    return {
        "input": {
            "files": [{"file": r.file, "lines": r.lines, "alerts": len(r.events), "skipped": r.skipped,
                       "incomplete_last_line": r.incomplete_last_line} for r in readings],
            "alerts_read": len(events), "new_records": added, "duplicate_records": len(events) - added,
            "skipped_records": sum(len(r.skipped) for r in readings),
            "other_event_types": dict(sorted(other.items()))},
        "coverage": {
            "caution": CAUTION, "alerts_no_check_covers": dict(sorted(uncovered.items())),
            "future_dated_alerts": sum(instant(e.ts) > now + timedelta(minutes=5) for e in events),
            "capture_drops_reported": max(drops) if drops else None,
            "approval_records": approvals.snapshot if approvals else None,
            "history": history, "history_detail": detail},
        "checks": states, "findings": findings, "notifications": notifications,
        "corrections": corrections, "exceptions_closed": sorted(closed)}
