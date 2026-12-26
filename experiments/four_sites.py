# SPDX-License-Identifier: GPL-3.0-or-later
"""Four isolated sites and one reviewed update, using invented records only.

Each site has its own directory and state. The `exchange` directory is the only shared place.
The withheld check at B is contrived, so this shows mechanics and says nothing about real benefit.
Run: python3 -m experiments.four_sites [OUTPUT_DIRECTORY]
"""
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cnd import engine, eve, exchange, policy
from cnd.store import Store

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
DAY = datetime(2026, 12, 22, tzinfo=timezone.utc)

# What Site B already had: it looks only at the time of an inventory run.
OLD = {"schema": 1, "check_id": "inventory-hours", "revision": 1, "state": "active",
       "title": "Inventory activity outside its approved hours", "activity": "inventory", "compare": ["time"],
       "window_minutes": 60, "max_events": 100000, "expires": "2027-12-31T00:00:00+00:00"}


def row(minutes, src, dest, sid, port=443):
    t = DAY + timedelta(minutes=minutes)
    return {"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%f+0000"), "event_type": "alert", "flow_id": 7000 + minutes,
            "src_ip": src, "src_port": 50000 + minutes % 1000, "dest_ip": dest, "dest_port": port, "proto": "TCP",
            "alert": {"gid": 1, "signature_id": sid, "signature": "site-specific scanner name"}}


class SiteDir:
    def __init__(self, root, name, net, sid, port, approved, seen, start=540):
        self.dir, self.name, self.net, self.sid, self.port = root / name, name, net, sid, port
        self.dir.mkdir(parents=True)
        self.source = f"{net}.5"
        rows = [row(start + i, self.source, f"{net}.{h}", sid, port) for i, h in enumerate(seen)]
        self.log = self.dir / "eve.json"
        self.log.write_text("".join(json.dumps(r) + "\n" for r in rows))
        self.site = policy.parse_site({"schema": 1, "site": name, "sensors": [f"sensor-{name}"],
                                       "activities": {"inventory": {"signature_ids": [sid]}}})
        self.grants = {"schema": 1, "snapshot": f"changes-{name}", "sensors": [f"sensor-{name}"],
                       "records_cover": {"start": DAY.isoformat(), "end": (DAY + timedelta(days=1)).isoformat()},
                       "approvals": [{"id": f"CHG-{name}", "activity": "inventory", "sources": [self.source],
                                      "destinations": [f"{net}.{h}" for h in approved], "ports": [port],
                                      "protocol": "TCP", "start": (DAY + timedelta(hours=9)).isoformat(),
                                      "end": (DAY + timedelta(hours=10)).isoformat()}]}

    def run(self, local=(), community=(), grants=True, state="state.db", files=True, period=False):
        span = {"since": DAY, "until": DAY + timedelta(days=1)} if period else {}
        with Store(self.dir / state) as store:
            return engine.run(store, [str(self.log)] if files else [], f"sensor-{self.name}", self.site,
                              policy.parse_approvals(self.grants) if grants else None,
                              [policy.parse_check(c) for c in local], [policy.parse_check(c) for c in community],
                              now=NOW, **span)


def flagged(report):
    return sorted(x["destination"] for f in report["findings"] for x in f["exceptions"]
                  if x["status"] == "review_required")


def told(report):
    return sorted(x["destination"] for n in report["notifications"] for x in n["exceptions"])


def simulate(root):
    shared = root / "exchange"
    shared.mkdir(parents=True)
    out, ok = {}, {}

    # A finds the exception with a check it wrote itself, labels it, and proposes the general pattern.
    a = SiteDir(root, "a", "10.61.7", 8800001, 8443, (21, 22, 23, 24), (21, 22, 23, 24, 99))
    own = dict(OLD, check_id="local-scope", title="Local scope check", compare=["destination", "port", "time"])
    first = a.run([own])
    [x] = [x for f in first["findings"] for x in f["exceptions"]]
    with Store(a.dir / "state.db") as store:
        store.label(x["id"], "suspicious", "Seen on warehouse-pc", NOW)
    finding = a.run([own])["findings"][0]
    sighting = exchange.report(finding, finding["exceptions"][0], "local")
    proposal = exchange.proposal("inventory-scope", "inventory", ["destination", "port", "protocol", "time"])
    (shared / "proposal.json").write_text(json.dumps(proposal, indent=2))
    outbound = "".join(p.read_text() for p in shared.iterdir())
    private = ["10.61.7", "8800001", "8443", "CHG-a", "sensor-a", "warehouse", "changes-a", "scanner name", "2026-12-22"]
    out["A"] = {"found": flagged(first), "files_leaving_site": sorted(p.name for p in shared.iterdir())}
    ok["A: only the pattern and invented examples leave"] = (
        out["A"]["files_leaving_site"] == ["proposal.json"] and not any(p in outbound for p in private))

    # A maintainer reruns the invented examples and writes the definition.
    rule = exchange.review(json.loads((shared / "proposal.json").read_text()),
                           "Inventory activity beyond its approved scope")
    (shared / "inventory-scope.r1.json").write_text(json.dumps(rule, indent=2))
    load = lambda n: json.loads((shared / n).read_text())

    # B replays yesterday with old rules, then with the update. The approval snapshot is unchanged.
    # .77 is the overlooked host. .31 is a legitimate new server that nobody added to the approval.
    # .77 was contacted twice, and .22 was scanned after hours, which the old check already finds.
    b = SiteDir(root, "b", "172.20.4", 7700009, 443, (21, 22, 23), (21, 77, 22, 31, 23, 77))
    with b.log.open("a") as log:
        log.write(json.dumps(row(11 * 60, b.source, "172.20.4.22", b.sid)) + "\n")
    truth = {"172.20.4.77", "172.20.4.22"}  # Used for scoring only.
    old = b.run([OLD])
    updated = b.run([OLD], [load("inventory-scope.r1.json")])
    again = b.run([OLD], [load("inventory-scope.r1.json")])
    control = b.run([dict(own, check_id="own-scope")], state="control.db")
    gained = set(told(updated))
    # The same exception under two checks is one thing for the operator to look at.
    before, after = set(flagged(old)), set(flagged(old)) | set(flagged(updated))
    out["B"] = {
        "old_rules_find": sorted(before), "update_adds": sorted(after - before),
        "useful_additions": sorted((after - before) & truth), "unnecessary_additions": sorted((after - before) - truth),
        "notified_after_update": sorted(gained), "notified_on_rerun": told(again),
        "control_local_scope_check_without_community": flagged(control),
        "gain_over_control": sorted(after - set(flagged(control)))}
    ok["B: update reveals the destination once"] = (
        "172.20.4.77" not in before and told(updated) == ["172.20.4.31", "172.20.4.77"] and told(again) == [])

    # C has a valid approval for everything.
    c = SiteDir(root, "c", "192.168.88", 6600004, 443, (21, 22, 23), (21, 22, 23))
    r = c.run([OLD], [load("inventory-scope.r1.json")])
    out["C"] = {"statuses": sorted({f["status"] for f in r["findings"]}), "notifications": len(r["notifications"])}
    ok["C: visible and quiet"] = out["C"] == {"statuses": ["authorised"], "notifications": 0} and len(r["findings"]) == 2

    # D loses the approval, then the historical records.
    d = SiteDir(root, "d", "10.200.1", 5500002, 443, (21, 22), (21, 22, 90))
    r1 = d.run((), [load("inventory-scope.r1.json")], grants=False)
    with Store(d.dir / "gone.db") as store:
        store.add(eve.read(d.log, "sensor-d").events, NOW)
        store.prune(DAY + timedelta(days=1), NOW)
    r2 = d.run((), [load("inventory-scope.r1.json")], state="gone.db", files=False, period=True)
    out["D"] = {"without_approval": [f["status"] for f in r1["findings"]],
                "reasons": sorted({q for f in r1["findings"] for x in f["exceptions"] for q in x["reasons"]}),
                "without_history": r2["coverage"]["history"], "detail": r2["coverage"]["history_detail"]}
    ok["D: uncertainty is explicit"] = (out["D"]["without_approval"] == ["insufficient_evidence"]
                                        and out["D"]["without_history"] == "insufficient_history")

    # Matches caused by the update come back as echoes. They add no independent site.
    def echo(site, report):
        f = next(f for f in report["findings"] if f["check"] == "inventory-scope" and f["exceptions"])
        origin = next(k["origin"] for k in report["checks"] if k["check"] == f["check"])
        return site, exchange.report(f, dict(f["exceptions"][0], label="suspicious"), origin)
    received = [("a", sighting), ("a", sighting), echo("b", updated)]
    out["confirmations"] = {"reports": len(received), "independent_sites": exchange.independent_sites(received)}
    ok["Community matches are not fresh confirmations"] = out["confirmations"]["independent_sites"] == 1

    # Withdraw, then publish a corrected revision.
    (shared / "inventory-scope.r2.json").write_text(json.dumps(dict(rule, revision=2, state="withdrawn"), indent=2))
    pulled = b.run([OLD], [load("inventory-scope.r2.json")])
    try:
        b.run([OLD], [load("inventory-scope.r1.json")])
        rollback = "accepted"
    except policy.Invalid as err:
        rollback = f"refused: {err}"
    with Store(b.dir / "state.db") as store:
        trail = [(h["check_revision"], h["revision"], h["status"]) for h in store.history()
                 if h["check_id"] == "inventory-scope" and h["dest_ip"] == "172.20.4.77"]
        journal = [j["kind"] for j in store.db.execute("SELECT kind FROM journal ORDER BY id")]
    fixed = dict(rule, revision=3, compare=["destination", "time"], title="Inventory activity beyond approved hosts")
    (shared / "inventory-scope.r3.json").write_text(json.dumps(fixed, indent=2))
    restored = b.run([OLD], [load("inventory-scope.r3.json")])
    out["withdrawal"] = {
        "findings_from_withdrawn_check": sum(f["check"] == "inventory-scope" for f in pulled["findings"]),
        "old_check_still_finds": flagged(pulled), "exceptions_closed": len(pulled["exceptions_closed"]),
        "notifications": len(pulled["notifications"]), "return_to_revision_1": rollback, "audit_trail_for_77": trail,
        "journal": journal, "after_revision_3": told(restored),
        "marked_reopened": [n["reopened"] for n in restored["notifications"]]}
    w = out["withdrawal"]
    ok["Withdrawal closes findings and keeps the audit history"] = (
        w["findings_from_withdrawn_check"] == 0 and w["old_check_still_finds"] == ["172.20.4.22"]
        and sorted(t[2] for t in trail) == ["check_withdrawn"] * 2 + ["review_required"] * 2)
    ok["A withdrawn check cannot be rolled back"] = rollback.startswith("refused")
    out["required_results"] = ok
    return out


if __name__ == "__main__":
    if len(sys.argv) > 1:
        target = Path(sys.argv[1])
        result = simulate(target)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            result = simulate(Path(tmp))
    print(json.dumps(result, indent=2))
    sys.exit(not all(result["required_results"].values()))
