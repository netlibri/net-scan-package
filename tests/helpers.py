# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic builders shared by the tests. All addresses are documentation ranges."""
import copy
import json
from datetime import datetime, timezone

from cnd import engine, policy
from cnd.store import Store

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
SITE = {"schema": 1, "site": "t", "sensors": ["gw-1", "gw-2"],
        "activities": {"inventory": {"signature_ids": [9900001]}}}
CHECK = {"schema": 1, "check_id": "inventory-scope", "revision": 1, "state": "active",
         "title": "t", "activity": "inventory",
         "compare": ["destination", "port", "protocol", "time"],
         "window_minutes": 60, "max_events": 1000, "expires": "2027-12-31T00:00:00+00:00"}


def approvals(**over):
    grant = {"id": "CHG-1", "activity": "inventory", "sources": ["192.0.2.1"],
             "destinations": ["198.51.100.0/29"], "ports": [443], "protocol": "TCP",
             "start": "2026-12-08T09:00:00+00:00", "end": "2026-12-08T10:00:00+00:00"}
    top = {"schema": 1, "snapshot": "s1", "sensors": ["gw-1", "gw-2"],
           "records_cover": {"start": "2026-12-08T00:00:00+00:00", "end": "2026-12-09T00:00:00+00:00"}}
    for k in list(over):
        if k in top:
            top[k] = over.pop(k)
    grant.update(over)
    top["approvals"] = [grant]
    return top


def alert(minute=0, dest="198.51.100.1", **over):
    row = {"timestamp": f"2026-12-08T09:{minute:02}:00.000000+0000", "event_type": "alert",
           "flow_id": 100 + minute, "src_ip": "192.0.2.1", "src_port": 40000 + minute,
           "dest_ip": dest, "dest_port": 443, "proto": "TCP",
           "alert": {"gid": 1, "signature_id": 9900001, "signature": "inventory"}}
    row.update(over)
    return {k: v for k, v in row.items() if v is not None}


def write(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def go(db, files, grants=None, checks=None, sensor="gw-1", site=None, now=NOW, community=(), **kw):
    """Each call opens the state afresh, as a restarted process would."""
    with Store(db) as store:
        return engine.run(store, [str(f) for f in files], sensor,
                          policy.parse_site(copy.deepcopy(site or SITE)),
                          policy.parse_approvals(copy.deepcopy(grants)) if grants else None,
                          [policy.parse_check(copy.deepcopy(c)) for c in (checks if checks is not None else [CHECK])],
                          community=[policy.parse_check(copy.deepcopy(c)) for c in community], now=now, **kw)


def exceptions(report):
    return [x for f in report["findings"] for x in f["exceptions"]]
