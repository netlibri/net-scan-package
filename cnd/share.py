# SPDX-License-Identifier: GPL-3.0-or-later
"""Capacity that this machine lends: replaying behaviour patterns on recorded public traffic.

A service of its own does this, and it cannot read the traffic seen here. It gets numbers from the central service, never commands, and
gives back a fingerprint of what it found. The limits are the ones in Settings, and everything else on the machine goes first."""
import hashlib
import json
import lzma
import multiprocessing
import os
import resource
import sqlite3
from datetime import datetime
from functools import lru_cache
from ipaddress import ip_address, ip_network
from pathlib import Path

from . import config, hubclient, model, records
from .live import pattern_query
from .policy import _keys, need

TRAFFIC = Path(__file__).parent / "data" / "traffic.json.xz"
CONDITIONS = ("many_login_connections", "many_ports", "many_machines", "large_upload")
LIGHT, MORE = {"cores": 1, "memory": 2}, {"cores": 4, "memory": 8}
MOST_UNITS = 200
POWER = Path("/sys/class/power_supply")


@lru_cache(1)
def recordings():
    return json.loads(lzma.decompress(TRAFFIC.read_bytes()))


@lru_cache(100000)
def inside(ip):
    address = ip_address(ip)
    return any(address in n for n in _home())


@lru_cache(1)
def _home():
    return [ip_network(n) for n in config.PRIVATE]


def replay(body, rows):
    """What the pattern would have flagged. Every hour is looked at as the monitor would have done at its end."""
    db = sqlite3.connect(":memory:")
    try:
        db.create_function("inside", 1, inside, deterministic=True)
        db.execute("CREATE TABLE traffic(hour INTEGER, src TEXT, dest TEXT, port INTEGER, proto TEXT, flows INTEGER, sent INTEGER)")
        db.executemany("INSERT INTO traffic VALUES(?,?,?,?,?,?,?)", ((_hour(r[0]), *r[1:]) for r in rows))
        db.execute("CREATE INDEX hours ON traffic(hour)")
        found = {}
        for (hour,) in db.execute("SELECT DISTINCT hour FROM traffic ORDER BY hour").fetchall():
            for src, dest, n, _, _, port in db.execute(pattern_query(body["condition"], True), (hour - body["window_hours"], hour, body["threshold"])):
                key = (src, dest, port if body["condition"] == "many_machines" else None)
                found[key] = max(n, found.get(key, 0))
        return found
    finally:
        db.close()


@lru_cache(10000)
def _hour(text):
    return int(datetime.fromisoformat(text + ":00:00+00:00").timestamp()) // 3600


def fingerprint():
    """Names the recordings, because another version of them gives other answers."""
    return hashlib.sha256(TRAFFIC.read_bytes()).hexdigest()[:16]


def answer(body):
    """What one pattern finds in every recording, as a short fingerprint."""
    found = [sorted(([*map(str, k)], n) for k, n in replay(body, r["rows"]).items()) for r in recordings()]
    return hashlib.sha256(json.dumps(found).encode()).hexdigest()[:16]


def check_work(obj):
    """Only patterns that we know how to measure, as numbers."""
    _keys(obj, "work", ("week", "recordings", "units"))
    need(isinstance(obj["units"], list) and 1 <= len(obj["units"]) <= MOST_UNITS, "bad number of units")
    for u in obj["units"]:
        _keys(u, "unit", ("n", "body"))
        need(type(u["n"]) is int and isinstance(u["body"], dict) and u["body"].get("condition") in CONDITIONS, "bad unit")
        records.check_body("behaviour", u["body"])
    return obj


def on_battery():
    """Whether a laptop runs on its battery."""
    try:
        return any((p / "online").read_text().strip() == "0" for p in POWER.iterdir() if (p / "type").read_text().strip() == "Mains")
    except OSError:
        return False


def fits(lend):
    """What is really lent: never more than this machine has."""
    return min(lend["cores"], os.cpu_count() or 1), min(lend["memory"], int(model.memory() / 1e9 + 0.5))


def offers():
    """The choices of the setup. Each leaves at least half of the machine alone."""
    cores, memory = fits({"cores": 10**6, "memory": 10**6})
    out = [LIGHT] if cores >= 2 and memory >= 4 else []
    half = {"cores": cores // 2, "memory": memory // 2}
    return out + ([half] if out and half["cores"] > LIGHT["cores"] and half["memory"] >= LIGHT["memory"] else [])


def _limit(memory):
    resource.setrlimit(resource.RLIMIT_AS, (memory, memory))


def compute(units, cores, memory):
    """Answers by number. Runs on so many cores, and all processes together stay below the memory in GB."""
    if hasattr(os, "sched_setscheduler"):
        os.sched_setscheduler(0, os.SCHED_IDLE, os.sched_param(0))
        os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[-cores:])
    several = max(1, min(cores, memory, len(units)))
    with multiprocessing.get_context("spawn").Pool(several, _limit, (memory * 10**9 // several,)) as pool:
        return {str(u["n"]): a for u, a in zip(units, pool.map(answer, [u["body"] for u in units], chunksize=1))}


def run(cfg):
    """Ask for work once and do it. Returns a sentence about what happened."""
    if cfg["lend"]["cores"] == 0:
        return "Nothing is lent. You can change that in Settings."
    if cfg["sharing"] != "contribute" or not hubclient.credential():
        return "Lending starts once you contribute and the administrator has approved you."
    if on_battery():
        return "This machine runs on its battery, so it does no shared work now."
    try:
        work = hubclient.work(cfg)
    except hubclient.Refused as err:
        if err.status in (403, 404):
            return "The central service has no work for this machine."
        raise
    if not work.get("units"):
        return "There is no shared work now."
    check_work(work)
    if work["recordings"] != fingerprint():
        return "The shared work needs another version of NetLibri."
    points = hubclient.done(cfg, {"week": work["week"], "answers": compute(work["units"], *fits(cfg["lend"]))})
    return f"Finished {len(work['units'])} tests. The central service " + ("found them right." if points else "found a wrong answer.")
