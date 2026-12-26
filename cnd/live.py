# SPDX-License-Identifier: GPL-3.0-or-later
"""Follow the sensor log, summarise traffic, and flag what the settings ask for."""
import gzip
import hashlib
import ipaddress
import json
import os
import random
import secrets
import sqlite3
import subprocess
import threading
import time
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import VERSION, community, config, engine, eve, guidance, hubclient, packages, packs, policy, records
from .learn import Detector, Learner
from .eve import instant, stamp
from .store import LABELS, QUIET, Store

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS traffic(hour TEXT, src TEXT, dest TEXT, port INTEGER, proto TEXT, app TEXT, flows INTEGER,
  bytes INTEGER, sent INTEGER DEFAULT 0, PRIMARY KEY(hour, src, dest, port, proto, app)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS names(hour TEXT, src TEXT, name TEXT, seen INTEGER, PRIMARY KEY(hour, src, name)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS records(id INTEGER, channel TEXT, type TEXT, expires TEXT, doc TEXT, PRIMARY KEY(id, channel));
CREATE TABLE IF NOT EXISTS flags(id INTEGER PRIMARY KEY, kind TEXT, key TEXT, title TEXT, local TEXT, subject_kind TEXT,
  subject TEXT, first TEXT, last TEXT, records INTEGER, state TEXT, label TEXT, sent INTEGER, sent_state TEXT, detail TEXT,
  UNIQUE(kind, key));
CREATE INDEX IF NOT EXISTS flag_subjects ON flags(subject);
CREATE TABLE IF NOT EXISTS explanations(flag INTEGER PRIMARY KEY, digest TEXT, state TEXT, text TEXT, at TEXT, auto INTEGER);
CREATE TABLE IF NOT EXISTS checks(check_id TEXT PRIMARY KEY, doc TEXT);
"""
BATCH = 5000
SERVICE_PORTS = 32768  # Ports from here up are picked at random for outgoing connections.
USUAL = ("scanning", "password_guessing")  # What strangers do to every machine on the internet, all day.
OURS = ("community", "behaviour", "weakness", "trial")  # Flags that exist because of a record in the central database.
# Not yet judged or reported by the user, and nothing that needs them.
ROUTINE = "(state='open' AND label IS NULL AND sent IS NULL AND COALESCE(json_extract(detail,'$.routine'),0)=1)"
_HELD = {}  # Parsed records of this process, by file and type.


def now():
    return datetime.now(timezone.utc)


def clean(text, size=120):
    return "".join(c if c.isprintable() else " " for c in str(text))[:size]


def pattern_query(condition, until=False):
    """How a behaviour record is measured over the table of hourly traffic. The tests of the central service use the same query."""
    ports = ",".join(map(str, records.LOGIN_PORTS))
    count, where, group = {
        "many_login_connections": ("dest, SUM(flows)", f"port IN ({ports})", "src, dest"),
        "many_ports": ("dest, COUNT(DISTINCT port)", "port>0", "src, dest"),
        "many_machines": ("'' dest, COUNT(DISTINCT dest)", "inside(dest)", "src, port, proto"),
        "large_upload": ("dest, SUM(sent)/1000000", "inside(src) AND NOT inside(dest)", "src, dest")}[condition]
    return (f"SELECT src, {count} n, MIN(hour) a, MAX(hour) b, port FROM traffic WHERE hour>=? {'AND hour<=? ' * until}AND {where} "
            f"GROUP BY {group} HAVING n>=?")


def number_of(detail):
    """The record a flag is about. Version 0.2 kept the bare number."""
    return records.serial(detail["record"]) if "record" in detail else detail.get("entry")


def opened(path):
    return gzip.open(path, "rb") if str(path).endswith(".gz") else open(path, "rb")


def first_line(path):
    """Fingerprint of a log, or None while it is missing or has no complete line."""
    try:
        with opened(path) as f:
            data = f.readline(eve.MAX_LINE)
        return hashlib.sha256(data).hexdigest() if data.endswith(b"\n") or len(data) == eve.MAX_LINE else None
    except (OSError, EOFError, zlib.error):
        return None


class Live:
    def __init__(self, path=None):
        self.path = str(path or config.VAR / "live.db")
        self.db = sqlite3.connect(self.path, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self._from_0_2()
        self._good = None
        self.rows = []  # What the last pass read, for the pattern detector.

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        try:
            self.db.rollback() if kind else self.db.commit()
        finally:
            self.db.close()

    def _from_0_2(self):
        if "sent" not in [r["name"] for r in self.db.execute("PRAGMA table_info(traffic)")]:
            self.db.execute("ALTER TABLE traffic ADD COLUMN sent INTEGER DEFAULT 0")
        if self.db.execute("SELECT 1 FROM sqlite_master WHERE name='indicators'").fetchone():
            for r in self.db.execute("SELECT * FROM indicators").fetchall():
                body = {k: r[k] for k in ("kind", "value", "reason")}
                doc = {"id": f"CND-{r['expires'][:4]}-{r['id']:06}", "version": 1, "type": "indicator", "body": body,
                       "title": records.title_for("indicator", body), "severity": "medium", "confidence": "medium"}
                self.db.execute("INSERT OR IGNORE INTO records VALUES(?,'public','indicator',?,?)", (r["id"], r["expires"], json.dumps(doc)))
            self.db.execute("DROP TABLE indicators")
            self.records_changed()
            self.db.commit()

    def get(self, key, default=None):
        row = self.db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
        return json.loads(row["value"]) if row else default

    def set(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO state VALUES(?,?)", (key, json.dumps(value)))

    # Reading
    def follow(self, cfg):
        """Read complete new lines. The position is saved in the same step as their effects.

        A log is recognised by its first line, because rotation may rename it or copy and empty it. The unread end of
        a rotated log is read first, from the plain or compressed copy beside it.
        """
        path, place = cfg["eve"], self.get("position")
        if place and place["path"] != path:
            place = None
        size, head = os.stat(path).st_size, first_line(path)
        if place and place["head"] and (size < place["offset"] or head != place["head"]):
            old = next((p for p in (path + ".1", path + ".1.gz") if first_line(p) == place["head"]), None)
            if old:
                read = self._read(cfg, old, place["offset"], place["head"])
                if read:
                    return read
            else:
                self.set("gap", {"at": stamp(now()), "text": "The log was replaced and its unread end could not be found."})
            place = None
        return self._read(cfg, path, place["offset"] if place else 0, head)

    def _read(self, cfg, file, offset, head):
        with opened(file) as f:
            f.seek(offset)
            lines, bad, start = [], 0, offset
            for _ in range(BATCH):
                data = f.readline(eve.MAX_LINE + 1)
                if not data.endswith(b"\n"):
                    if len(data) <= eve.MAX_LINE:
                        break  # Not finished yet. Read it next time.
                    while data and not data.endswith(b"\n"):
                        data = f.readline(eve.MAX_LINE)
                    bad += 1
                else:
                    lines.append((offset, data))
                offset = f.tell()
        if lines or bad:
            self.process(cfg, lines, bad)
        self.set("position", {"path": cfg["eve"], "head": head, "offset": offset})
        return offset - start

    def process(self, cfg, lines, bad=0):
        home = [ipaddress.ip_network(n) for n in cfg["home_networks"]]
        inside, last, alerts = {}, self.get("last_event", ""), []
        ips, domains = {}, {}
        for channel, r in self.records("indicator"):
            (ips if r["body"]["kind"] == "ip" else domains).setdefault(r["body"]["value"], []).append((channel, r))
        on = cfg["monitor"]

        def local(ip):
            if ip not in inside:
                address = ipaddress.ip_address(ip)
                inside[ip] = any(address in n for n in home)
            return inside[ip]
        for offset, data in lines:
            try:
                text = data.decode("utf-8")
                row = json.loads(text)
                kind = row["event_type"]
                if kind == "stats":
                    drops = row.get("stats", {}).get("capture", {}).get("kernel_drops")
                    if type(drops) is int:
                        self.set("drops", drops)
                    continue
                if kind not in ("flow", "dns", "tls", "http", "alert"):
                    continue
                at = stamp(instant(row["timestamp"]))
                src, dest = (str(ipaddress.ip_address(row[k])) for k in ("src_ip", "dest_ip"))
                port = row.get("dest_port") if type(row.get("dest_port")) is int else 0
                proto = clean(row.get("proto", ""), 16).upper()
                inner = row.get(kind) if isinstance(row.get(kind), dict) else {}
                if kind == "alert":
                    event = eve._event(row, cfg["sensor"], cfg["eve"], 0, offset, data.rstrip(b"\r\n"), text.rstrip("\r\n"))
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                bad += 1
                continue
            last = max(last, at)
            if on["detector"] and kind != "alert":
                self.rows.append(row)
            if kind == "flow":
                sent, back = (inner.get(k) if type(inner.get(k)) is int else 0 for k in ("bytes_toserver", "bytes_toclient"))
                size = sent + back
                if local(src) and not local(dest) and self.late_answer(row, src, dest, at):
                    src, dest, port, sent, back = dest, src, row["src_port"], back, sent
            machine, other = (dest, src) if local(dest) and not local(src) else (src, dest)
            arrived = not local(src) and local(dest) and (kind != "alert" or self.started_outside(row, src))
            if kind == "flow":
                self.db.execute("INSERT INTO traffic VALUES(?,?,?,?,?,?,1,?,?) ON CONFLICT DO UPDATE SET flows=flows+1, "
                                "bytes=bytes+excluded.bytes, sent=sent+excluded.sent",
                                (at[:13], src, dest, port, proto, clean(row.get("app_proto", ""), 24), size, sent))
                if on["sensor_alerts"] and back and local(src) and not local(dest) and self.scanned_us(dest):
                    self.flag("contact", f"{src}|{dest}", "This machine contacted an address that had been scanning it", src,
                              "ip", dest, at, at, 1, {"source": src, "destination": dest, "port": port})
            if on["community_database"]:
                for ip in {src, dest} & ips.keys():
                    for channel, r in ips[ip]:
                        self.match(channel, r, dest if ip == src else src, at, at, 1, arrived=arrived and ip == src)
            for text in self.names_in(kind, inner):
                self.db.execute("INSERT INTO names VALUES(?,?,?,1) ON CONFLICT DO UPDATE SET seen=seen+1",
                                (at[:13], machine, text))
                for channel, r in on["community_database"] and self.listed(text, domains) or ():
                    self.match(channel, r, machine, at, at, 1)
            if kind == "alert":
                alerts.append(event)
                level = inner.get("severity") if type(inner.get("severity")) is int else 3
                if on["sensor_alerts"] and level <= cfg["alert_level"]:
                    outside = other if not local(other) else ""
                    self.flag("sensor", f"{event.sid}|{src}|{dest}" + "|in" * arrived, clean(event.signature), machine,
                              "ip" if outside else "", outside, at, at, 1,
                              {"signature_id": event.sid, "level": level, "source": src, "destination": dest, "port": port}
                              | self.incoming(arrived, level > 1))
        self.set("last_event", last)
        self.set("lines", self.get("lines", 0) + len(lines) + bad)
        self.set("unreadable", self.get("unreadable", 0) + bad)
        if alerts and on["approval_checks"]:
            with Store(config.VAR / "state.db") as store:
                store.add(alerts, now())
            self.set("review_due", True)

    # Direction. What strangers send to us is mostly noise, while what our own machines start is not.
    @staticmethod
    def started_outside(row, src):
        """Whether the sensor says that `src` opened this connection and also sent the packet that raised the alert.

        An answer from an outside server that one of our machines called, and older sensors that do not report the direction,
        both count as no, so that they stay prominent."""
        flow = row.get("flow") if isinstance(row.get("flow"), dict) else {}
        try:
            return row.get("direction") == "to_server" and str(ipaddress.ip_address(flow["src_ip"])) == src
        except (KeyError, ValueError):
            return False

    def late_answer(self, row, src, dest, at):
        """The sensor sometimes forgets a connection too early and then takes our answer to a visitor for a new one."""
        ours, theirs = row.get("src_port"), row.get("dest_port")
        if type(ours) is not int or type(theirs) is not int or not ours < SERVICE_PORTS <= theirs:
            return False
        since = stamp(instant(at) - timedelta(days=1))[:13]
        return self.db.execute("SELECT 1 FROM traffic WHERE hour>=? AND src=? AND dest=? AND port=? LIMIT 1",
                               (since, dest, src, ours)).fetchone() is not None

    def scanned_us(self, address):
        return self.db.execute("SELECT 1 FROM flags WHERE subject=? AND kind='sensor' AND key LIKE '%|in' LIMIT 1", (address,)).fetchone()

    @staticmethod
    def incoming(arrived, usual):
        """Marks for a flag about something a stranger sent to us. `routine` ones are only listed together, by kind."""
        return {"arrived": True, "loud": False} | ({"routine": True} if usual else {}) if arrived else {}

    def sort_old_flags(self, cfg):
        """Version 0.3 did not keep the direction. Work it out for its flags, once, and leave them prominent when in doubt."""
        if self.get("sorted"):
            return
        self.set("sorted", True)
        home = [ipaddress.ip_network(n) for n in cfg["home_networks"]]
        lowest = {(r[0], r[1]): r[2] for r in self.db.execute("SELECT src, dest, MIN(port) FROM traffic GROUP BY src, dest")}
        for f in self.db.execute("SELECT * FROM flags WHERE kind IN ('sensor','community','trial') AND subject_kind='ip'").fetchall():
            detail, machine = json.loads(f["detail"]), f["local"]
            if f["key"].endswith("|in") or not machine or not any(ipaddress.ip_address(machine) in n for n in home):
                continue
            if (f["subject"], machine) not in lowest or lowest.get((machine, f["subject"]), SERVICE_PORTS) < SERVICE_PORTS:
                continue
            usual = detail.get("level", 1) > 1 if f["kind"] == "sensor" else detail.get("reason") in USUAL
            self.db.execute("UPDATE flags SET key=?, detail=? WHERE id=?",
                            (f["key"] + "|in", json.dumps(detail | self.incoming(True, usual)), f["id"]))

    @staticmethod
    def names_in(kind, inner):
        found = []
        if kind == "dns":
            asked = inner.get("queries") if isinstance(inner.get("queries"), list) else [inner]
            if inner.get("type") in ("query", "request"):
                found = [q.get("rrname") for q in asked if isinstance(q, dict)]
        elif kind == "tls":
            found = [inner.get("sni")]
        elif kind == "http":
            found = [inner.get("hostname")]
        return {clean(n, 253).rstrip(".").lower() for n in found if isinstance(n, str) and n}

    @staticmethod
    def listed(text, domains):
        parts = text.split(".")
        return next((domains[d] for i in range(len(parts) - 1) if (d := ".".join(parts[i:])) in domains), None)

    # Records from the central database
    def records(self, kind):
        """Unexpired records as (channel, record), leaving out what the user has muted. Read again only after a change."""
        key, mark = (self.path, kind), (self.get("records_changed"), stamp(now())[:13])
        held = _HELD.get(key)
        if held is None or held[0] != mark or mark[0] is None:
            muted = set(self.get("muted", []))
            held = _HELD[key] = (mark, [(r["channel"], json.loads(r["doc"])) for r in self.db.execute(
                "SELECT * FROM records WHERE type=? AND expires>? ORDER BY id", (kind, stamp(now()))) if r["id"] not in muted])
        return held[1]

    def records_changed(self):
        self.set("records_changed", secrets.token_hex(8))
        self._good = None

    def known_good(self, subject):
        if self._good is None:
            self._good = {r["body"]["value"]: r for channel, r in self.records("known_good") if channel == "public"}
        return bool(subject and self._good and (subject in self._good or self.listed(subject, self._good)))

    # Flags
    def flag(self, kind, key, title, local, subject_kind, subject, first, last, count, detail):
        state = "known_good" if kind != "manual" and self.known_good(subject) else "open"
        self.db.execute(
            "INSERT INTO flags(kind,key,title,local,subject_kind,subject,first,last,records,state,detail) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(kind,key) DO UPDATE SET records=records+excluded.records, "
            "first=min(first,excluded.first), last=max(last,excluded.last), state=excluded.state",
            (kind, key, title, local, subject_kind, subject, first, last, count, state, json.dumps(detail)))

    @staticmethod
    def about(channel, r, own):
        """What a flag remembers of the record that caused it."""
        return {"record": r["id"], "version": r["version"], "severity": r["severity"], "confidence": r["confidence"],
                "loud": records.loud(r)}, "trial" if channel == "testers" else own

    def match(self, channel, r, local, first, last, count, history=False, arrived=False):
        detail, kind = self.about(channel, r, "community")
        self.flag(kind, f"{records.serial(r['id'])}|{local}" + "|in" * arrived, clean(r["title"]), local, r["body"]["kind"], r["body"]["value"],
                  first, last, count, detail | {"reason": r["body"]["reason"], "found_in_history": history} | self.incoming(arrived, r["body"]["reason"] in USUAL))

    def set_flag(self, kind, key, title, local, subject_kind, subject, first, last, count, detail):
        """For results that are measured again each time, so counts and details are replaced and not added up."""
        self.flag(kind, key, title, local, subject_kind, subject, first, last, 0, detail)
        row = self.db.execute("SELECT detail FROM flags WHERE kind=? AND key=?", (kind, key)).fetchone()
        kept = {k: v for k, v in json.loads(row["detail"]).items() if k == "said"}
        self.db.execute("UPDATE flags SET records=?, detail=? WHERE kind=? AND key=?", (count, json.dumps(detail | kept), kind, key))

    def patterns(self, cfg):
        """Measure each behaviour record over the kept hourly traffic."""
        home = [ipaddress.ip_network(n) for n in cfg["home_networks"]]
        seen = {}

        def inside(ip):
            if ip not in seen:
                address = ipaddress.ip_address(ip)
                seen[ip] = any(address in n for n in home)
            return seen[ip]
        self.db.create_function("inside", 1, inside, deterministic=True)
        for channel, r in self.records("behaviour"):
            body = r["body"]
            since = stamp(now() - timedelta(hours=body["window_hours"]))[:13]
            for row in self.db.execute(pattern_query(body["condition"]), (since, body["threshold"])).fetchall():
                src, dest = row["src"], row["dest"]
                local, other = (dest, src) if dest and inside(dest) and not inside(src) else (src, dest)
                outside = other if other and not inside(other) else ""
                detail, kind = self.about(channel, r, "behaviour")
                scope = f"|{row['port']}" if body["condition"] == "many_machines" else ""
                self.set_flag(kind, f"{records.serial(r['id'])}|{src}|{dest}{scope}", clean(r["title"]), local, "ip" if outside else "", outside,
                              row["a"] + ":00:00+00:00", min(row["b"] + ":59:59.000000+00:00", stamp(now())), row["n"],
                              detail | {"source": src, "destination": dest, "reason": body["condition"], "measured": row["n"],
                                        "window_hours": body["window_hours"]} | self.incoming(not inside(src) and (not dest or inside(dest)), False))

    def weaknesses(self, on):
        """Compare installed packages with the weakness records, and settle what has been updated since."""
        current, here = set(), packages.release() if on else None
        if here:
            have, kernel = packages.installed(), os.uname().release
            for channel, r in self.records("weakness"):
                for package, version, fixed, pro in packages.affected(r, have, here, kernel):
                    detail, kind = self.about(channel, r, "weakness")
                    key, at = f"{records.serial(r['id'])}|{package}", stamp(now())
                    current.add((kind, key))
                    self.set_flag(kind, key, f"Update {package}" if fixed else f"{package} has a weakness with no fix yet", "this machine", "", "",
                                  at, at, 1, detail | {"reason": r["body"]["cve"], "package": package, "installed": version, "fixed": fixed,
                                                       "pro": pro, "loud": detail["loud"] and bool(fixed)})
        for f in self.db.execute("SELECT id, kind, key, detail FROM flags WHERE kind IN ('weakness','trial') AND state='open'").fetchall():
            if "package" in json.loads(f["detail"]) and (f["kind"], f["key"]) not in current:
                self.db.execute("UPDATE flags SET state='resolved' WHERE id=?", (f["id"],))

    def mute(self, number, on=True):
        """Stop, or start again, flagging anything because of one record."""
        muted = set(self.get("muted", [])) - {number} | ({number} if on else set())
        self.set("muted", sorted(muted))
        self.records_changed()
        old, new = ("open", "muted") if on else ("muted", "open")
        for f in self.db.execute(f"SELECT id, detail FROM flags WHERE state=? AND kind IN {OURS}", (old,)).fetchall():
            if number_of(json.loads(f["detail"])) == number:
                self.db.execute("UPDATE flags SET state=? WHERE id=?", (new, f["id"]))

    def flags(self, attention=True, trial=False):
        """Flags that need a look, most important first, or the settled ones. Routine scans are left to scans()."""
        rows = [dict(r, detail=json.loads(r["detail"])) for r in self.db.execute(
            f"SELECT * FROM flags WHERE kind{'=' if trial else '!='}'trial' AND NOT ({ROUTINE} AND {trial is False:d}) "
            "ORDER BY COALESCE(json_extract(detail,'$.loud'),1) DESC, last DESC LIMIT 1000")]
        for r in rows:
            r["loud"] = r["detail"].get("loud", True)
        rows = [r for r in rows if (r["state"] == "open" and r["label"] not in QUIET) == attention]
        return sorted(rows, key=lambda r: not r["loud"])

    def scans(self):
        """Routine scans by kind: title, how many addresses and records, and when last."""
        return self.db.execute(f"SELECT kind, title, COUNT(DISTINCT subject) n, SUM(records) records, MAX(last) last FROM flags "
                               f"WHERE {ROUTINE} AND kind!='trial' GROUP BY kind, title ORDER BY n DESC").fetchall()

    def alike(self, kind, title):
        """Open flags of one kind about what strangers sent to us."""
        return [dict(r, detail=json.loads(r["detail"]), loud=False) for r in self.db.execute(
            "SELECT * FROM flags WHERE kind=? AND title=? AND state='open' AND label IS NULL AND json_extract(detail,'$.arrived')=1 "
            "ORDER BY last DESC LIMIT 300", (kind, title))]

    def announce(self):
        """One line per new highlighted flag, for the system log."""
        last = self.get("announced", 0)
        rows = [r for r in self.db.execute("SELECT * FROM flags WHERE id>? ORDER BY id", (last,))]
        if rows:
            self.set("announced", rows[-1]["id"])
        return [f"flagged: {r['title']} | {r['local']} | {r['subject'] or '-'}" for r in rows if r["state"] == "open"
                and r["kind"] not in ("manual", "trial") and json.loads(r["detail"]).get("loud", True)]

    def one(self, flag):
        row = self.db.execute("SELECT * FROM flags WHERE id=?", (flag,)).fetchone()
        policy.need(row is not None, "no such item")
        return dict(row, detail=json.loads(row["detail"]))

    def label(self, flag, label):
        policy.need(label in LABELS, "choose an assessment from the list")
        item = self.one(flag)
        self.db.execute("UPDATE flags SET label=? WHERE id=?", (label, flag))
        if item["kind"] == "approval":
            with Store(config.VAR / "state.db") as store:
                store.label(item["key"], label, "", now())

    def add_manual(self, kind, value, demo):
        value = community.subject(kind, value, demo)
        at = stamp(now())
        self.flag("manual", value, "Added by you", "", kind, value, at, at, 1, {})
        return self.db.execute("SELECT id FROM flags WHERE kind='manual' AND key=?", (value,)).fetchone()["id"]

    def preview(self, flag, reason, impact, cfg):
        """The exact report that would be sent. Nothing local is included."""
        item = self.one(flag)
        policy.need(item["label"], "say what you think of it first")
        if item["kind"] == "approval":
            d = item["detail"]
            return exchange_report(item, d, impact)
        policy.need(item["subject"], "this item is only about machines inside your network, so there is nothing to share")
        by = {"sensor": "sensor_alert", "community": "community_database"}.get(item["kind"], "manual")
        return community.submission(item["subject_kind"], item["subject"], reason, item["label"], impact,
                                    item["last"][:10], item["records"], by, cfg["demo"])

    def feedback(self, flag, say, reason=None, severity=None):
        """The exact feedback that would be sent. It names our record and nothing else."""
        item = self.one(flag)
        policy.need(item["kind"] in OURS, "feedback is only for items from the community database")
        policy.need(say != "seen_here" or "package" not in item["detail"], "that would tell others that this machine has the weakness")
        return records.check_feedback({"schema": 2, "record": item["detail"]["record"], "say": say, "reason": reason or None,
                                       "severity": severity or None})

    def said(self, flag, say):
        self.db.execute("UPDATE flags SET detail=? WHERE id=?", (json.dumps(self.one(flag)["detail"] | {"said": say}), flag))

    # Updates
    def apply(self, body, have=None):
        """Install a verified update, withdraw what it no longer lists, then look back through kept traffic."""
        channel = body["channel"]
        before = {r["id"] for r in self.db.execute("SELECT id FROM records WHERE channel=?", (channel,))}
        self.db.execute("DELETE FROM records WHERE channel=?", (channel,))
        self.db.executemany("INSERT INTO records VALUES(?,?,?,?,?)", [
            (records.serial(r["id"]), channel, r["type"], stamp(records.day(r["valid_until"])), json.dumps(r)) for r in body["records"]])
        self.records_changed()
        if channel == "public":
            self.db.execute("DELETE FROM checks")
            self.db.executemany("INSERT INTO checks VALUES(?,?)", [(c["check_id"], json.dumps(c)) for c in body["checks"]])
            self.set("review_due", True)
        ids = {records.serial(r["id"]): r for r in body["records"]}
        for f in self.db.execute(f"SELECT id, kind, title, detail FROM flags WHERE kind IN {OURS} AND state='open'").fetchall():
            detail = json.loads(f["detail"])
            if (f["kind"] == "trial") != (channel == "testers"):
                continue
            r = ids.get(number_of(detail))
            if r is None:
                self.db.execute("UPDATE flags SET state='withdrawn' WHERE id=?", (f["id"],))
            elif detail.get("version") != r["version"]:  # Show what the record says now.
                fresh = {k: v for k, v in self.about(channel, r, "")[0].items() if k != "loud" or not {"package", "arrived"} & set(detail)}
                title = clean(r["title"]) if r["type"] in ("indicator", "behaviour") else f["title"]
                self.db.execute("UPDATE flags SET detail=?, title=? WHERE id=?", (json.dumps(detail | fresh), title, f["id"]))
        for f in self.db.execute("SELECT id, subject FROM flags WHERE state='open' AND kind!='manual' AND subject!=''").fetchall():
            if self.known_good(f["subject"]):
                self.db.execute("UPDATE flags SET state='known_good' WHERE id=?", (f["id"],))
        for _, r in [x for x in self.records("indicator") if x[0] == channel]:
            if records.serial(r["id"]) in before:
                continue
            value = r["body"]["value"]
            if r["body"]["kind"] == "ip":
                rows = self.db.execute("SELECT CASE WHEN src=:v THEN dest ELSE src END who, src=:v arrived, MIN(hour) a, MAX(hour) b, "
                                       "SUM(flows) n FROM traffic WHERE src=:v OR dest=:v GROUP BY who, arrived", {"v": value})
            else:
                rows = self.db.execute("SELECT src who, 0 arrived, MIN(hour) a, MAX(hour) b, SUM(seen) n FROM names "
                                       "WHERE name=? OR name LIKE ? ESCAPE '\\' GROUP BY src",
                                       (value, "%." + value.replace("_", "\\_")))
            for row in rows.fetchall():
                self.match(channel, r, row["who"], row["a"] + ":00:00+00:00", row["b"] + ":00:00+00:00", row["n"], True, bool(row["arrived"]))
        self.set("update" if channel == "public" else "trial_update", {
            "serial": body["serial"], "issued": body["issued"], "expires": body["expires"], "installed": stamp(now()), "have": have})
        self.set("packages", None)  # Compare them again.

    def leave_trial(self):
        self.db.execute("DELETE FROM records WHERE channel='testers'")
        self.records_changed()
        self.db.execute("UPDATE flags SET state='withdrawn' WHERE kind='trial' AND state='open'")
        self.set("trial_update", None)

    def review(self, cfg):
        """Run the approval checks over retained alerts, and mirror their exceptions as flags."""
        self.set("review_due", False)
        try:
            site = policy.parse_site(policy.load(config.ETC / "site.json"))
            grants = config.ETC / "approvals.json"
            approvals = policy.parse_approvals(policy.load(grants)) if grants.exists() else None
        except (OSError, policy.Invalid) as err:
            self.set("review_error", f"Approval checks are waiting for site.json: {err}")
            return
        central = [policy.parse_check(json.loads(r["doc"])) for r in self.db.execute("SELECT doc FROM checks")]
        names = {c.check_id for c in central}
        built_in = [policy.parse_check(policy.load(f)) for f in sorted((Path(__file__).parent / "builtin").glob("*.json"))]
        try:
            with Store(config.VAR / "state.db") as store:
                report = engine.run(store, [], cfg["sensor"], site, approvals, [c for c in built_in if c.check_id not in names],
                                    central)
        except policy.Invalid as err:
            self.set("review_error", str(err))
            return
        self.set("review_error", None)
        origin = {c["check"]: c["origin"] for c in report["checks"]}
        current = set()
        for f in report["findings"]:
            for x in f["exceptions"]:
                current.add(x["id"])
                detail = {"check": f["check"], "check_revision": f["check_revision"], "activity": f["activity"],
                          "reasons": x["reasons"], "status": x["status"], "origin": origin[f["check"]], "port": x["port"]}
                self.flag("approval", x["id"], f["title"], f["source"], "", x["destination"], x["first"], x["last"], 0, detail)
                self.db.execute("UPDATE flags SET records=?, detail=? WHERE kind='approval' AND key=?",
                                (x["events"], json.dumps(detail), x["id"]))
        for r in self.db.execute("SELECT id, key FROM flags WHERE kind='approval' AND state='open'").fetchall():
            if r["key"] not in current:
                self.db.execute("UPDATE flags SET state='resolved' WHERE id=?", (r["id"],))

    def prune(self, cfg):
        edge = stamp(now() - timedelta(days=cfg["keep_days"]))
        self.db.execute("DELETE FROM traffic WHERE hour<?", (edge[:13],))
        self.db.execute("DELETE FROM names WHERE hour<?", (edge[:13],))
        self.db.execute("DELETE FROM flags WHERE last<? AND label IS NULL AND sent IS NULL", (edge,))
        self.db.execute("DELETE FROM explanations WHERE flag NOT IN (SELECT id FROM flags)")
        if (config.VAR / "state.db").exists():
            with Store(config.VAR / "state.db") as store:
                if store.db.execute("SELECT 1 FROM events WHERE ts<? LIMIT 1", (edge,)).fetchone():
                    store.prune(instant(edge), now())


def exchange_report(item, d, impact):
    from . import exchange
    finding = {"check": d["check"], "check_revision": d["check_revision"], "activity": d["activity"]}
    exception = {"label": item["label"], "reasons": d["reasons"], "first": item["first"], "events": item["records"]}
    return exchange.report(finding, exception, d["origin"], impact)


EXTRAS = {"instructions": packs, "detector": guidance}


def get_extra(cfg, what, channel):
    """Fetch the instructions for the AI model, or guidance for the detector. A service older than this program does not have them, which is fine."""
    with Live() as live:
        last = live.get(f"{what}_{channel}") or {}
    try:
        body, have = hubclient.updates(cfg, now(), last, channel, what)
    except hubclient.Refused as err:
        if err.status in (401, 404):  # An older service asks for credentials before it looks for the page.
            return
        raise
    if body:
        with Live() as live:
            EXTRAS[what].install(live, body, have)


def greet(cfg):
    """Register this installation with an anonymous ID, and say once a day that it is still there. An older service does not know this."""
    hour = now().isoformat()[:13]
    said = {"day": hour[:10], "version": VERSION, "lend": cfg["lend"], "as": bool(hubclient.credential())}
    with Live() as live:
        before = live.get("hello") or {}
    if {k: before.get(k) for k in said} == said and not before.get("refused"):
        return
    number = refused = None
    try:
        number = hubclient.hello(cfg)
    except hubclient.Refused:  # Again with the next update, as the service may be upgraded by then. Updates don't depend on it.
        refused = hour
    with Live() as live:
        live.set("hello", said | {"id": number or before.get("id"), "refused": refused})


def community_work(cfg, mine):
    """Our rank, and what others reported and we could judge."""
    found, listed = [], None
    if mine and mine["state"] == "approved" and "rank" in mine:
        found = hubclient.cases(cfg)
        try:
            listed = hubclient.board(cfg)
        except hubclient.Refused:  # An older service has no public board.
            pass
    with Live() as live:
        live.set("rank", (mine or {}).get("rank"))
        live.set("cases", found)
        live.set("board", listed)


def guide(cfg):
    """Give the detector the guidance that applies now. Also without an update, because what we hold can reach its end date."""
    if cfg["monitor"]["detector"]:
        try:
            with Live() as live, Learner() as learner:
                guidance.hand_over(live, learner)
        except sqlite3.Error as err:
            print(f"cnd-monitor: detector: {err}", flush=True)


def sync(cfg):
    """Fetch and install updates, then refresh the state of our own submissions."""
    with Live() as live:
        last = {"public": live.get("update") or {}, "testers": live.get("trial_update") or {}}
    problem = None
    testing = cfg["trial"] and cfg["sharing"] == "contribute"
    try:
        body, have = hubclient.updates(cfg, now(), last["public"])
        if body:
            with Live() as live:
                live.apply(body, have)
        mine = hubclient.status(cfg) if cfg["sharing"] == "contribute" else None
        if testing and mine and mine["state"] == "approved":
            body, have = hubclient.updates(cfg, now(), last["testers"], "testers")
            if body:
                with Live() as live:
                    live.apply(body, have)
        elif last["testers"]:
            with Live() as live:
                live.leave_trial()
        with Live() as live:
            if mine:
                live.set("standing", mine["state"])
                for r in live.db.execute("SELECT id, sent FROM flags WHERE sent IS NOT NULL").fetchall():
                    state = mine["submissions"].get(str(r["sent"]))
                    if state:
                        live.db.execute("UPDATE flags SET sent_state=? WHERE id=?", (clean(state, 20), r["id"]))
        for what, module in EXTRAS.items():
            get_extra(cfg, what, "public")
            if testing and mine and mine["state"] == "approved":
                get_extra(cfg, what, "testers")
            else:
                with Live() as live:
                    module.forget(live, ("testers",))
        community_work(cfg, mine)
        greet(cfg)
    except (OSError, ValueError, KeyError, TypeError) as err:
        problem = str(err)[:300]
    guide(cfg)
    with Live() as live:
        live.set("sync", {"at": stamp(now()), "problem": problem})
    return problem


def step(cfg, detector=None):
    """One pass over the log. Returns the number of bytes read."""
    with Live() as live:
        try:
            read = live.follow(cfg)
            live.set("log_error", None)
        except OSError as err:
            read = 0
            live.set("log_error", f"The sensor log cannot be read: {err.strerror or err}")
        live.set("beat", stamp(now()))
    if detector:
        try:
            detector.rows(live.rows)
        except sqlite3.Error as err:  # It must never stop the other checks. What it could not save now is saved with the next hour.
            print(f"cnd-monitor: detector: {err}", flush=True)
    return read


def detector_for(cfg, old=None):
    """The running detector, a new one if the home networks changed, or None while it is switched off or cannot start."""
    if not cfg["monitor"]["detector"]:
        return None
    if old and old.homes == cfg["home_networks"]:
        return old
    try:
        return Detector(cfg["home_networks"])
    except (sqlite3.Error, ValueError, OSError) as err:
        print(f"cnd-monitor: detector: {err}", flush=True)
        return None


def monitor(stop=None):
    """The background service. Settings are read again on every pass, so changes apply without a restart."""
    stop = stop or threading.Event()
    next_sync = next_prune = next_review = next_patterns = 0.0
    detector = None
    while not stop.is_set():
        read = 0
        try:
            cfg = config.read()
            detector = detector_for(cfg, detector)
            read = step(cfg, detector)
            clock = time.monotonic()
            with Live() as live:
                live.sort_old_flags(cfg)
                if cfg["monitor"]["approval_checks"] and live.get("review_due") and clock >= next_review:
                    live.review(cfg)
                    next_review = clock + 60
                if cfg["monitor"]["behaviour_patterns"] and clock >= next_patterns:
                    live.patterns(cfg)
                    next_patterns = clock + 60
                found = packages.stamp()
                if live.get("packages") != [found, cfg["monitor"]["weaknesses"]]:
                    live.weaknesses(cfg["monitor"]["weaknesses"])
                    live.set("packages", [found, cfg["monitor"]["weaknesses"]])
                for line in live.announce():
                    print(line, flush=True)
                hourly = clock >= next_prune
                if hourly:
                    live.prune(cfg)
                    next_prune = clock + 3600
                asked = live.get("sync_now")
                if asked:
                    live.set("sync_now", False)
            if hourly:
                guide(cfg)
            if cfg["sharing"] != "off" and cfg["hub"]["url"] and (asked or clock >= next_sync):
                sync(cfg)
                next_sync = clock + cfg["sync_minutes"] * 60 * random.uniform(0.9, 1.1)
        except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as err:
            print(f"cnd-monitor: {err}", flush=True)
            stop.wait(5)
        if not read:
            stop.wait(2)
