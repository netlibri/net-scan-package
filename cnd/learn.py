# SPDX-License-Identifier: GPL-3.0-or-later
"""What the pattern detector learns on this machine, kept in its own database, and how the user corrects it. Nothing here leaves the machine.

It learns in three ways. From time: each machine's first days, and later whatever it calls on several days without being
reported. From "This is ordinary": the service is left out from then on. From "You missed this": the address is watched,
and the limits move a little if that would have caught it and would have stayed quiet on this network's own past."""
import itertools
import json
import sqlite3
import time
from collections import defaultdict
from statistics import median

from . import config, patterns
from .patterns import COMMON, HOUR, LIMITS, block, owner

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS days(machine TEXT, day INTEGER, PRIMARY KEY(machine, day));
CREATE TABLE IF NOT EXISTS known(machine TEXT, dest TEXT, port INTEGER, PRIMARY KEY(machine, dest, port));
CREATE TABLE IF NOT EXISTS shared(kind TEXT, value TEXT, PRIMARY KEY(kind, value));
CREATE TABLE IF NOT EXISTS most(machine TEXT PRIMARY KEY, fan INTEGER, silent INTEGER, upload INTEGER, restless TEXT);
CREATE TABLE IF NOT EXISTS measures(machine TEXT, dest TEXT, port INTEGER, hour INTEGER, name TEXT, even REAL, beats INTEGER, slow REAL,
  slow_beats INTEGER, calls INTEGER, PRIMARY KEY(machine, dest, port, hour)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS gaps(machine TEXT, dest TEXT, port INTEGER, hour INTEGER, gap INTEGER, PRIMARY KEY(machine, dest, port, hour)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, machine TEXT, kind TEXT, address TEXT, port INTEGER, name TEXT, day INTEGER,
  measured INTEGER, examples TEXT, said TEXT, UNIQUE(machine, kind, address, day));
CREATE TABLE IF NOT EXISTS ordinary(machine TEXT, kind TEXT, place TEXT, block INTEGER, PRIMARY KEY(machine, kind, place, block));
CREATE TABLE IF NOT EXISTS named(ip TEXT PRIMARY KEY, name TEXT);
CREATE TABLE IF NOT EXISTS missed(id INTEGER PRIMARY KEY, machine TEXT, place TEXT, day INTEGER, answer TEXT, limits TEXT, before TEXT);
"""
KEEP = 30                 # Days of measurements and findings.
SETTLED = 3               # Days on which something is called without being reported before it becomes normal.
MOST_KNOWN = 200_000
MOST_NAMED = 50_000
# How far "You missed this" can move the limits, from the strictest to the loosest.
STEPS = {"beats": (8, 6, 5), "regular": (0.8, 0.7, 0.6, 0.5), "hours": (3, 2, 1)}
MOST_EXTRA = 1            # Findings that a new limit may add on this network's own past.
ENOUGH = 7                # Days of that past needed before a limit may move.
UNDO = 2                  # Wrong findings after which a taught change is taken back.
RETURN = 3                # Wrong findings after which the limits of the central service are set aside for those of the program.
# What each kind of finding is measured against. Even calls are judged from their hours instead.
AGAINST = {"many_unanswered": "fan_out", "many_ports": "ports", "silent_addresses": "silent", "missing_names": "failed_names", "missing_name": "asked",
           "large_upload": "upload"}
TRIAL = 14                # Days without more than one wrong finding before the results count as reliable here.


def even(r, limits):
    """Did this hour look like calls by a clock?"""
    return (r["beats"] >= limits["beats"] and r["even"] >= limits["regular"]
            or r["slow_beats"] >= limits["beats"] and r["slow"] >= limits["regular"])


def caught(rows, limits):
    """Would these hours of one service on one day have been reported?"""
    return len({r["hour"] for r in rows if even(r, limits)}) >= limits["hours"]


def who(r):
    """The service as the detector counts it: who runs the name on common ports, else the address."""
    return owner(r["name"]) if r["name"] and r["port"] in COMMON else r["dest"]


def understood(rule):
    """A published pattern that this version can use: even calls on one port, `every_from` to `every_to` seconds apart, in `hours` hours of a day."""
    whole = lambda key, low, high: type(rule[key]) is int and low <= rule[key] <= high
    return (isinstance(rule, dict) and set(rule) == {"id", "version", "kind", "port", "unnamed", "every_from", "every_to", "hours"}
            and rule["kind"] == "regular_calls" and isinstance(rule["id"], str) and 0 < len(rule["id"]) <= 40 and whole("version", 1, 10**6)
            and whole("port", 1, 65535) and type(rule["unnamed"]) is bool and whole("every_from", 1, 86400)
            and whole("every_to", rule["every_from"], 86400) and whole("hours", 1, 24))


def by_day(rows):
    out = defaultdict(list)
    for r in rows:
        out[r["machine"], who(r), r["port"], r["hour"] // 24].append(r)
    return out


class Learner:
    def __init__(self, path=None):
        self.db = sqlite3.connect(str(path or config.VAR / "learned.db"), timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        try:
            self.db.rollback() if kind else self.db.commit()
        finally:
            self.db.close()

    def get(self, key, default=None):
        row = self.db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
        return json.loads(row["value"]) if row else default

    def set(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO state VALUES(?,?)", (key, json.dumps(value)))

    def base(self):
        """The limits of the program, or the set that the central service sent for this version of the detector."""
        sent = self.get("central") or {}
        return LIMITS | sent["limits"] if sent.get("detector") == patterns.VERSION and sent != self.get("aside") else dict(LIMITS)

    def limits(self):
        """The limits in use: the base with what the user taught on top. It can only make the detector more sensitive, within the steps."""
        base = self.base()
        return base | {k: v for k, v in self.get("taught", {}).items() if v in STEPS.get(k, ()) and v < base[k]}

    def patterns(self):
        """The published patterns that this version understands. One that it does not is skipped alone."""
        return [r for r in self.get("patterns", []) if understood(r)]

    def install(self, sent):
        """Take a checked set of limits from the central service, or None to go back to the program's own.
        What the user taught was tested with the old limits, so it is learned again from what is still kept."""
        self.set("central", sent)
        self.set("blamed", 0)
        self._again()

    def _again(self):
        """The limits below what was taught have changed."""
        self.set("taught", {})
        self.set("doubts", 0)
        rows = self.db.execute("SELECT * FROM measures ORDER BY hour").fetchall()
        for m in self.db.execute("SELECT * FROM missed WHERE answer IN ('learned','only_watched','already_found') ORDER BY id").fetchall():
            new = self._teach(*self._examples(m["machine"], m["place"], m["day"], rows), rows)
            self.db.execute("UPDATE missed SET answer=?, limits=?, before=? WHERE id=?", (self._answer(new), json.dumps(new),
                                                                                      json.dumps(self.get("taught", {})), m["id"]))
            if new:
                self.set("taught", new)
        self.changed()

    def changed(self):
        self.set("version", self.get("version", 0) + 1)

    # For the monitor
    def profile(self):
        p = patterns.Profile()
        for r in self.db.execute("SELECT * FROM days"):
            p.days[r["machine"]].add(r["day"])
        for r in self.db.execute("SELECT * FROM known"):
            p.known[r["machine"]].add((r["dest"], r["port"]))
        for r in self.db.execute("SELECT * FROM shared"):
            {"owner": p.owners, "missing": p.missing}[r["kind"]].add(r["value"])
        for r in self.db.execute("SELECT * FROM most"):
            p.fan[r["machine"]], p.silent[r["machine"]], p.upload[r["machine"]] = r["fan"], r["silent"], r["upload"]
            p.restless[r["machine"]] = set(json.loads(r["restless"]))
        p.ordinary = {tuple(r) for r in self.db.execute("SELECT * FROM ordinary")}
        p.watched = {r["place"] for r in self.db.execute("SELECT place FROM missed")}
        return p

    def save(self, p, machine, day):
        """Keep what the profile learned about one machine."""
        if day in p.days.get(machine, ()):
            self.db.execute("INSERT OR IGNORE INTO days VALUES(?,?)", (machine, day))
            self.db.executemany("INSERT OR IGNORE INTO known VALUES(?,?,?)", [(machine, dest, port) for dest, port in p.known[machine]])
            self.db.executemany("INSERT OR IGNORE INTO shared VALUES('owner',?)", [(x,) for x in p.owners])
            self.db.executemany("INSERT OR IGNORE INTO shared VALUES('missing',?)", [(x,) for x in p.missing])
        self.db.execute("INSERT OR REPLACE INTO most VALUES(?,?,?,?,?)", (machine, p.fan[machine], p.silent[machine], p.upload[machine],
                                                                          json.dumps(sorted(p.restless[machine])[:1000])))

    def measured(self, hour, machine, rows):
        self.db.executemany("INSERT OR REPLACE INTO measures VALUES(?,?,?,?,?,?,?,?,?,?)",
                            [(machine, dest, port, hour, *rest) for dest, port, *rest, _ in rows])
        # In a table of its own, so that the version before 0.9.3 can still use this database.
        self.db.executemany("INSERT OR REPLACE INTO gaps VALUES(?,?,?,?,?)", [(machine, dest, port, hour, gap) for dest, port, *_, gap in rows if gap])

    def resume(self, watch):
        """After a restart: the names of addresses, and the hours of the newest day that already had even calls, so slow ones are still found."""
        watch.named.update((r["ip"], r["name"]) for r in self.db.execute("SELECT ip, name FROM named ORDER BY rowid"))
        day = (self.db.execute("SELECT MAX(hour) FROM measures").fetchone()[0] or 0) // 24
        for r in self.db.execute("SELECT * FROM measures WHERE hour>=?", (day * 24,)):
            if even(r, watch.limits):
                watch.today.setdefault((day, r["machine"]), patterns.Today()).even[who(r), r["port"]].add(r["hour"])

    def remember(self, named):
        """Names of addresses. Without them, every known service would look new after a restart."""
        self.db.executemany("INSERT OR REPLACE INTO named VALUES(?,?)", named)
        self.db.execute("DELETE FROM named WHERE rowid IN (SELECT rowid FROM named ORDER BY rowid DESC LIMIT -1 OFFSET ?)", (MOST_NAMED,))

    def report(self, found, named):
        self.db.executemany("INSERT INTO findings(machine,kind,address,port,name,day,measured,examples) VALUES(?,?,?,?,?,?,?,?) "
                            "ON CONFLICT DO UPDATE SET measured=MAX(measured, excluded.measured), examples=excluded.examples",
                            [(f["machine"], f["kind"], f["address"], f["port"], named.get(f["address"], ""), f["day"], f["measured"],
                              json.dumps(f["examples"])) for f in found])

    def settle(self, day):
        """What was called on several finished days without being reported becomes normal. Then forget what is old."""
        self.set("began", self.get("began", day))
        self.db.execute("INSERT OR IGNORE INTO known SELECT machine, dest, port FROM measures m WHERE hour<? AND NOT EXISTS "
                        "(SELECT 1 FROM findings f WHERE f.machine=m.machine AND f.address=m.dest AND COALESCE(f.said,'')!='ordinary') "
                        "AND NOT EXISTS (SELECT 1 FROM missed x WHERE x.place IN (m.dest, m.name)) "
                        "GROUP BY machine, dest, port HAVING COUNT(DISTINCT hour/24)>=?", (day * 24, SETTLED))
        for table in ("measures", "gaps"):
            self.db.execute(f"DELETE FROM {table} WHERE hour<?", ((day - KEEP) * 24,))
        self.db.execute("DELETE FROM findings WHERE day<?", (day - KEEP,))
        self.db.execute("DELETE FROM known WHERE rowid IN (SELECT rowid FROM known ORDER BY rowid DESC LIMIT -1 OFFSET ?)", (MOST_KNOWN,))
        self.changed()

    # For the user
    def lines(self):
        """One entry per machine and day, newest first: (machine, day, findings)."""
        out = defaultdict(list)
        for r in self.db.execute("SELECT * FROM findings WHERE said IS NULL ORDER BY day DESC, machine, measured DESC"):
            out[r["machine"], r["day"]].append(dict(r, examples=json.loads(r["examples"])))
        return [(machine, day, found) for (machine, day), found in out.items()]

    def one(self, number):
        r = self.db.execute("SELECT * FROM findings WHERE id=?", (number,)).fetchone()
        if not r:
            raise ValueError("this finding is no longer kept")
        return dict(r, examples=json.loads(r["examples"]))

    def learning(self):
        """(machines seen, machines still in their first days)"""
        days = [r[0] for r in self.db.execute("SELECT COUNT(*) FROM days GROUP BY machine")]
        return len(days), sum(n < self.base()["learn_days"] for n in days)

    def reliable(self, today=None):
        """Enough days without wrong findings on this network. What nobody has judged counts as wrong."""
        today = int(time.time() // HOUR // 24) if today is None else today
        if self.learning()[0] == self.learning()[1] or today - self.get("began", today) < self.base()["learn_days"] + TRIAL:
            return False
        return self.db.execute("SELECT COUNT(*) FROM (SELECT DISTINCT machine, day FROM findings WHERE day>? AND day<? AND kind!='pointed_out' "
                               "AND COALESCE(said,'')!='real')", (today - TRIAL, today)).fetchone()[0] <= 1

    def behaviour(self, place):
        """How a machine here called this address or name on the day with the most even hours, as numbers for a report. None if there was no rhythm.
        Nothing in it says which machine, which address or when."""
        aim, limits = patterns.Profile(), self.limits()
        aim.watched = {place}
        rows = [r for r in self.db.execute("SELECT * FROM measures JOIN gaps USING (machine, dest, port, hour)") if aim.points_at(r["dest"], r["name"]) and even(r, limits)]
        if not rows:
            return None
        day = max(by_day(rows).values(), key=lambda x: (len({r["hour"] for r in x}), x[0]["hour"]))
        return {"port": day[0]["port"], "every": round(median(r["gap"] for r in day)), "hours": len({r["hour"] for r in day}),
                "even": round(100 * median(max(r["even"], r["slow"]) for r in day)), "unnamed": not any(r["name"] for r in day)}

    def real(self, number):
        self.db.execute("UPDATE findings SET said='real' WHERE id=?", (number,))

    def ordinary(self, number):
        """The user says a finding is ordinary. Remember the service, not one address of it, but never a whole kind of finding."""
        f = self.one(number)
        machine, kind = f["machine"], f["kind"]
        self.db.execute("UPDATE findings SET said='ordinary' WHERE id=?", (number,))
        if f["address"]:
            self._leave_out(machine, kind, owner(f["name"]) if f["name"] else f["address"], 0)
            if kind == "regular_calls" and block(f["port"]) < 0:
                self._leave_out(machine, kind, "", block(f["port"]))
        elif kind == "many_unanswered":
            self._leave_out(machine, kind, "", block(f["port"]))
        elif kind == "silent_addresses":  # More than this was needed before, so take it as the usual amount.
            self.db.execute("UPDATE most SET silent=MAX(silent, ?) WHERE machine=?", (f["measured"], machine))
        elif kind == "missing_names":
            self.db.executemany("INSERT OR IGNORE INTO shared VALUES('missing',?)", [(owner(n),) for n in f["examples"]])
        p = self.profile()
        for r in self.db.execute("SELECT * FROM findings WHERE said IS NULL AND machine=? AND kind=?", (machine, kind)).fetchall():
            if p.is_ordinary(machine, kind, owner(r["name"]) if r["name"] else r["address"], r["port"]):
                self.db.execute("UPDATE findings SET said='ordinary' WHERE id=?", (r["id"],))
        self._doubt(f)
        self.changed()

    def _leave_out(self, *rule):
        self.db.execute("INSERT OR IGNORE INTO ordinary VALUES(?,?,?,?)", rule)

    def _finds(self, f, limits):
        """Would these limits have led to this finding too?"""
        if f["kind"] in AGAINST:
            return f["measured"] + (f["kind"] == "missing_name") > limits[AGAINST[f["kind"]]]  # That one counts from its limit on.
        rows = self.db.execute("SELECT * FROM measures WHERE machine=? AND port=? AND hour/24=?", (f["machine"], f["port"], f["day"])).fetchall()
        return caught([r for r in rows if who(r) == who(dict(f, dest=f["address"]))], limits)

    def _doubt(self, f):
        """Limits that keep leading to ordinary things are taken back: first what the user taught, then what the central service sent."""
        if f["kind"] != "regular_calls" and f["kind"] not in AGAINST:
            return
        if self.get("taught") and not self._finds(f, self.base()):
            doubts = self.get("doubts", 0) + 1
            self.set("doubts", doubts % UNDO)
            if doubts >= UNDO:
                self.set("taught", {})
        elif self.base() != LIMITS and not self._finds(f, LIMITS):
            blamed = self.get("blamed", 0) + 1
            self.set("blamed", blamed)
            if blamed >= RETURN:  # Until the service sends other limits.
                self.set("aside", self.get("central"))
                self._again()

    def missed(self, machine, place, day=None):
        """The user points out an address or name that was missed. Watch it, and learn a rule if that is safe. Returns what came of it."""
        place = place.lower().rstrip(".")
        rows = self.db.execute("SELECT * FROM measures ORDER BY hour").fetchall()
        aim, examples = self._examples(machine, place, day, rows)
        mine = [r for r in rows if r["machine"] == machine and aim.points_at(r["dest"], r["name"])]
        for dest in {place} | {r["dest"] for r in mine}:
            self.db.execute("DELETE FROM known WHERE machine=? AND dest=?", (machine, dest))
            self.db.execute("DELETE FROM ordinary WHERE machine=? AND place=?", (machine, dest))
        self.db.execute("DELETE FROM ordinary WHERE machine=? AND place=?", (machine, owner(place)))
        new = None
        if not mine:
            answer = "nothing_measured"
        elif any(aim.points_at(r["address"], r["name"]) for r in self.db.execute("SELECT * FROM findings WHERE machine=? AND kind='regular_calls'",
                                                                                 (machine,))):
            answer = "already_found"
        elif len({r["hour"] // 24 for r in rows}) < ENOUGH:
            answer = "too_early"
        else:
            new = self._teach(aim, examples, rows)
            answer = self._answer(new)
        self.db.execute("INSERT INTO missed(machine,place,day,answer,limits,before) VALUES(?,?,?,?,?,?)",
                        (machine, place, day, answer, json.dumps(new), json.dumps(self.get("taught", {}))))
        if new:
            self.set("taught", new)
            self.set("doubts", 0)
        self.changed()
        return answer

    @staticmethod
    def _answer(new):
        return "learned" if new else "only_watched" if new is None else "already_found"  # Empty: the limits in use are enough.

    @staticmethod
    def _examples(machine, place, day, rows):
        """What the user pointed out, and its measurements by service and day."""
        aim = patterns.Profile()
        aim.watched = {place}
        found = by_day(r for r in rows if r["machine"] == machine and aim.points_at(r["dest"], r["name"]))
        return aim, {k: v for k, v in found.items() if k[3] == day} or found

    def _teach(self, aim, examples, rows):
        """The smallest change of the limits that catches one of the examples and adds next to nothing on this network's own past."""
        now, p = self.limits(), self.profile()
        aim.watched |= p.watched
        restless = {m for m, moving in p.restless.items() if len(moving) >= now["restless"]}

        def found(key, hours, limits):
            if key[0] in restless and key[2] not in COMMON:  # These need more hours, whatever the user teaches.
                limits = limits | {"hours": limits["restless_hours"]}
            return caught(hours, limits)
        past = {k: v for k, v in by_day(r for r in rows if not aim.points_at(r["dest"], r["name"])
                                        and not p.is_ordinary(r["machine"], "regular_calls", owner(r["name"]) if r["name"] else r["dest"], r["port"])
                                        ).items() if not found(k, v, now)}
        best = None
        choices = {k: [now[k], *(v for v in values if v < now[k])] for k, values in STEPS.items()}  # What is in use may lie between two steps.
        for steps in itertools.product(*(range(len(c)) for c in choices.values())):
            new = {k: choices[k][n] for k, n in zip(choices, steps)}
            if not any(found(k, v, now | new) for k, v in examples.items()):
                continue
            extra = sum(found(k, v, now | new) for k, v in past.items())
            if extra <= MOST_EXTRA and (best is None or (extra, sum(steps)) < best[0]):
                best = (extra, sum(steps)), new
        return best and {k: v for k, v in best[1].items() if v < self.base()[k]}

    def caller(self, place):
        """The machine that called this place last, by the detector's own measurements."""
        aim = patterns.Profile()
        aim.watched = {place}
        rows = self.db.execute("SELECT machine, dest, name FROM measures ORDER BY hour DESC")
        return next((r["machine"] for r in rows if aim.points_at(r["dest"], r["name"])), "")

    def pointed(self):
        return [dict(r) for r in self.db.execute("SELECT * FROM missed ORDER BY id DESC")]

    def take_back(self, number):
        """Take back a "You missed this", with what was learned from it if nothing was taught after it."""
        r = self.db.execute("SELECT * FROM missed WHERE id=?", (number,)).fetchone()
        if not r:
            raise ValueError("this entry is no longer kept")
        if r["answer"] == "learned" and self.get("taught", {}) == json.loads(r["limits"]):
            self.set("taught", json.loads(r["before"]))
        self.db.execute("DELETE FROM missed WHERE id=?", (number,))
        self.changed()


class Detector:
    """Runs inside the monitoring service. A restart loses the counts of the open hours, but nothing that was learned."""

    def __init__(self, homes, path=None):
        self.path, self.homes, self.day, self.waiting, self.shown = path, homes, None, [], 0
        with Learner(path) as known:
            self.version = known.get("version", 0)
            self.watch = patterns.Watch(patterns.inside(homes), known.profile(), known.limits(), patterns=known.patterns())
            known.resume(self.watch)
        self.kept = dict(self.watch.named)
        self.watch.closed = lambda hour, machine, rows: self.waiting.append((hour, machine, rows))

    def rows(self, rows):
        soon = time.time() + HOUR
        for row in rows:
            try:
                flow = patterns.from_eve(row)
                if not flow:
                    self.watch.row(row)
                elif flow.end < soon:  # One line from the future would close every hour until then.
                    self.watch.flow(flow)
            except (ValueError, TypeError, AttributeError):
                continue
        pointed = sum(f["kind"] == "pointed_out" for f in self.watch.found.values())
        with Learner(self.path) as known:
            if self.waiting or pointed != self.shown:
                self._write(known)
            if known.get("version", 0) != self.version:  # The user corrected something, or a day was settled.
                self.version = known.get("version", 0)
                self.watch.profile, self.watch.limits, self.watch.patterns = known.profile(), known.limits(), known.patterns()
        self.shown = pointed

    def _write(self, known):
        """At most once per machine and hour, so a busy log does not mean many writes."""
        w = self.watch
        for hour, machine, rows in self.waiting:
            known.measured(hour, machine, rows)
            known.save(w.profile, machine, hour // 24)
        known.report(w.found.values(), w.named)
        if self.waiting:
            known.remember([(ip, name) for ip, name in w.named.items() if self.kept.get(ip) != name and isinstance(ip, str)])
            self.kept = dict(w.named)
            newest = max(hour for hour, _, _ in self.waiting) // 24
            if self.day is None or newest > self.day:
                known.settle(newest)
                self.day = newest
            w.found = {k: f for k, f in w.found.items() if f["day"] >= newest - 1}
            self.waiting = []
