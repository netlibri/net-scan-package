# SPDX-License-Identifier: GPL-3.0-or-later
"""Local SQLite state: retained alerts, append-only assessments, exceptions and audit journal."""
import json
import sqlite3

from .eve import stamp
from .policy import Invalid, name

LABELS = ("unsure", "suspicious", "confirmed_malicious_here", "expected_here", "false_detection", "withdrawn")
QUIET = ("expected_here", "false_detection", "withdrawn")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(occurrence TEXT PRIMARY KEY, sensor TEXT, ts TEXT, flow_id INTEGER,
  src_ip TEXT, src_port INTEGER, dest_ip TEXT, dest_port INTEGER, proto TEXT, sid INTEGER, signature TEXT,
  file TEXT, line INTEGER, offset INTEGER, sha256 TEXT, raw TEXT, ingested_at TEXT);
CREATE INDEX IF NOT EXISTS events_sid ON events(sid, ts);
CREATE TABLE IF NOT EXISTS assessments(id INTEGER PRIMARY KEY, occurrence TEXT, check_id TEXT, revision INTEGER,
  check_revision INTEGER, status TEXT, reasons TEXT, approval TEXT, notes TEXT, approvals_digest TEXT,
  assessed_at TEXT, UNIQUE(occurrence, check_id, revision));
CREATE TABLE IF NOT EXISTS exceptions(id TEXT PRIMARY KEY, seq INTEGER, state TEXT);
CREATE TABLE IF NOT EXISTS labels(id INTEGER PRIMARY KEY, exception TEXT, label TEXT, note TEXT, at TEXT);
CREATE TABLE IF NOT EXISTS checks(check_id TEXT, revision INTEGER, digest TEXT, state TEXT, origin TEXT,
  window INTEGER, first_seen TEXT, PRIMARY KEY(check_id, revision));
CREATE TABLE IF NOT EXISTS journal(id INTEGER PRIMARY KEY, at TEXT, kind TEXT, detail TEXT);
"""
for _t in ("assessments", "journal", "labels", "checks"):
    for _op in ("UPDATE", "DELETE"):
        SCHEMA += (f"CREATE TRIGGER IF NOT EXISTS {_t}_{_op} BEFORE {_op} ON {_t} "
                   f"BEGIN SELECT RAISE(ABORT, '{_t} is append-only'); END;\n")


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        """Commit a whole run or none of it. Open exceptions stay in every later report."""
        try:
            self.db.rollback() if kind else self.db.commit()
        finally:
            self.db.close()

    def journal(self, kind, detail, now):
        self.db.execute("INSERT INTO journal(at,kind,detail) VALUES(?,?,?)",
                        (stamp(now), kind, json.dumps(detail, sort_keys=True)))

    def add(self, events, now):
        cur = self.db.executemany(
            "INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(e.occurrence, e.sensor, e.ts, e.flow_id, e.src_ip, e.src_port, e.dest_ip, e.dest_port, e.proto, e.sid,
              e.signature, e.file, e.line, e.offset, e.sha256, e.raw, stamp(now)) for e in events])
        return max(cur.rowcount, 0)

    def raw(self, occurrence):
        row = self.db.execute("SELECT raw FROM events WHERE occurrence=?", (occurrence,)).fetchone()
        return row and row["raw"]

    def register(self, check, origin, now):
        """Refuse rollback to an older revision, and changes to a revision already seen."""
        last = self.db.execute("SELECT * FROM checks WHERE check_id=? ORDER BY revision DESC LIMIT 1",
                               (check.check_id,)).fetchone()
        if last:
            if check.revision < last["revision"]:
                raise Invalid(f"{check.check_id} revision {check.revision} is older than {last['revision']}")
            if check.revision == last["revision"]:
                if check.digest != last["digest"]:
                    raise Invalid(f"{check.check_id} revision {check.revision} changed without a new revision number")
                return
            if check.window_minutes != last["window"]:
                raise Invalid(f"{check.check_id} changed its window. That regroups old findings, so use a new check_id")
        self.db.execute("INSERT INTO checks VALUES(?,?,?,?,?,?,?)",
                        (check.check_id, check.revision, check.digest, check.state, origin, check.window_minutes,
                         stamp(now)))
        self.journal("check_" + check.state, {"check": check.check_id, "revision": check.revision,
                                              "origin": origin}, now)

    def latest(self, check_id):
        """Newest assessment of every occurrence for one check."""
        return {r["occurrence"]: r for r in self.db.execute(
            "SELECT a.* FROM assessments a JOIN (SELECT occurrence, MAX(revision) r FROM assessments WHERE check_id=?"
            " GROUP BY occurrence) m ON a.occurrence=m.occurrence AND a.revision=m.r WHERE a.check_id=?",
            (check_id, check_id))}

    def assess(self, rows):
        self.db.executemany("INSERT INTO assessments(occurrence,check_id,revision,check_revision,status,reasons,"
                            "approval,notes,approvals_digest,assessed_at) VALUES(?,?,?,?,?,?,?,?,?,?)", rows)

    def label(self, exception, label, note, now):
        if label not in LABELS:
            raise ValueError(f"label must be one of {', '.join(LABELS)}")
        rows = self.db.execute("SELECT id FROM exceptions WHERE id LIKE ?||'%'",
                               (name(exception, "exception"),)).fetchall()
        if len(rows) != 1:
            raise ValueError("no single exception has that id")
        self.db.execute("INSERT INTO labels(exception,label,note,at) VALUES(?,?,?,?)",
                        (rows[0]["id"], label, note[:500], stamp(now)))

    def labels(self):
        return {r["exception"]: r["label"] for r in self.db.execute("SELECT * FROM labels ORDER BY id")}

    def prune(self, before, now):
        count = self.db.execute("DELETE FROM events WHERE ts < ?", (stamp(before),)).rowcount
        self.journal("pruned", {"before": stamp(before), "records": count}, now)
        return count

    def pruned_before(self):
        values = [json.loads(r["detail"]) for r in self.db.execute("SELECT detail FROM journal WHERE kind='pruned'")]
        return max((v["before"] for v in values if v["records"]), default=None)

    def history(self):
        return self.db.execute("SELECT a.*, e.line, e.file, e.dest_ip FROM assessments a LEFT JOIN events e"
                               " USING(occurrence) ORDER BY a.id").fetchall()
