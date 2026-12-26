# SPDX-License-Identifier: GPL-3.0-or-later
"""Live monitoring and the dashboard, over real HTTP on loopback. All traffic is invented."""
import copy
import gzip
import http.client
import json
import os
import re
import shutil
import threading
import unittest
import urllib.parse
from datetime import timedelta
from unittest.mock import patch

from cnd import community, config, dashboard, hubclient, live, records
from cnd.eve import stamp
from cnd.live import Live, now
from cnd.policy import Invalid
from tests.helpers import CHECK, SITE, approvals
from tests.test_core import Base

BAD_IP, OTHER_IP = "203.0.113.66", "203.0.113.67"


def record(kind="flow", minutes=5, src="10.0.0.5", dest=BAD_IP, **more):
    row = {"timestamp": stamp(now() - timedelta(minutes=minutes)), "event_type": kind, "flow_id": 1, "src_ip": src,
           "src_port": 50000, "dest_ip": dest, "dest_port": 443, "proto": "TCP"}
    if kind == "flow":
        row |= {"app_proto": "tls", "flow": {"bytes_toserver": 100, "bytes_toclient": 900}}
    return row | more


def alert(sid=2000001, level=1, **more):
    return record("alert", alert={"gid": 1, "signature_id": sid, "signature": "<b>Test</b> signature", "severity": level}, **more)


class Browser:
    """Follows forms the way a browser would, including the hidden form token."""

    def __init__(self, port, password, name="admin"):
        self.port, self.cookie, self.token = port, "", ""
        self.status, self.page = self.post("/login", name=name, password=password)

    def request(self, method, path, body=None, host=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        head = {"Cookie": self.cookie, "Host": host or f"127.0.0.1:{self.port}", **(headers or {})}
        if body is not None:
            head["Content-Type"] = "application/x-www-form-urlencoded"
        c.request(method, path, body, head)
        r = c.getresponse()
        text = r.read().decode()
        if r.getheader("Set-Cookie"):
            self.cookie = r.getheader("Set-Cookie").split(";")[0]
        found = re.search(r'name="csrf" value="([^"]+)"', text)
        if found:
            self.token = found[1]
        where = r.getheader("Location")
        c.close()
        return self.request("GET", where) if r.status == 303 else (r.status, text)

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, **fields):
        return self.request("POST", path, urllib.parse.urlencode({"csrf": self.token, **fields}))


class Site:
    """One installation with its own folders."""

    def __init__(self, test, root, hub=None, **settings):
        self.etc, self.var, self.log = root / "etc", root / "var", root / "eve.json"
        self.etc.mkdir(parents=True)
        self.var.mkdir()
        self.log.touch()
        self.cfg = copy.deepcopy(config.DEFAULT) | {"eve": str(self.log), "demo": True, "sensor": "gw-1"} | settings
        if hub:
            self.cfg["hub"] = {"url": f"http://127.0.0.1:{hub.server_port}", "key": hub.key}
        with self:
            config.write(self.cfg)
            (self.var / "access-code").write_text("code-for-tests\n")

    def __enter__(self):
        self.patches = [patch.object(config, "ETC", self.etc), patch.object(config, "VAR", self.var)]
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, *_):
        for p in self.patches:
            p.stop()

    def write(self, *rows):
        with self.log.open("a") as f:
            f.write("".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in rows))
        return self

    def step(self):
        while live.step(config.read()):
            pass

    def flags(self, attention=True):
        with Live() as db:
            return db.flags(attention)

    def trial(self):
        with Live() as db:
            return db.flags(trial=True)

    def value(self, key):
        with Live() as db:
            return db.get(key)


class LiveBase(Base):
    def run_server(self, server):
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server


def draft(kind, body, severity="medium", confidence="medium"):
    today = now().date().isoformat()
    return {"type": kind, "title": records.title_for(kind, body), "body": body, "severity": severity, "confidence": confidence,
            "references": [], "valid_from": today, "valid_until": records.until(today, 30)}


def listed(number, kind, value, days=5, **more):
    """A published record as a client receives it."""
    r = draft("indicator", {"kind": kind, "value": value, "reason": "malware"})
    r["valid_until"] = records.until(now().date().isoformat(), days)
    if days < 1:
        r["valid_from"] = records.until(r["valid_until"], -3)
    return {"schema": 2, "id": f"CND-2026-{number:06}", "version": 1, "state": "published", "sharing": "public",
            "evidence": {"sites": "one", "last_seen": None}, **r, **more}


def body(serial, *entries, checks=(), channel="public"):
    return {"schema": 2, "channel": channel, "serial": serial, "issued": stamp(now()), "expires": stamp(now() + timedelta(days=9)),
            "checks": list(checks), "records": [x if isinstance(x, dict) else listed(*x) for x in entries]}


class Following(LiveBase):
    def test_new_lines_are_counted_once_across_restarts_and_rotation(self):
        def rename(log):
            os.rename(log, str(log) + ".1")

        def copy_and_empty(log):
            shutil.copy(log, str(log) + ".1")
            os.truncate(log, 0)

        def copy_empty_and_compress(log):  # What Ubuntu does every day.
            with gzip.open(str(log) + ".1.gz", "wb") as f:
                f.write(log.read_bytes())
            os.truncate(log, 0)
        for rotate in (rename, copy_and_empty, copy_empty_and_compress):
            for later in (0, 1, 9):  # The new log may be empty, shorter or longer than the old one when we look.
                with self.subTest(rotate.__name__, later=later), Site(self, self.dir / f"{rotate.__name__}{later}") as s:
                    s.write(record(), record(minutes=4)).step()
                    s.step()
                    s.write(record(minutes=3))
                    rotate(s.log)
                    s.write(*[record(minutes=2)] * later)
                    s.step()
                    s.step()
                    with Live() as db:
                        self.assertEqual(db.db.execute("SELECT SUM(flows) FROM traffic").fetchone()[0], 3 + later)
                        self.assertIsNone(db.get("gap"))

    def test_unfinished_line_waits(self):
        with Site(self, self.dir / "s") as s:
            text = json.dumps(record())
            s.log.write_text(text[:40])
            s.step()
            self.assertFalse(s.value("lines"))
            s.log.write_text(text + "\n")
            s.step()
            self.assertEqual((s.value("lines"), s.value("unreadable")), (1, 0))

    def test_lost_log_is_reported_as_a_gap(self):
        with Site(self, self.dir / "s") as s:
            s.write(record(), record()).step()
            s.log.write_text(json.dumps(record()) + "\n")
            s.step()
            self.assertIn("could not be found", s.value("gap")["text"])
            s.log.unlink()
            s.step()
            self.assertIn("cannot be read", s.value("log_error"))

    def test_hostile_lines_do_not_stop_the_monitor(self):
        with Site(self, self.dir / "s") as s:
            s.write("[" * 100000, "null", "{}", '{"event_type":"flow"}', record(src="x"), record(dest_port="a"), record(flow=[]),
                    record("dns", dns={"queries": [None, {"rrname": 5}], "type": "query"}), "z" * (1 << 20) + "zz",
                    record("stats", stats=3), alert(sid="x"), alert()).step()
            self.assertEqual([f["kind"] for f in s.flags()], ["sensor"])

    def test_switches_and_level_are_respected(self):
        off = {"sensor_alerts": False, "community_database": False, "approval_checks": False}
        for settings, expected in (({}, 1), ({"alert_level": 3}, 2), ({"monitor": off}, 0)):
            with self.subTest(settings), Site(self, self.dir / str(expected), **settings) as s:
                with Live() as db:
                    db.apply(body(1))
                s.write(alert(1), alert(2, level=3), alert(1)).step()
                self.assertEqual(len(s.flags()), expected)


class Matching(LiveBase):
    def test_addresses_names_and_lookalikes(self):
        with Site(self, self.dir / "s") as s:
            with Live() as db:
                db.apply(body(1, (1, "ip", BAD_IP), (2, "domain", "evil.example")))
            s.write(record(), record(dest=OTHER_IP), record("tls", dest=OTHER_IP, tls={"sni": "cdn.Evil.example"}),
                    record("dns", src="10.0.0.6", dest="10.0.0.1", dns={"type": "query", "rrname": "evil.example"}),
                    record("dns", src="10.0.0.7", dest="10.0.0.1", dns={"type": "query", "rrname": "notevil.example"}),
                    record("http", dest=OTHER_IP, http={"hostname": "evil.example.org"})).step()
            self.assertEqual(sorted((f["local"], f["subject"]) for f in s.flags()),
                             [("10.0.0.5", BAD_IP), ("10.0.0.5", "evil.example"), ("10.0.0.6", "evil.example")])

    def test_update_finds_past_contact_once_and_withdrawal_settles_it(self):
        with Site(self, self.dir / "s") as s:
            s.write(record(), record(), record("dns", dest="10.0.0.1", dns={"type": "query", "rrname": "a.evil.example"})).step()
            self.assertEqual(s.flags(), [])
            for serial in (1, 2):
                with Live() as db:
                    db.apply(body(serial, (1, "ip", BAD_IP), (2, "domain", "evil.example")))
                self.assertEqual(sorted((f["subject"], f["records"], f["detail"]["found_in_history"]) for f in s.flags()),
                                 [(BAD_IP, 2, True), ("evil.example", 1, True)])
            with Live() as db:
                db.apply(body(3, (2, "domain", "evil.example")))
            self.assertEqual([f["subject"] for f in s.flags()], ["evil.example"])
            self.assertEqual([f["state"] for f in s.flags(False)], ["withdrawn"])

    def test_expired_entry_does_not_match(self):
        with Site(self, self.dir / "s") as s:
            with Live() as db:
                db.apply(body(1, (1, "ip", BAD_IP, 0)))
            s.write(record()).step()
            self.assertEqual(s.flags(), [])

    def test_approval_checks_run_on_live_alerts(self):
        on = {"sensor_alerts": False, "community_database": True, "approval_checks": True}
        with Site(self, self.dir / "s", monitor=on) as s:
            (s.etc / "site.json").write_text(json.dumps(SITE))
            day = now()
            span = {"start": stamp(day - timedelta(days=1)), "end": stamp(day + timedelta(days=1))}
            (s.etc / "approvals.json").write_text(json.dumps(approvals(records_cover=span, **span)))
            s.write(alert(9900001, src="192.0.2.1", dest="198.51.100.1"), alert(9900001, src="192.0.2.1", dest=BAD_IP)).step()
            for _ in range(2):
                with Live() as db:
                    self.assertTrue(db.get("review_due") or _)
                    db.review(config.read())
                    self.assertIsNone(db.get("review_error"))
            [f] = s.flags()
            self.assertEqual((f["detail"]["destination"] if "destination" in f["detail"] else f["subject"], f["records"]), (BAD_IP, 1))
            with Live() as db:
                db.apply(body(1, checks=[dict(CHECK, revision=2, state="withdrawn")]))
                db.review(config.read())
            self.assertEqual((s.flags(), [x["state"] for x in s.flags(False)]), ([], ["resolved"]))


class Signing(unittest.TestCase):
    def test_only_fresh_signed_updates_are_accepted(self):
        private, public = community.new_key()
        good = community.sign(private, 5, now(), [CHECK], [])
        self.assertEqual(community.verify(good, public, now(), 5)["serial"], 5)
        forged = community.sign(community.new_key()[0], 6, now(), [], [])
        code = community.sign(private, 6, now(), [dict(CHECK, exec="id")], [])
        private_entry = community.sign(private, 6, now(), [], [{"id": 1, "kind": "ip", "value": "10.0.0.1", "reason": "malware",
                                                               "expires": stamp(now())}])
        for envelope, serial, at in ((dict(good, body=good["body"].replace("5", "6", 1)), 0, now()), (forged, 0, now()),
                                     (good, 6, now()), (good, 0, now() + timedelta(days=15)), (good, 0, now() - timedelta(days=1)),
                                     (code, 0, now()), (private_entry, 0, now()), ({}, 0, now()), (None, 0, now()),
                                     ({"body": 1, "signature": "x"}, 0, now())):
            with self.assertRaises(Invalid):
                community.verify(envelope, public, at, serial)

    def test_private_details_cannot_be_put_in_a_report(self):
        make = lambda kind, value: community.submission(kind, value, "malware", "suspicious", "low", "2026-12-23", 1, "manual")
        self.assertEqual(make("domain", "Evil.Example.com.")["value"], "evil.example.com")
        for kind, value in (("ip", "10.0.0.5"), ("ip", "127.0.0.1"), ("ip", "fe80::1"), ("ip", BAD_IP), ("ip", "224.0.0.1"),
                            ("domain", "nas"), ("domain", "printer.lan"), ("domain", "host.corp"), ("domain", "10.0.0.5"),
                            ("domain", "a b.com"), ("url", "x.com")):
            with self.subTest(value), self.assertRaises(Invalid):
                make(kind, value)
        with self.assertRaises(Invalid):
            community.check_submission(make("domain", "a.com") | {"note": "from my server"})

    def test_plain_http_is_refused_outside_this_machine(self):
        self.assertEqual(config.hub_url("https://x.example/"), "https://x.example")
        for bad in ("http://x.example", "ftp://x.example", "https://u:p@x.example", "https://x.example/path", "x.example"):
            with self.assertRaises(Invalid):
                config.hub_url(bad)


class Dashboard(LiveBase):
    def test_dashboard_pages_escape_log_text(self):
        with Site(self, self.dir / "s") as s:
            s.write(alert(), record("tls", tls={"sni": "<img src=x>.example"}), record()).step()
            page = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            for path in ("/", "/flagged", "/traffic", "/traffic?find=%25_", "/settings", f"/item?id={s.flags()[0]['id']}"):
                status, text = page.get(path)
                self.assertEqual(status, 200, text)
                self.assertNotIn("<b>Test", text)
                self.assertNotIn("<img", text)
            self.assertEqual(page.get("/item?id=99")[0], 400)

    def test_missing_signatures_are_never_shown_as_healthy(self):
        with Site(self, self.dir / "s") as s, patch.object(config, "DROP_IN", self.dir), \
                patch.object(config, "RULES", self.dir / "none.rules"):
            s.write(record(minutes=1)).step()
            page = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            self.assertIn("raises no alerts", page.page)
            self.assertNotIn("Monitoring is running", page.page)

    def test_privacy_notice_is_shown_before_asking_to_contribute(self):
        notice, packaged = "https://example.org/privacy.html", self.dir / "hub.json"
        with Site(self, self.dir / "s"), patch.object(config, "PACKAGED", packaged):
            config.write(config.read() | {"sharing": "contribute", "hub": {"url": "https://hub.example", "key": "k"}})
            page = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            for held, shown in (({"url": "https://hub.example", "privacy": notice}, True), ({"url": "https://other.example", "privacy": notice}, False),
                                ({"url": "https://hub.example", "privacy": "javascript:alert(1)"}, False), ({"url": "https://hub.example"}, False),
                                (["damaged"], False)):
                packaged.write_text(json.dumps(held))
                text = page.get("/settings")[1]
                self.assertIn("Ask to contribute", text)
                self.assertEqual((f'href="{notice}"' in text, "How your details" in text), (shown, shown), held)

    def test_a_service_that_moved_keeps_its_contributors(self):
        packaged = self.dir / "hub.json"
        old, new = "https://old.example", "https://new.example"
        with Site(self, self.dir / "s") as s, patch.object(config, "PACKAGED", packaged):
            config.write(config.read() | {"hub": {"url": old, "key": "k"}})
            for held in ({"url": new, "key": "k"}, {"url": new, "key": "other", "formerly": [old]}, {"url": new, "key": "k", "formerly": ["https://third.example"]},
                         {"url": new, "key": "k", "formerly": "damaged"}, {"key": "k", "formerly": [old]}, ["damaged"]):
                packaged.write_text(json.dumps(held))
                self.assertEqual(config.read()["hub"], {"url": old, "key": "k"}, held)
            packaged.write_text(json.dumps({"url": new, "key": "k", "formerly": [old], "privacy": "https://new.example/privacy.html"}))
            self.assertEqual(config.read()["hub"], {"url": new, "key": "k"})
            self.assertEqual(config.privacy_notice(config.read()), "https://new.example/privacy.html")
            config.save(config.VAR / "credential", "abc.secret\n", 0o600)
            page = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            form = dict(eve=str(s.log), alert_level=3, keep_days=7, home_networks="10.0.0.0/8", sharing="off", url=old, key="k", sensor_alerts="1")
            self.assertEqual(page.post("/settings", **form)[0], 200)  # A page that was opened before the upgrade.
            self.assertEqual(json.loads(config.path().read_text())["hub"]["url"], new)
            self.assertEqual(hubclient.credential(), "abc.secret")
            self.assertEqual(page.post("/settings", **form | {"url": "https://third.example"})[0], 200)
            self.assertIsNone(hubclient.credential())

    def test_settings_are_checked_before_saving(self):
        with Site(self, self.dir / "s") as s:
            page = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            form = dict(eve=str(s.log), alert_level=3, keep_days=7, home_networks="10.0.0.0/8", sharing="off", url="", key="",
                        sensor_alerts="1")
            self.assertEqual(page.post("/settings", **form)[0], 200)
            self.assertEqual((config.read()["keep_days"], config.read()["monitor"]["community_database"]), (7, False))
            self.assertEqual(page.post("/settings", **form | {"home_networks": "nope"})[0], 400)
            self.assertEqual(page.post("/settings", **form | {"url": "ftp://x"})[0], 400)
            self.assertEqual(config.read()["home_networks"], ["10.0.0.0/8"])


HOME, STRANGER = "10.0.0.5", "203.0.113.90"


def knock(src=STRANGER, sid=2400001, level=2, direction="to_server", starter=None, **more):
    """An alert about a packet that a stranger sent to us."""
    return alert(sid, level, src=src, dest=HOME, dest_port=22, direction=direction, flow={"src_ip": starter or src}, **more)


class Noise(LiveBase):
    """On an internet server, scans must not bury what the machine itself started."""

    def site(self, **settings):
        return Site(self, self.dir / "s", **settings)

    def test_scans_are_listed_together_and_real_findings_stay_on_top(self):
        with self.site() as s:
            s.write(*(knock(f"203.0.113.{i}") for i in range(100, 160)), alert(2400002, 2)).step()
            self.assertEqual([(f["title"], f["subject"], f["loud"]) for f in s.flags()], [("<b>Test</b> signature", BAD_IP, True)])
            with Live() as db:
                self.assertEqual([(r["n"], r["records"]) for r in db.scans()], [(60, 60)])
                self.assertEqual(len(db.announce()), 1)
            page = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            self.assertIn("60 records of 1 kinds", page.page)
            where = re.search(r"href='(/alike[^']+)'", page.get("/flagged")[1])[1].replace("&amp;", "&")
            listed = page.get(where)[1]
            self.assertIn("203.0.113.159", listed)
            self.assertNotIn("<b>Test", listed)
            item = re.search(r"/item\?id=(\d+)'>203.0.113.159", listed)[1]
            page.post("/label", id=item, label="suspicious")
            self.assertIn("203.0.113.159", [f["subject"] for f in s.flags()], "what the user judged is shown again")

    def test_only_what_a_stranger_opened_and_sent_counts_as_a_scan(self):
        ours = (knock(direction="to_client", starter=HOME), knock(sid=2, starter=HOME), knock(sid=3, direction=None),
                knock(sid=4, starter="not an address"), alert(5, 2), alert(6, 2, dest="10.0.0.9"))
        with self.site() as s:
            s.write(*ours).step()
            self.assertEqual([f["loud"] for f in s.flags()], [True] * len(ours))

    def test_serious_attack_from_outside_is_shown_but_not_on_top(self):
        with self.site() as s:
            s.write(*(knock(f"203.0.113.{i}", level=1) for i in range(100, 105)), alert(7, 2)).step()
            self.assertEqual([f["loud"] for f in s.flags()], [True] + [False] * 5)
            text = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests").page
            self.assertIn("5 addresses", text)
            self.assertNotIn("203.0.113.101", text)

    def test_contact_with_an_earlier_scanner_is_highlighted(self):
        with self.site() as s:
            s.write(record(dest=STRANGER)).step()
            self.assertEqual(s.flags(), [], "nothing was known about it yet")
            s.write(knock(), record(dest=STRANGER, flow={"bytes_toserver": 60, "bytes_toclient": 0})).step()
            self.assertEqual(s.flags(), [], "no answer came")
            s.write(record(dest=STRANGER)).step()
            self.assertEqual([(f["kind"], f["loud"]) for f in s.flags()], [("contact", True)])

    def test_late_answers_to_a_visitor_are_not_our_contact(self):
        visit = record(src=STRANGER, dest=HOME, src_port=51000, dest_port=22)
        answer = record(dest=STRANGER, src_port=22, dest_port=51000)
        with self.site() as s:
            s.write(knock(), visit, answer).step()
            self.assertEqual(s.flags(), [])
            with Live() as db:
                self.assertEqual([(r["src"], r["port"], r["flows"]) for r in db.db.execute("SELECT * FROM traffic")], [(STRANGER, 22, 2)])
        with Site(self, self.dir / "t") as t:
            t.write(knock(), answer).step()
            self.assertEqual([f["kind"] for f in t.flags()], ["contact"], "without a visit before it, it is ours")
        with Site(self, self.dir / "u") as u:
            u.write(knock(), record(src=STRANGER, dest=HOME, src_port=51000, dest_port=40000), record(dest=STRANGER, src_port=40000, dest_port=443)).step()
            self.assertEqual([f["kind"] for f in u.flags()], ["contact"], "a call to a service is never an answer")

    def test_listed_address_direction(self):
        for reason, want in (("scanning", []), ("malware", [False])):
            with self.subTest(reason), Site(self, self.dir / reason) as s:
                with Live() as db:
                    db.apply(body(1, listed(1, "ip", STRANGER, body={"kind": "ip", "value": STRANGER, "reason": reason}, severity="high", confidence="high")))
                s.write(record(src=STRANGER, dest=HOME, src_port=51000, dest_port=22)).step()
                self.assertEqual([f["loud"] for f in s.flags()], want)
                s.write(record(dest=STRANGER)).step()
                self.assertEqual([f["loud"] for f in s.flags()], [True, *want])

    def test_our_own_address_on_the_list_stays_prominent(self):
        with self.site(home_networks=["203.0.113.67/32"]) as s:
            with Live() as db:
                db.apply(body(1, listed(1, "ip", OTHER_IP, severity="high", confidence="high")))
            s.write(record(src=STRANGER, dest=OTHER_IP)).step()
            self.assertEqual([f["loud"] for f in s.flags()], [True])

    def test_patterns_and_new_versions_keep_the_direction(self):
        pattern = draft("behaviour", {"condition": "many_ports", "threshold": 20, "window_hours": 1}, severity="high", confidence="high")
        many = {"condition": "many_machines", "threshold": 20, "window_hours": 1}
        entry = lambda version: listed(2, "ip", STRANGER, severity="high", confidence="high", version=version)
        with self.site() as s:
            with Live() as db:
                db.apply(body(1, listed(1, "ip", BAD_IP) | pattern, entry(1), listed(3, "ip", BAD_IP) | pattern | {"body": many}))
            for src, dest in ((STRANGER, HOME), (HOME, "10.0.0.9")):
                s.write(*(record(src=src, dest=dest, dest_port=p, minutes=1) for p in range(1, 31)))
            s.write(*(record(src=STRANGER, dest=f"10.0.1.{i}", minutes=1) for i in range(1, 31))).step()
            with Live() as db:
                db.patterns(config.read())
            loud = lambda: sorted((f["detail"].get("source", STRANGER), f["loud"]) for f in s.flags() if f["kind"] == "behaviour")
            self.assertEqual(loud(), [(HOME, True), (STRANGER, False), (STRANGER, False)])
            with Live() as db:
                db.apply(body(2, entry(2)))
            self.assertEqual({(f["detail"]["version"], f["loud"]) for f in s.flags() if f["kind"] == "community"}, {(2, False)})

    def test_history_keeps_the_direction(self):
        with self.site() as s:
            s.write(record(src=STRANGER, dest=HOME, src_port=51000, dest_port=22)).step()
            with Live() as db:
                db.apply(body(1, listed(1, "ip", STRANGER, body={"kind": "ip", "value": STRANGER, "reason": "scanning"}, severity="high", confidence="high")))
            self.assertEqual(s.flags(), [])

    def test_flags_of_0_3_are_sorted_once(self):
        with self.site() as s:
            s.write(record(src=STRANGER, dest=HOME, src_port=51000, dest_port=22), record(dest=OTHER_IP),
                    record(src=OTHER_IP, dest=HOME, src_port=51000, dest_port=22)).step()
            with Live() as db:
                at = stamp(now())
                for key, ip, level in ((f"1|{STRANGER}|{HOME}", STRANGER, 2), (f"2|{STRANGER}|{HOME}", STRANGER, 1),
                                       (f"1|{OTHER_IP}|{HOME}", OTHER_IP, 2), (f"1|{BAD_IP}|{HOME}", BAD_IP, 2)):
                    db.flag("sensor", key, "old", HOME, "ip", ip, at, at, 1, {"level": level})
                db.sort_old_flags(config.read())
                db.flag("sensor", "late", "new", HOME, "ip", STRANGER, at, at, 1, {"level": 2})
                db.sort_old_flags(config.read())
                self.assertEqual(sorted((f["subject"], f["loud"]) for f in db.flags()),
                                 sorted([(OTHER_IP, True), (BAD_IP, True), (STRANGER, False), (STRANGER, True)]))
                self.assertEqual([r["n"] for r in db.scans()], [1])
            s.write(knock(sid=1)).step()
            with Live() as db:
                self.assertEqual([(r["title"], r["records"]) for r in db.scans()], [("old", 2)], "new records join the old flag")


if __name__ == "__main__":
    unittest.main()
