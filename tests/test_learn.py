# SPDX-License-Identifier: GPL-3.0-or-later
"""Learning on one machine: what is kept, and what the user's corrections change. All traffic is invented."""
import io
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from cnd import config, dashboard
from cnd.learn import Detector, Learner
from cnd.live import Live, detector_for, monitor, step
from cnd.patterns import LIMITS, VERSION
from tests.test_monitor import Browser, LiveBase, Site

ME, OTHER = "10.0.0.5", "10.0.0.6"
DAY, HOUR = 86400, 3600
START = (int(time.time()) // DAY - 20) * DAY


def flow(at, dest, src=ME, port=443, **more):
    text = datetime.fromtimestamp(at, timezone.utc).isoformat()
    counts = {"pkts_toserver": 5, "pkts_toclient": 5, "bytes_toserver": 500, "bytes_toclient": 500} | more
    return {"timestamp": text, "event_type": "flow", "src_ip": src, "src_port": 50000, "dest_ip": dest, "dest_port": port, "proto": "TCP",
            "flow": {"start": text, "end": text} | counts}


def calls(day, dest, every=300, hours=range(9, 14), wobble=0, **more):
    """Even calls, or uneven ones with a wobble (a share of the gap)."""
    return [flow(START + day * DAY + h * HOUR + i * every + (i * 7919 % 100) / 100 * wobble * every, dest, **more)
            for h in hours for i in range(HOUR // every)]


def usual(days, src=ME):
    """An ordinary day: something at every hour."""
    return [flow(START + d * DAY + h * HOUR + 7 * d, "198.51.100.1", src) for d in days for h in range(24)]


class Learning(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "learned.db"

    def run_days(self, rows, detector=None):
        detector = detector or Detector(["10.0.0.0/8"], self.path)
        rows = sorted(rows, key=lambda r: r["timestamp"])
        for i in range(0, len(rows), 50):
            detector.rows(rows[i:i + 50])
        return detector

    def found(self):
        with Learner(self.path) as known:
            return [(m, d - START // DAY, f["kind"], f["address"]) for m, d, found in known.lines() for f in found]

    def do(self, name, *args):
        with Learner(self.path) as known:
            return getattr(known, name)(*args)

    def number(self, address):
        with Learner(self.path) as known:
            return next(f["id"] for _, _, found in known.lines() for f in found if f["address"] == address)

    def test_what_was_learned_survives_a_restart(self):
        self.run_days(usual(range(7)) + calls(2, "203.0.113.5"))
        self.assertEqual(self.do("learning"), (1, 0))
        self.assertEqual(self.found(), [])
        self.run_days(usual(range(7, 10)) + calls(8, "203.0.113.5") + calls(8, "203.0.113.9"))
        self.assertEqual(self.found(), [(ME, 8, "regular_calls", "203.0.113.9")])

    def test_a_restart_in_the_middle_does_not_lose_slow_calls(self):
        rows = sorted(usual(range(9)) + calls(8, "203.0.113.9", hours=range(9, 12)), key=lambda r: r["timestamp"])
        cut = next(i for i, r in enumerate(rows) if r["timestamp"][:13] == datetime.fromtimestamp(START + 8 * DAY + 12 * HOUR, timezone.utc).isoformat()[:13])
        early = next(i for i, r in enumerate(rows) if r["timestamp"] >= datetime.fromtimestamp(START + 8 * DAY + 11 * HOUR, timezone.utc).isoformat())
        detector = self.run_days(rows[:early])
        detector.rows([flow(START + 8 * DAY + 12 * HOUR + 1, "198.51.100.1")])  # Closes the hours up to 11.
        self.assertEqual(self.found(), [])
        self.run_days(rows[early:cut] + rows[cut:] + usual([9]))
        self.assertEqual(self.found(), [(ME, 8, "regular_calls", "203.0.113.9")])

    def test_ordinary_covers_the_service_on_that_machine_only(self):
        self.run_days(usual(range(8)) + usual(range(8), OTHER) + calls(7, "203.0.113.9") + usual([8]))
        self.do("ordinary", self.number("203.0.113.9"))
        self.run_days(usual(range(8, 11)) + usual(range(8, 11), OTHER) + calls(9, "203.0.113.9") + calls(9, "203.0.113.10") + calls(9, "203.0.113.9", src=OTHER))
        self.assertEqual(sorted(self.found()), [(ME, 9, "regular_calls", "203.0.113.10"), (OTHER, 9, "regular_calls", "203.0.113.9")])

    def test_ordinary_scan_covers_one_port_and_never_all_scans(self):
        scan = lambda day, port: [flow(START + day * DAY + 9 * HOUR + i, f"203.0.113.{i + 1}", port=port, pkts_toclient=0) for i in range(40)]
        self.run_days(usual(range(2)) + scan(0, 9100))
        self.do("ordinary", self.number(""))
        self.assertEqual(self.found(), [])
        with Learner(self.path) as known:
            known.db.execute("UPDATE most SET fan=0")
        self.run_days(usual(range(2, 4)) + scan(2, 9100) + scan(2, 23))
        with Learner(self.path) as known:
            self.assertEqual([f["port"] for _, _, found in known.lines() for f in found], [23])

    def test_missed_address_is_watched_at_once_on_every_machine(self):
        detector = self.run_days(usual(range(2)))
        self.assertEqual(self.do("missed", ME, "203.0.113.77"), "nothing_measured")
        detector.rows([])
        detector.rows([flow(START + 2 * DAY, "203.0.113.77", OTHER)])  # Known within the same pass, not after the hour.
        self.assertEqual(self.found(), [(OTHER, 2, "pointed_out", "203.0.113.77")])

    def test_missed_name_covers_the_names_below_it(self):
        self.do("missed", "", "bad.example.org")
        answer = lambda ip, name: {"timestamp": "2026-12-08T09:00:00+00:00", "event_type": "dns", "dns": {"type": "answer", "rrname": name, "grouped": {"A": [ip]}}}
        self.run_days([]).rows([answer("203.0.113.1", "x.bad.example.org"), answer("203.0.113.2", "notbad.example.org"),
                                flow(START, "203.0.113.1"), flow(START, "203.0.113.2")])
        self.assertEqual([f[3] for f in self.found()], ["203.0.113.1"])

    def test_missed_teaches_the_smallest_safe_rule_and_can_be_taken_back(self):
        short = dict(hours=range(9, 11))  # Two hours, while three are needed.
        self.run_days(usual(range(10)) + calls(9, "203.0.113.20", **short) + usual([10]))
        self.assertEqual(self.found(), [])
        with Learner(self.path) as known:  # Seven days of measurements.
            known.measured((START // HOUR) + 24, ME, [("198.51.100.9", 443, "", 0.1, 9, 0.1, 9, 9, 60)])
            for d in range(2, 9):
                known.measured((START // HOUR) + d * 24, ME, [("198.51.100.9", 443, "", 0.1, 9, 0.1, 9, 9, 60)])
        self.assertEqual(self.do("missed", ME, "203.0.113.20"), "learned")
        self.assertEqual(self.do("get", "taught"), {"hours": 2})
        self.run_days(usual(range(11, 13)) + calls(11, "203.0.113.21", **short))
        self.assertEqual(self.found(), [(ME, 11, "regular_calls", "203.0.113.21")])
        self.do("take_back", 1)
        self.assertEqual(self.do("limits"), LIMITS)

    def past(self, known, ordinary):
        """Ten days with some ordinary services that call evenly for two hours, and one address to point out."""
        first = START // HOUR
        for d in range(10):
            known.measured(first + d * 24, ME, [("198.51.100.9", 443, "", 0.1, 9, 0.1, 9, 9, 60)])
        for i in range(ordinary):
            for h in (9, 10):
                known.measured(first + i * 24 + h, ME, [(f"198.51.100.{20 + i}", 443, "", 0.9, 12, 0.9, 12, 12, 60)])
        for h in (9, 10):
            known.measured(first + 9 * 24 + h, ME, [("203.0.113.20", 443, "", 0.9, 12, 0.9, 12, 12, 60)])

    def test_no_rule_is_learned_that_would_report_ordinary_traffic(self):
        with Learner(self.path) as known:
            self.past(known, 2)
            self.assertEqual(known.missed(ME, "203.0.113.20"), "only_watched")
            self.assertEqual(known.limits(), LIMITS)
            self.assertIn("203.0.113.20", known.profile().watched)

    def test_a_taught_rule_with_two_wrong_findings_is_taken_back(self):
        with Learner(self.path) as known:
            self.past(known, 1)
            self.assertEqual(known.missed(ME, "203.0.113.20"), "learned")
            for i, day in enumerate((5, 6)):
                self.assertEqual(known.limits()["hours"], 2)
                known.report([{"machine": ME, "kind": "regular_calls", "address": f"203.0.113.{30 + i}", "port": 443, "day": START // DAY + day,
                               "measured": 12, "examples": []}], {})
                known.ordinary(i + 1)
            self.assertEqual(known.limits(), LIMITS)

    def test_a_rule_needs_seven_days_and_limits_stay_inside_their_range(self):
        with Learner(self.path) as known:
            known.measured(START // HOUR, ME, [("203.0.113.20", 443, "", 0.9, 12, 0.9, 12, 12, 60)])
            self.assertEqual(known.missed(ME, "203.0.113.20"), "too_early")
            known.set("taught", {"hours": 0, "fan_out": 1, "beats": 6})
            self.assertEqual(known.limits(), LIMITS | {"beats": 6})

    def test_central_limits_apply_and_what_was_taught_is_checked_again(self):
        sent = lambda **limits: {"detector": VERSION, "limits": limits}
        with Learner(self.path) as known:
            self.past(known, 1)
            known.missed(ME, "203.0.113.20")
            self.assertEqual(known.limits()["hours"], 2)
            before = known.get("version")
            known.install(sent(regular=0.75, fan_out=30))  # Between two steps.
            self.assertGreater(known.get("version"), before)
            self.assertEqual((known.limits()["regular"], known.limits()["fan_out"], known.limits()["hours"]), (0.75, 30, 2))
            known.install(sent(hours=1))  # Already finds it, so nothing is left to teach.
            self.assertEqual((known.limits()["hours"], known.get("taught")), (1, {}))
            self.assertEqual(known.pointed()[0]["answer"], "already_found")
            known.install(sent(beats=20))  # The past is judged afresh with the stricter limit.
            self.assertEqual(known.limits()["beats"], 8)
            known.install(sent(fan_out=30) | {"detector": VERSION + 1})
            self.assertEqual(known.limits()["fan_out"], LIMITS["fan_out"])

    def test_central_limits_with_three_wrong_findings_are_set_aside_until_others_come(self):
        sent = {"detector": VERSION, "limits": {"fan_out": 10}}
        with Learner(self.path) as known:
            known.install(sent)
            wrong = lambda i, measured: known.report([{"machine": ME, "kind": "many_unanswered", "address": "", "port": 100 + i, "day": 100 + i,
                                                       "measured": measured, "examples": []}], {})
            for i in range(5):  # The built-in limit of 20 finds these too, so they say nothing about the new one.
                wrong(i, 50)
                known.ordinary(i + 1)
            for i in range(5, 8):
                self.assertEqual(known.limits()["fan_out"], 10)
                wrong(i, 15)
                known.ordinary(i + 1)
            self.assertEqual(known.limits(), LIMITS)
            known.install(sent | {"limits": {"fan_out": 15}})
            self.assertEqual(known.limits()["fan_out"], 15)

    def test_published_patterns_apply_to_their_ports_and_unknown_ones_are_skipped_alone(self):
        rule = {"id": "P-1", "version": 1, "kind": "regular_calls", "port": 8081, "unnamed": True, "every_from": 840, "every_to": 960, "hours": 3}
        bad = [rule | {"kind": "new_kind"}, rule | {"later": 1}, rule | {"port": 0}, rule | {"every_to": 800}, rule | {"hours": "3"}, rule | {"unnamed": 1}, 5]
        with Learner(self.path) as known:
            known.set("patterns", [*bad, rule])
            known.changed()
            self.assertEqual(known.patterns(), [rule])
        named = {"timestamp": "2026-12-08T09:00:00+00:00", "event_type": "tls", "dest_ip": "203.0.113.53", "tls": {"sni": "a.example.org"}}
        self.run_days([]).rows([named])
        slow = dict(every=900, hours=range(9, 13))
        self.run_days([named] + usual(range(9)) + calls(8, "203.0.113.50", port=8081, **slow) + calls(8, "203.0.113.51", port=8082, **slow)
                      + calls(8, "203.0.113.52", port=8081, every=1500, hours=range(9, 13)) + calls(8, "203.0.113.53", port=8081, **slow))
        self.assertEqual([f for f in self.found() if f[2] == "pattern"], [(ME, 8, "pattern", "203.0.113.50")])

    def test_a_published_pattern_also_finds_what_was_there_before_the_detector(self):
        """A program that calls from the first hour is learned as normal, and its pattern may be published only later."""
        rule = {"id": "P-1", "version": 1, "kind": "regular_calls", "port": 8081, "unnamed": True, "every_from": 840, "every_to": 960, "hours": 3}
        slow = dict(every=900, hours=range(9, 14))
        everyday = [x for day in range(9) for x in calls(day, "203.0.113.50", port=8081, **slow)]
        self.run_days(usual(range(8)) + [x for x in everyday if x["flow"]["start"] < calls(8, "203.0.113.50", port=8081, **slow)[0]["flow"]["start"]])
        self.assertEqual(self.found(), [])
        with Learner(self.path) as known:
            known.set("patterns", [rule])
            known.changed()
        self.run_days(usual([8, 9]) + calls(8, "203.0.113.50", port=8081, **slow))
        self.assertEqual([f for f in self.found() if f[2] == "pattern"], [(ME, 8, "pattern", "203.0.113.50")])
        self.path = self.path.with_name("other.db")
        with Learner(self.path) as known:
            known.set("patterns", [rule])
        self.run_days(usual(range(2)) + calls(0, "203.0.113.50", port=8081, **slow))
        self.assertEqual(self.found(), [(ME, 0, "pattern", "203.0.113.50")])
        with Learner(self.path) as known:
            known.ordinary(1)
        self.run_days(usual(range(3)) + calls(1, "203.0.113.50", port=8081, **slow))
        self.assertEqual(self.found(), [])

    def test_names_survive_a_restart(self):
        named = {"timestamp": "2026-12-08T09:00:00+00:00", "event_type": "tls", "dest_ip": "198.51.100.1", "tls": {"sni": "cdn.example.org"}}
        self.run_days([named] + usual(range(7)))
        self.assertEqual(Detector(["10.0.0.0/8"], self.path).watch.named, {"198.51.100.1": "cdn.example.org"})

    def test_repeated_quiet_calls_become_normal_but_reported_ones_do_not(self):
        rows = usual(range(12)) + [r for d in (7, 8, 9) for r in calls(d, "203.0.113.40", hours=[9])]
        self.run_days(rows + [r for d in (7, 8, 9) for r in calls(d, "203.0.113.41")])
        with Learner(self.path) as known:
            mine = known.profile().known[ME]
        self.assertIn(("203.0.113.40", 443), mine)
        self.assertNotIn(("203.0.113.41", 443), mine)

    def test_reliable_after_two_weeks_without_wrong_findings(self):
        with Learner(self.path) as known:
            for d in range(7):
                known.db.execute("INSERT INTO days VALUES(?,?)", (ME, d))
            known.set("began", 0)
            self.assertFalse(known.reliable(20))
            self.assertTrue(known.reliable(21))
            for i in range(2):
                known.report([{"machine": ME, "kind": "regular_calls", "address": f"203.0.113.{i}", "port": 443, "day": 15 + i, "measured": 9, "examples": []}], {})
            self.assertFalse(known.reliable(21))
            known.real(1)
            self.assertTrue(known.reliable(21))

    def test_hostile_and_future_lines_change_nothing(self):
        odd = [{}, {"event_type": "tls", "tls": {"sni": "a.example"}, "dest_ip": ["x"]}, {"event_type": "flow", "flow": 5},
               flow(time.time() + 40 * DAY, "203.0.113.1")]
        detector = self.run_days(usual(range(2)))
        clock = detector.watch.clock
        detector.rows(odd)
        self.assertEqual(detector.watch.clock, clock)


class Pages(LiveBase):
    def test_findings_and_corrections_on_the_dashboard(self):
        with Site(self, self.dir / "s"):
            b = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            today = int(time.time()) // DAY
            finding = {"machine": "<b>x</b>", "kind": "regular_calls", "address": "203.0.113.9", "port": 443, "day": today, "measured": 12, "examples": ["<i>"]}
            with Learner() as known:
                known.report([finding, finding | {"address": "203.0.113.10"}], {"203.0.113.9": "<u>n.example.org"})
            status, page = b.get("/experimental")
            self.assertEqual(status, 200)
            self.assertNotIn("<b>x", page)
            self.assertNotIn("<u>n", page)
            self.assertNotIn("Unusual on your network", b.get("/")[1])
            self.assertIn("Zero flagged items", b.get("/")[1])
            b.post("/ordinary", id=1)
            self.assertNotIn("203.0.113.9)", b.get("/experimental")[1])
            _, page = b.post("/real", id=2)
            self.assertIn("203.0.113.10", b.get("/flagged")[1])
            self.assertIn("Missed?", self.traffic(b))
            _, page = b.post("/missed", place="203.0.113.66", machine="", day="")
            self.assertIn("now watched on all your machines", b.get("/experimental")[1])
            self.assertIn("1 by 1 of your machines", b.get("/experimental")[1])
            self.assertEqual(b.post("/missed", place="10.0.0.9", machine="", day="")[0], 400)
            self.assertEqual(b.post("/missed", place="not a name", machine="", day="")[0], 400)
            b.post("/take-back", id=1)
            with Learner() as known:
                self.assertEqual(known.pointed(), [])

    def test_the_monitor_feeds_it_and_the_switch_stops_it(self):
        with Site(self, self.dir / "s") as s:
            detector = detector_for(config.read())
            s.write(*sorted(usual(range(9)) + calls(7, "203.0.113.9"), key=lambda r: r["timestamp"]))
            while step(config.read(), detector):
                pass
            with Learner() as known:
                self.assertEqual(len(known.lines()), 1)
            self.assertEqual(s.flags(), [])  # No alert on the main list.
            self.assertIs(detector_for(config.read(), detector), detector)
            old = config.read()
            del old["monitor"]["detector"]  # Settings of an earlier version.
            self.assertTrue(config.check(old)["monitor"]["detector"])
            cfg = config.read()
            cfg["monitor"]["detector"] = False
            self.assertIsNone(detector_for(cfg, detector))

    def test_the_service_keeps_running_if_the_detector_cannot_write(self):
        with Site(self, self.dir / "s") as s:
            s.write(*calls(0, "203.0.113.9"))
            (s.var / "learned.db").write_text("not a database, which is long enough to be read as one" * 9)
            stop = threading.Event()
            said = io.StringIO()
            with redirect_stdout(said):
                t = threading.Thread(target=monitor, args=(stop,))
                t.start()
                until = time.time() + 10
                while time.time() < until and not s.value("beat"):
                    time.sleep(0.05)
                stop.set()
                t.join(10)
            self.assertTrue(s.value("beat"))  # Listed threats are still checked.
            self.assertIn("detector", said.getvalue())
            b = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            self.assertEqual(b.get("/")[0], 200)

    def traffic(self, b):
        with Live() as live:
            hour = datetime.now(timezone.utc).isoformat()[:13]
            live.db.execute("INSERT INTO traffic VALUES(?,'10.0.0.5','203.0.113.66',443,'TCP','',1,100,50)", (hour,))
        return b.get("/traffic")[1]


if __name__ == "__main__":
    unittest.main()
