# SPDX-License-Identifier: GPL-3.0-or-later
import unittest

from cnd import patterns as p

local = p.inside(["192.168.0.0/16"])
DAY = 86400
LEARNED = dict(p.LIMITS, learn_days=1)


def flow(t, dest="203.0.113.5", port=443, src="192.168.1.2", back=5, sent=500, proto="TCP", seconds=1):
    return p.Flow(float(t), float(t) + seconds, src, dest, port, proto, 5, back, sent, 900 if back else 0)


def run(watch, flows=(), gone=(), named=None):
    watch.named.update(named or {})
    for at, item in sorted([(f.end, f) for f in flows] + [(g[0], g) for g in gone], key=lambda x: x[0]):
        watch.flow(item) if isinstance(item, p.Flow) else watch.gone(*item)
    return watch.finish()


def found(flows=(), learned=(), named=None, gone=(), before=()):
    """What a machine that has learned one ordinary day is told about the next."""
    profile = p.Profile()
    profile.days["192.168.1.2"].add(-1)
    run(p.Watch(local, profile, dict(p.LIMITS, learn_days=99)), learned, before)
    return run(p.Watch(local, profile, LEARNED, learning=False), flows, gone, named)


def kinds(*args, **more):
    return {f["kind"] for f in found(*args, **more)}


class Patterns(unittest.TestCase):
    def test_regular_calls_to_new_address(self):
        beat = [flow(i * 300) for i in range(48)]
        self.assertEqual(kinds(beat), {"regular_calls"})
        self.assertEqual(kinds(beat[:20]), set())  # Not yet for hours.
        self.assertEqual(kinds(beat, learned=beat), set())

    def test_slow_calls_add_up_over_the_day(self):
        self.assertEqual(kinds([flow(i * 1200) for i in range(9)]), set())
        self.assertEqual(kinds([flow(i * 1200) for i in range(24)]), {"regular_calls"})

    def test_named_services(self):
        beat = lambda port, hours: [flow(i * 60, port=port) for i in range(60 * hours)]
        name = {"203.0.113.5": "a.example.com"}
        self.assertEqual(kinds(beat(443, 2), named=name), set())
        self.assertEqual(kinds(beat(443, 6), named=name), {"regular_calls"})  # A new name that keeps calling for hours.
        self.assertEqual(kinds(beat(48101, 4), named=name), {"regular_calls"})
        profile = p.Profile()
        profile.owners.add("example.com")
        self.assertEqual(run(p.Watch(local, profile, dict(LEARNED, learn_days=0), learning=False), beat(443, 6), named=name), [])

    def test_names_in_the_log(self):
        row = {"event_type": "dns", "dns": {"type": "answer", "rrname": "A.Example.com", "grouped": {"A": ["203.0.113.5"]}}}
        self.assertEqual(p.names(row), [("203.0.113.5", "a.example.com")])

    def test_silent_time_and_name_servers_are_ignored(self):
        for port in (53, 123):
            calls = [flow(i * 60, f"203.0.113.{i % 60}", port, back=0, proto="UDP") for i in range(600)]
            self.assertEqual(kinds(calls), set())

    def test_messaging_services_move(self):
        beat = lambda dest: [flow(i * 300, dest, 5228) for i in range(48)]
        self.assertEqual(kinds(beat("203.0.113.9"), learned=beat("203.0.113.5")), set())
        self.assertEqual(kinds(beat("203.0.113.9")), {"regular_calls"})

    def test_programs_that_keep_moving(self):
        beat = lambda dest, port, hours=4: [flow(i * 300, dest, port) for i in range(12 * hours)]
        skype = [flow(i, f"203.0.113.{i}", 40000 + i) for i in range(1, 13)]
        self.assertEqual(kinds(beat("198.51.100.7", 40031), learned=skype), set())
        self.assertEqual(kinds(beat("198.51.100.7", 6667), learned=skype), {"regular_calls"})  # Another kind of port.
        self.assertEqual(kinds(beat("198.51.100.7", 443), learned=skype), {"regular_calls"})
        restless = [f for i in range(3) for f in beat(f"203.0.113.{i}", 20000 + 5000 * i)]
        self.assertEqual(kinds(beat("198.51.100.7", 6667), learned=restless), set())
        self.assertEqual(kinds(beat("198.51.100.7", 6667, 8), learned=restless), {"regular_calls"})

    def test_one_line_per_machine_and_day(self):
        many = [flow(i * 300 + n, f"198.51.100.{n}") for i in range(48) for n in range(9)]
        found_ = found(many)
        line, = p.lines(found_)
        self.assertEqual((len(found_), line["findings"], dict(line["kinds"]), len(line["examples"])), (9, 9, {"regular_calls": 9}, 5))

    def test_irregular_calls_are_quiet(self):
        self.assertEqual(kinds([flow(t) for t in (1, 5, 90, 100, 400, 1000, 1010, 1900, 1950, 3000)]), set())

    def test_scanning_needs_silence(self):
        scan = lambda back: [flow(i, f"198.51.100.{i}", 23, back=back) for i in range(1, 60)]
        self.assertIn("many_unanswered", kinds(scan(0)))
        self.assertEqual(kinds(scan(5)), set())

    def test_silent_addresses_add_up_over_the_day(self):
        calls = [flow(i * 3000, f"198.51.100.{i}", 449, back=0) for i in range(1, 15)]
        one, = found(calls)
        self.assertEqual((one["kind"], one["measured"], one["examples"][0]), ("silent_addresses", 14, "198.51.100.1"))
        self.assertEqual(kinds(calls, named={f"198.51.100.{i}": "x.example.com" for i in range(20)}), set())

    def test_names_that_do_not_exist(self):
        row = {"event_type": "dns", "timestamp": "2026-12-24T10:00:00.000000+0000", "src_ip": "192.168.1.2", "dest_ip": "192.168.1.1",
               "dest_port": 53, "dns": {"type": "answer", "rcode": "NXDOMAIN", "rrname": "Gone.Example.net"}}
        self.assertEqual(p.lookup(row)[1:], ("192.168.1.2", "gone.example.net"))
        self.assertEqual(p.lookup(row | {"src_ip": "192.168.1.1", "dest_ip": "192.168.1.2", "dest_port": 40000})[1], "192.168.1.2")
        for name in ("printer.lan", "wpad.example.net", "single"):
            self.assertIsNone(p.lookup(row | {"dns": row["dns"] | {"rrname": name}}))
        self.assertIsNone(p.lookup(row | {"dns": row["dns"] | {"rcode": "NOERROR"}}))
        made_up = [(i * 60, "192.168.1.2", f"x{i}.name{i}.pw") for i in range(40)]
        same = [(i * 30, "192.168.1.2", "gone.example.net") for i in range(100)]
        self.assertEqual(kinds(gone=made_up), {"missing_names"})
        self.assertEqual(kinds(gone=same), {"missing_name"})
        self.assertEqual(kinds(gone=same, before=same), set())

    def test_port_scan(self):
        self.assertEqual(kinds([flow(i, port=i, back=1) for i in range(1, 200)]), {"many_ports"})
        self.assertEqual(kinds([flow(i, "192.168.1.9", i, back=0, proto="UDP") for i in range(1, 200)]), set())  # Late replies to searches.

    def test_large_upload(self):
        self.assertEqual(kinds([flow(1, sent=90_000_000)]), {"large_upload"})
        self.assertEqual(kinds([flow(1, sent=90_000_000)], learned=[flow(1, sent=80_000_000)]), set())

    def test_quiet_while_learning(self):
        watch = p.Watch(local)
        beat = [flow(d * DAY + i * 300, f"203.0.113.{d}") for d in range(9) for i in range(48)]
        scan = [flow(i, f"198.51.100.{i}", 23, src="192.168.1.3", back=0) for i in range(1, 60)]
        out = run(watch, beat + scan)
        self.assertEqual({(f["machine"], f["kind"], f["day"]) for f in out},
                         {("192.168.1.3", "many_unanswered", 0), ("192.168.1.2", "regular_calls", 7), ("192.168.1.2", "regular_calls", 8)})

    def test_one_line_per_day(self):
        self.assertEqual(len(found([flow(i * 60) for i in range(300)])), 1)

    def test_others_are_ignored(self):
        self.assertEqual(kinds([flow(i * 60, src="203.0.113.9") for i in range(20)]), set())

    def test_memory_is_bounded(self):
        watch = p.Watch(local)
        for i in range(p.MOST + 500):
            watch.flow(flow(0, f"100.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}", i % 60000 + 1, back=0))
        hour, = watch.hours.values()
        self.assertLessEqual(max(map(len, (hour.calls, hour.sent, hour.silent, hour.ports))), p.MOST)

    def test_unusable_rows(self):
        for row in ({}, {"event_type": "flow"}, {"event_type": "flow", "flow": {"start": "x"}}, {"event_type": "dns", "dns": 3}):
            self.assertIsNone(p.from_eve(row))
            self.assertIsNone(p.lookup(row))
            self.assertEqual(p.names(row), [])


if __name__ == "__main__":
    unittest.main()
