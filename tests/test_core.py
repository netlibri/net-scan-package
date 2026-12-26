# SPDX-License-Identifier: GPL-3.0-or-later
import json
import random
import tempfile
import unittest
from pathlib import Path

from cnd import eve, policy
from cnd.store import Store
from tests.helpers import CHECK, NOW, SITE, alert, approvals, exceptions, go, write

ROOT = Path(__file__).resolve().parent.parent


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.db = self.dir / "state.db"

    def eve(self, rows, name="eve.json"):
        return write(self.dir / name, rows)


class Reading(Base):
    def test_bad_lines_are_counted_with_reasons_and_good_ones_survive(self):
        f = self.dir / "eve.json"
        good = json.dumps(alert(1))
        f.write_bytes(b"\n".join([
            b"not json", b"[1,2]", b"\xff\xfe", json.dumps(alert(2, timestamp="2026-12-08T09:00:00")).encode(),
            json.dumps(alert(3, timestamp=None)).encode(), json.dumps(alert(4, src_ip="nope")).encode(),
            json.dumps(alert(4, dest_port="443")).encode(), json.dumps({"event_type": "alert"}).encode(),
            json.dumps({"event_type": "flow", "timestamp": "2026-12-08T09:00:00+0000"}).encode(),
            b"", good.encode()]) + b"\n")
        r = eve.read(f, "gw-1")
        self.assertEqual([e.line for e in r.events], [11])
        self.assertEqual([s["line"] for s in r.skipped], [1, 2, 3, 4, 5, 6, 7, 8])
        self.assertTrue(all(s["reason"] for s in r.skipped))
        self.assertEqual(r.other_types, {"flow": 1})
        self.assertEqual(r.lines, 11)
        self.assertEqual(r.events[0].raw, good)

    def test_hostile_json_does_not_stop_the_reader(self):
        f = self.dir / "eve.json"
        f.write_text("[" * 200000 + "\n" + '{"event_type": NaN}\n' + '{"a":' + "9" * 5000 + "}\n"
                     + '{"x":"' + "y" * (eve.MAX_LINE + 5) + '"}\n' + json.dumps(alert(1)) + "\n")
        r = eve.read(f, "gw-1")
        self.assertEqual(len(r.skipped), 4)
        self.assertEqual([e.line for e in r.events], [5])

    def test_partial_last_line_is_reported_then_read_once_complete(self):
        text = json.dumps(alert(0)) + "\n" + json.dumps(alert(1))
        f = self.dir / "eve.json"
        f.write_text(text[:-20])
        first = go(self.db, [f], approvals())
        self.assertTrue(first["input"]["files"][0]["incomplete_last_line"])
        self.assertEqual(first["input"]["alerts_read"], 1)
        f.write_text(text + "\n")
        second = go(self.db, [f], approvals())
        self.assertEqual((second["input"]["new_records"], second["input"]["duplicate_records"]), (1, 1))


class Assessing(Base):
    def test_approved_case_is_visible_without_notification(self):
        r = go(self.db, [self.eve([alert(m) for m in range(5)])], approvals())
        self.assertEqual([f["status"] for f in r["findings"]], ["authorised"])
        self.assertEqual(r["notifications"], [])

    def test_changed_fifth_destination_cites_the_exact_record(self):
        rows = [alert(m, f"198.51.100.{m}") for m in range(4)] + [alert(4, "203.0.113.9")]
        r = go(self.db, [self.eve(rows)], approvals())
        [f] = r["findings"]
        [x] = f["exceptions"]
        self.assertEqual((x["destination"], x["status"], x["reasons"]),
                         ("203.0.113.9", "review_required", ["destination_outside_scope"]))
        self.assertEqual([e["line"] for e in x["evidence"]], [5])
        raw = (self.dir / "eve.json").read_bytes().splitlines()[4]
        import hashlib
        self.assertEqual(x["evidence"][0]["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(len(f["destinations"]), 5)
        self.assertEqual(len(r["notifications"]), 1)

    def test_unexpected_middle_event(self):
        rows = [alert(m) for m in range(5)]
        rows[2]["dest_ip"] = "203.0.113.9"
        [x] = exceptions(go(self.db, [self.eve(rows)], approvals()))
        self.assertEqual([e["line"] for e in x["evidence"]], [3])

    def test_start_is_inclusive_and_end_is_exclusive(self):
        g = approvals(start="2026-12-08T09:01:00+00:00", end="2026-12-08T09:03:00+00:00")
        [x] = exceptions(go(self.db, [self.eve([alert(m) for m in range(5)])], g))
        self.assertEqual([e["line"] for e in x["evidence"]], [1, 4, 5])
        self.assertEqual(x["reasons"], ["outside_approved_time"])

    def test_missing_approval_records_are_uncertainty_not_violation(self):
        f = self.eve([alert(m) for m in range(5)])
        r = go(self.db, [f], None)
        [x] = exceptions(r)
        self.assertEqual((x["status"], x["reasons"]), ("insufficient_evidence", ["approval_records_unavailable"]))
        self.assertEqual(len(r["notifications"]), 1)
        gap = approvals(records_cover={"start": "2026-12-01T00:00:00+00:00", "end": "2026-12-02T00:00:00+00:00"},
                        destinations=["203.0.113.0/24"])
        [x] = exceptions(go(self.dir / "b.db", [f], gap))
        self.assertEqual(x["reasons"], ["approval_records_do_not_cover_time"])

    def test_no_related_approval_in_complete_records_requires_review(self):
        [x] = exceptions(go(self.db, [self.eve([alert(0)])], approvals(sources=["192.0.2.200"])))
        self.assertEqual((x["status"], x["reasons"]), ("review_required", ["no_approval_for_source"]))

    def test_missing_port_cannot_confirm_or_deny(self):
        [x] = exceptions(go(self.db, [self.eve([alert(0, dest_port=None)])], approvals()))
        self.assertEqual((x["status"], x["reasons"]), ("insufficient_evidence", ["event_field_missing:dest_port"]))

    def test_two_partial_approvals_do_not_combine(self):
        g = approvals(ports=[8443])
        g["approvals"].append(dict(g["approvals"][0], id="CHG-2", ports=[443], destinations=["203.0.113.1"]))
        [x] = exceptions(go(self.db, [self.eve([alert(0)])], g))
        self.assertEqual(x["status"], "review_required")

    def test_retroactive_approval_is_disclosed(self):
        r = go(self.db, [self.eve([alert(0)])], approvals(recorded_at="2026-12-08T18:00:00+00:00"))
        self.assertEqual(r["findings"][0]["status"], "authorised")
        self.assertIn("approval_recorded_after_event", r["findings"][0]["notes"])

    def test_equivalent_offsets_give_the_same_occurrence(self):
        a = self.eve([alert(0)])
        b = self.eve([alert(0, timestamp="2026-12-08T10:00:00.000000+01:00")], "b.json")
        go(self.db, [a], approvals())
        r = go(self.db, [b], approvals())
        self.assertEqual(r["input"]["new_records"], 0)
        self.assertEqual(r["findings"][0]["status"], "authorised")

    def test_unmapped_alerts_are_disclosed(self):
        other = alert(0)
        other["alert"]["signature_id"] = 2000001
        r = go(self.db, [self.eve([other])], approvals())
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["coverage"]["alerts_no_check_covers"], {"2000001": 1})
        self.assertIn("not evidence", r["coverage"]["caution"])


class Repeating(Base):
    ROWS = [alert(m) for m in range(4)] + [alert(4, "203.0.113.9")]

    def test_second_run_is_silent_and_identical(self):
        f = self.eve(self.ROWS)
        a, b = go(self.db, [f], approvals()), go(self.db, [f], approvals())
        self.assertEqual((len(a["notifications"]), len(b["notifications"])), (1, 0))
        self.assertEqual(a["findings"], b["findings"])

    def test_order_and_repeated_lines_do_not_matter(self):
        rows = self.ROWS + [alert(20, "203.0.113.10"), alert(70 - 60, "198.51.100.3")]
        base = go(self.db, [self.eve(rows)], approvals())
        strip = lambda r: [(f["id"], f["status"], [(x["id"], x["reasons"], x["events"]) for x in f["exceptions"]])
                           for f in r["findings"]]
        for seed in range(10):
            mixed = rows + rows[:3]
            random.Random(seed).shuffle(mixed)
            r = go(self.dir / f"{seed}.db", [self.eve(mixed, f"{seed}.json")], approvals())
            self.assertEqual(strip(r), strip(base))
            self.assertEqual(r["input"]["duplicate_records"], 3)

    def test_rotation_does_not_repeat_and_keeps_evidence(self):
        f = self.eve(self.ROWS)
        go(self.db, [f], approvals())
        f.rename(self.dir / "eve.json.1")
        self.eve([alert(5)])
        r = go(self.db, [self.dir / "eve.json.1", f], approvals())
        self.assertEqual((r["input"]["new_records"], r["notifications"]), (1, []))
        with Store(self.db) as s:
            occ = exceptions(r)[0]["evidence"][0]["occurrence"]
            self.assertEqual(json.loads(s.raw(occ))["dest_ip"], "203.0.113.9")

    def test_truncated_file_does_not_erase_findings(self):
        f = self.eve(self.ROWS)
        a = go(self.db, [f], approvals())
        f.write_text("")
        b = go(self.db, [f], approvals())
        self.assertEqual(a["findings"], b["findings"])
        self.assertEqual(b["notifications"], [])

    def test_late_arrival_notifies_only_the_new_exception(self):
        go(self.db, [self.eve(self.ROWS)], approvals())
        r = go(self.db, [self.eve([alert(2, "203.0.113.77"), alert(5, "203.0.113.9")], "late.json")], approvals())
        [n] = r["notifications"]
        self.assertEqual([x["destination"] for x in n["exceptions"]], ["203.0.113.77"])
        self.assertEqual(len(r["findings"]), 1)

    def test_shared_addresses_on_two_sensors_stay_separate(self):
        f = self.eve(self.ROWS)
        go(self.db, [f], approvals(sensors=["gw-1"]))
        r = go(self.db, [f], approvals(sensors=["gw-1"]), sensor="gw-2")
        by = {x["sensor"]: x for x in r["findings"]}
        self.assertEqual(by["gw-1"]["status"], "review_required")
        self.assertEqual(by["gw-2"]["status"], "insufficient_evidence")
        self.assertEqual(r["input"]["new_records"], 5)

    def test_correction_supersedes_keeps_history_and_reopens_visibly(self):
        f = self.eve(self.ROWS)
        go(self.db, [f], approvals())
        wide = approvals(destinations=["198.51.100.0/29", "203.0.113.9"], snapshot="s2")
        r = go(self.db, [f], wide)
        self.assertEqual((r["findings"][0]["status"], r["notifications"]), ("authorised", []))
        self.assertEqual(len(r["corrections"]), 1)
        with Store(self.db) as s:
            h = [a["status"] for a in s.history() if a["revision"] and a["line"] == 5]
            self.assertEqual(h, ["review_required", "authorised"])
            with self.assertRaises(Exception):
                s.db.execute("DELETE FROM assessments")
        r = go(self.db, [f], approvals())
        self.assertTrue(r["notifications"][0]["reopened"])
        self.assertEqual(go(self.db, [f], approvals())["notifications"], [])

    def test_losing_the_approval_file_does_not_downgrade_a_known_result(self):
        f = self.eve(self.ROWS)
        go(self.db, [f], approvals())
        r = go(self.db, [f], None)
        self.assertEqual(r["findings"][0]["status"], "review_required")
        self.assertIn("assessed_with_earlier_approval_records", r["findings"][0]["notes"])
        self.assertEqual(r["notifications"], [])

    def test_pruned_history_is_named(self):
        f = self.eve(self.ROWS)
        go(self.db, [f], approvals())
        with Store(self.db) as s:
            self.assertEqual(s.prune(policy.instant("2026-12-08T12:00:00+00:00"), NOW), 5)
        r = go(self.db, [], approvals(), since=policy.instant("2026-12-08T00:00:00+00:00"),
               until=policy.instant("2026-12-09T00:00:00+00:00"))
        self.assertEqual(r["coverage"]["history"], "insufficient_history")
        self.assertEqual(r["findings"], [])
        self.assertIn("removed", r["coverage"]["history_detail"])
        self.assertEqual(r["exceptions_closed"], [], "removing evidence must not look like a resolution")
        r = go(self.db, [], approvals())
        self.assertEqual(r["exceptions_closed"], [])

    def test_operator_label_silences_only_its_exception(self):
        rows = self.ROWS + [alert(5, "203.0.113.10")]
        f = self.eve(rows)
        x = exceptions(go(self.db, [f], approvals()))
        with Store(self.db) as s:
            s.label(x[0]["id"], "expected_here", "checked", NOW)
            with self.assertRaises(ValueError):
                s.label(x[0]["id"], "evil", "", NOW)
        y = exceptions(go(self.db, [f], approvals()))
        self.assertEqual([(i["label"], i["needs_attention"]) for i in y], [("expected_here", False), (None, True)])
        self.assertEqual(y[0]["status"], "review_required")


class Overlap(Base):
    def test_second_check_does_not_repeat_what_the_first_reported(self):
        f = self.eve([alert(0), alert(1, "203.0.113.9"), alert(50, "198.51.100.2")])
        g = approvals(end="2026-12-08T09:30:00+00:00")
        hours = dict(CHECK, check_id="hours", compare=["time"])
        go(self.db, [f], g, [hours])
        r = go(self.db, [f], g, [hours, CHECK])
        self.assertEqual([x["destination"] for n in r["notifications"] for x in n["exceptions"]], ["203.0.113.9"])
        [same] = [x for x in exceptions(r) if x["already_reported_by"]]
        self.assertEqual((same["destination"], same["already_reported_by"]), ("198.51.100.2", ["hours"]))
        # A new record at a known destination is still news.
        r = go(self.dir / "c.db", [f], g, [hours, CHECK])
        self.assertEqual(sorted(x["destination"] for n in r["notifications"] for x in n["exceptions"]),
                         ["198.51.100.2", "203.0.113.9"])


class Definitions(Base):
    def test_checks_are_closed_data(self):
        for bad in ({"exec": "id"}, {"compare": ["payload"]}, {"window_minutes": 0}, {"window_minutes": True},
                    {"max_events": 10**9}, {"activity": "x"}, {"revision": 0}, {"check_id": "../x"},
                    {"compare": []}, {"title": "a\nb"}, {"expires": "2027-01-01"}):
            with self.subTest(bad), self.assertRaises(policy.Invalid):
                policy.parse_check({**CHECK, **bad})

    def test_malformed_policies_are_refused(self):
        for over in ({"ports": [70000]}, {"end": "2026-12-08T09:00:00+00:00"}, {"destinations": ["x"]},
                     {"start": "2026-12-08T09:00:00"}, {"extra": 1}):
            with self.subTest(over), self.assertRaises(policy.Invalid):
                policy.parse_approvals(approvals(**over))

    def test_older_or_altered_revision_is_refused(self):
        f = self.eve([alert(0)])
        go(self.db, [f], approvals(), [dict(CHECK, revision=2)])
        for c in (CHECK, dict(CHECK, revision=2, window_minutes=5)):
            with self.assertRaises(policy.Invalid):
                go(self.db, [f], approvals(), [c])

    def test_new_revision_cannot_regroup_old_findings(self):
        f = self.eve([alert(0, "203.0.113.9")])
        go(self.db, [f], approvals())
        with self.assertRaises(policy.Invalid):
            go(self.db, [f], approvals(), [dict(CHECK, revision=2, window_minutes=30)])
        r = go(self.db, [f], approvals(), [dict(CHECK, revision=2, title="Clearer title")])
        self.assertEqual(r["notifications"], [])

    def test_expired_check_is_not_applied_and_is_reported(self):
        r = go(self.db, [self.eve([alert(0)])], approvals(), [dict(CHECK, expires="2026-12-01T00:00:00+00:00")])
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["checks"][0]["applied"], "expired")

    def test_work_limit_reports_partial_result(self):
        r = go(self.db, [self.eve([alert(m) for m in range(5)])], approvals(), [dict(CHECK, max_events=3)])
        self.assertEqual(r["checks"][0]["not_assessed"], 2)
        self.assertEqual(r["findings"][0]["events"], 3)


class Baseline(Base):
    """The original 15 cases. Labels are read only here, never by the product."""

    def test_all_fifteen_cases_from_ungrouped_input(self):
        labels = json.loads((ROOT / "baseline/labels.json").read_text())
        sids = {"inventory": 9900001, "backup": 9900002, "monitor": 9900003}
        names = {"inventory": "inventory", "backup": "backup", "monitor": "monitoring"}
        site = dict(SITE, activities={names[k]: {"signature_ids": [v]} for k, v in sids.items()})
        for case, expected in labels.items():
            family = case.split("-")[0]
            grant = json.loads((ROOT / "baseline/cases" / case / "approval.json").read_text())
            g = grant and approvals(activity=names[family], sources=[grant["src_ip"]], destinations=[grant["dest_ip"]],
                                    ports=[grant["dest_port"]], start=grant["start"], end=grant["end"])
            check = dict(CHECK, activity=names[family])
            with self.subTest(case):
                r = go(self.dir / f"{case}.db", [ROOT / "baseline/cases" / case / "eve.json"], g, [check], site=site)
                got = sorted(e["line"] for x in exceptions(r) for e in x["evidence"])
                self.assertEqual(got, expected)
                want = {"missing": "insufficient_evidence", "approved": "authorised"}
                self.assertEqual(r["findings"][0]["status"], want.get(case.split("-", 1)[1], "review_required"))


class HeldOut(Base):
    def test_real_suricata_output_with_out_of_order_middle_exception(self):
        """Written by Suricata 7.0.3 from an invented capture. Not one of the original families."""
        load = lambda n: json.loads((ROOT / "examples" / n).read_text())
        check = json.loads((ROOT / "cnd/builtin/inventory-scope.json").read_text())
        site = load("site.json")
        r = go(self.db, [ROOT / "examples/suricata-7.0.3-inventory.eve.json"], load("approvals.json"), [check], site=site)
        [x] = exceptions(r)
        self.assertEqual((x["destination"], x["status"]), ("203.0.113.77", "review_required"))
        self.assertEqual(r["input"]["other_event_types"], {"flow": 5, "stats": 1})


if __name__ == "__main__":
    unittest.main()
