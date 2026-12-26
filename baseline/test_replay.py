# SPDX-License-Identifier: GPL-3.0-or-later
import json
import unittest
from unittest.mock import patch
import replay

class Checks(unittest.TestCase):
    def setUp(self):
        self.result = replay.evaluate()
        self.cases = self.result["cases"]

    def test_expected_lines(self):
        for case, data in self.cases.items():
            with self.subTest(case=case):
                self.assertEqual(sorted(data["expected"]), data["full"]["review_lines"])

    def test_same_volume_different_visibility(self):
        a, b = (self.result["summary"][m] for m in ("first","full"))
        self.assertEqual(a["cards"], b["cards"])
        self.assertIn("inventory-extra-target", a["missed_cases"])
        self.assertFalse(b["missed_cases"] or b["extra_cases"])

    def test_approval_is_only_change(self):
        for variant in ("expired","missing","boundary"):
            for name in ("inventory","backup","monitor"):
                def rows(v):
                    return (replay.ROOT/"cases"/f"{name}-{v}"/"eve.json").read_bytes()
                self.assertEqual(rows("approved"),rows(variant))

    def test_local_time(self):
        self.assertEqual(replay.instant("2026-12-08T09:01:00+00:00"),
                         replay.instant("2026-12-08T10:01:00+01:00"))
        with self.assertRaises(ValueError):
            replay.instant("2026-12-08T09:00:00")

    def test_same_rows_reversed(self):
        folder = replay.ROOT / "cases" / "backup-extra-target"
        rows = [json.loads(s) for s in (folder/"eve.json").read_text().splitlines()]
        grant = json.loads((folder/"approval.json").read_text())
        self.assertEqual(replay.summarise(rows[::-1],grant)["review_lines"],[1])

    @patch("replay.http.client.HTTPConnection")
    def test_explain_isolated(self, connection):
        c = connection.return_value
        response = c.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"message":{"content":"Test draft"}}'
        card = self.cases["backup-extra-target"]["full"]
        self.assertEqual(replay.explain(card),"Test draft")
        connection.assert_called_once_with("127.0.0.1",11434,timeout=90)
        body = json.loads(c.request.call_args.args[2])
        self.assertNotIn("203.0.113",str(body))
        self.assertNotIn("expected",str(body))
        self.assertIn("outside approved scope",str(body))
        response.status = 302
        with self.assertRaises(ValueError):
            replay.explain(card)

if __name__ == "__main__":
    unittest.main()
