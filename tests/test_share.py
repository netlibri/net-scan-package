# SPDX-License-Identifier: GPL-3.0-or-later
"""Capacity that the user lends: what is offered, asked and done. All traffic is invented or from public recordings."""
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import cnd
from cnd import config, dashboard, hubclient, setup, share
from cnd.policy import Invalid
from tests.test_monitor import Browser, LiveBase, Site

LENT = {"cores": 1, "memory": 2}
NONE = {"cores": 0, "memory": 0}


class Sharing(LiveBase):
    def test_answers_are_the_same_in_every_process_and_differ_by_pattern(self):
        rows = [r for r in share.recordings() if len(r["rows"]) < 3000][:3]
        a, b = ({"condition": "many_ports", "threshold": n, "window_hours": 1} for n in (2, 60000))
        with patch.object(share, "recordings", lambda: rows):
            self.assertEqual(share.answer(a), share.answer(dict(a)))
            self.assertNotEqual(share.answer(a), share.answer(b))

    def test_work_is_done_within_limits_in_processes_of_its_own(self):
        units = [{"n": n, "body": {"condition": "many_ports", "threshold": 50000 + n, "window_hours": 1}} for n in range(2)]
        code = "import json,sys; from cnd import share; print(json.dumps(share.compute(json.loads(sys.argv[1]), 2, 2)))"
        import subprocess
        import sys
        out = subprocess.run([sys.executable, "-c", code, json.dumps(units)], capture_output=True, text=True, timeout=60, cwd=Path(cnd.__file__).parent.parent)
        self.assertEqual(json.loads(out.stdout or out.stderr), {str(u["n"]): share.answer(u["body"]) for u in units})

    def test_it_stays_quiet_unless_everything_is_in_place(self):
        cfg = config.DEFAULT | {"sharing": "contribute"}
        with patch.object(hubclient, "work") as work, patch.object(hubclient, "credential", lambda: None):
            self.assertIn("Nothing is lent", share.run(cfg))
            self.assertIn("approved you", share.run(cfg | {"lend": LENT}))
            with patch.object(hubclient, "credential", lambda: "x"):
                with patch.object(share, "on_battery", lambda: True):
                    self.assertIn("battery", share.run(cfg | {"lend": LENT}))
                work.assert_not_called()
                work.return_value = {}
                self.assertIn("no shared work", share.run(cfg | {"lend": LENT}))
                work.return_value = {"week": "w", "recordings": "other", "units": [{"n": 1, "body": {"condition": "many_ports", "threshold": 9, "window_hours": 1}}]}
                self.assertIn("another version", share.run(cfg | {"lend": LENT}))

    def test_work_is_numbers_and_nothing_else(self):
        good = {"week": "w", "recordings": "r", "units": [{"n": 1, "body": {"condition": "many_ports", "threshold": 9, "window_hours": 1}}]}
        share.check_work(good)
        for bad in ({"units": []}, {"units": good["units"] * 201}, {"units": [{"n": 1, "body": {"condition": "approval_scope", "check": {}}}]}, {"run": "x"},
                    {"units": [{"n": 1, "body": {"condition": "many_ports", "threshold": "1); DROP", "window_hours": 1}}]}):
            with self.subTest(bad), self.assertRaises(Invalid):
                share.check_work(good | bad)

    def test_battery(self):
        self.assertFalse(share.on_battery() and not share.POWER.exists())
        for online, expected in (("0", True), ("1", False)):
            folder = self.dir / online
            (folder / "AC").mkdir(parents=True)
            (folder / "AC" / "type").write_text("Mains\n")
            (folder / "AC" / "online").write_text(online)
            with patch.object(share, "POWER", folder):
                self.assertEqual(share.on_battery(), expected)

    def test_offers_leave_half_of_the_machine(self):
        for cores, memory, expected in ((1, 64, []), (2, 3, []), (2, 4, [LENT]), (4, 8, [LENT, {"cores": 2, "memory": 4}]), (32, 64, [LENT, {"cores": 16, "memory": 32}])):
            with patch.object(share, "fits", lambda _: (cores, memory)):
                self.assertEqual(share.offers(), expected)

    def test_setup_asks_once_and_only_a_person(self):
        a = SimpleNamespace(lend=None, yes=False, ask=False)
        cfg = json.loads(json.dumps(config.DEFAULT))
        half = {"cores": 2, "memory": 4}
        with patch.object(share, "offers", lambda: [LENT, half]), redirect_stdout(io.StringIO()):
            with patch("builtins.input", return_value="3") as asked, patch.object(setup.sys, "stdin", SimpleNamespace(isatty=lambda: True)):
                self.assertEqual(setup.lending(a, cfg, True), half)
                self.assertEqual(setup.lending(a, cfg, False), NONE)
                self.assertEqual(asked.call_count, 1)
                self.assertEqual(setup.lending(SimpleNamespace(lend=None, yes=True, ask=False), cfg, True), NONE)
                asked.return_value = ""
                self.assertEqual(setup.lending(a, cfg, True), NONE, "Enter lends nothing")
                self.assertEqual(setup.lending(SimpleNamespace(lend=None, yes=False, ask=True), cfg | {"lend": {"cores": 3, "memory": 3}}, False), {"cores": 3, "memory": 3})
            with patch("builtins.input") as asked, patch.object(setup.sys, "stdin", SimpleNamespace(isatty=lambda: False)):
                self.assertEqual(setup.lending(a, cfg, True), NONE)
                self.assertEqual(setup.lending(SimpleNamespace(lend="1,2", yes=False, ask=False), cfg, True), LENT)
                asked.assert_not_called()
            for bad in ("x", "1", "1,0", "-1,2", "9999,1"):
                with self.subTest(bad), self.assertRaises(Invalid):
                    setup.lending(SimpleNamespace(lend=bad, yes=False, ask=False), cfg, True)

    def test_settings_of_an_older_version_and_the_form(self):
        with Site(self, self.dir / "a") as s:
            old = config.read()
            old.pop("lend")
            (s.etc / "config.json").write_text(json.dumps(old))
            self.assertEqual(config.read()["lend"], NONE)
            page = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            form = dict(eve=str(s.log), alert_level=2, keep_days=14, home_networks="10.0.0.0/8", sharing="receive", url="", key="")
            self.assertEqual(page.post("/settings", **form, cores=2, memory=4)[0], 200)
            self.assertEqual(config.read()["lend"], {"cores": 2, "memory": 4})
            self.assertEqual(page.post("/settings", **form, cores=2, memory=0)[0], 400)
            self.assertEqual(config.read()["lend"], {"cores": 2, "memory": 4})

    def test_version_is_the_same_everywhere(self):
        self.assertIn(f'version = "{cnd.VERSION}"', (Path(cnd.__file__).parent.parent / "pyproject.toml").read_text())


if __name__ == "__main__":
    unittest.main()
