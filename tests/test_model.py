# SPDX-License-Identifier: GPL-3.0-or-later
"""Getting the AI model, and the setup that asks nothing."""
import hashlib
import http.server
import io
import json
import threading
import types
import unittest
import urllib.error
from contextlib import redirect_stdout
from unittest.mock import patch

from cnd import config, hubclient, model, setup
from cnd.policy import Invalid
from tests.test_monitor import LiveBase

DATA = bytes(range(256)) * 9000  # A little over two blocks.


class Files(http.server.BaseHTTPRequestHandler):
    """Serves `server.data`, from the middle if asked, and hangs up after `server.stop` bytes."""

    def do_GET(self):
        self.server.asked.append(self.headers.get("Range"))
        data, start = self.server.data, 0
        if self.server.ranges and self.headers.get("Range"):
            start = int(self.headers["Range"][6:-1])
        self.send_response(206 if start else self.server.status)
        self.send_header("Content-Length", str(len(data) - start))
        self.end_headers()
        self.wfile.write(data[start:][:self.server.stop])

    def log_message(self, *_):
        pass


class ModelBase(LiveBase):
    def setUp(self):
        super().setUp()
        self.home = self.dir / "qwen"
        self.home.mkdir()
        (self.dir / "engine").touch()
        for name, value in (("HOME", self.home), ("ENGINE", self.dir / "engine"), ("LIMITS", ()), ("SIZE", len(DATA)),
                            ("SHA256", hashlib.sha256(DATA).hexdigest()), ("SPARE", 0), ("MEMORY", 1)):
            self.enterContext(patch.object(model, name, value))


class Download(ModelBase):
    def serve(self, data=DATA, stop=None, ranges=True, status=200):
        self.server = self.run_server(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Files))
        self.server.data, self.server.stop, self.server.ranges, self.server.status, self.server.asked = data, stop, ranges, status, []
        return f"http://127.0.0.1:{self.server.server_port}/model"

    def test_whole_file(self):
        model.fetch(self.serve())
        self.assertEqual(model.file().read_bytes(), DATA)
        self.assertEqual([p.name for p in self.home.iterdir()], ["model.gguf"])
        self.assertIsNone(model.progress())
        model.fetch("http://127.0.0.1:1/")  # Already here, so nothing is asked.

    def test_carries_on_after_a_broken_connection(self):
        url = self.serve(stop=1_500_000)
        with self.assertRaises((Invalid, OSError)):
            model.fetch(url)
        self.assertFalse(model.file().exists())
        self.assertRegex(model.progress(), r"stopped at \d+%")
        done = (self.home / "model.part").stat().st_size
        self.assertGreater(done, 0)
        self.server.stop = None
        model.fetch(url)
        self.assertEqual(self.server.asked, [None, f"bytes={done}-"])
        self.assertEqual(model.file().read_bytes(), DATA)

    def test_starts_again_when_the_server_cannot_carry_on(self):
        (self.home / "model.part").write_bytes(b"other")
        model.fetch(self.serve(ranges=False))
        self.assertEqual(model.file().read_bytes(), DATA)

    def test_wrong_files_are_never_used_or_kept(self):
        for wrong in (DATA[:-1] + b"x", DATA + b"x"):
            with self.subTest(len(wrong)), self.assertRaises(Invalid):
                model.fetch(self.serve(wrong))
            self.assertFalse(model.file().exists())
            self.assertFalse((self.home / "model.part").exists())
            self.assertIn("It is tried again", model.progress())
        self.assertIn("larger than expected", model.progress())  # Stopped at once, and not after filling the disk.

    def test_refusal_by_the_server_is_told(self):
        with self.assertRaises(urllib.error.HTTPError):
            model.fetch(self.serve(status=404))
        self.assertIn("status 404", model.progress())

    def test_own_file(self):
        mine = self.dir / "mine"
        for content in (b"other", DATA):
            mine.write_bytes(content)
            if content == DATA:
                model.add(mine)
            else:
                with self.assertRaises(Invalid):
                    model.add(mine)
                self.assertEqual(list(self.home.iterdir()), [])
        self.assertEqual(model.file().read_bytes(), DATA)

    def test_own_file_is_never_written_through_a_link(self):
        (self.dir / "mine").write_bytes(DATA)
        (self.dir / "victim").write_bytes(b"keep")
        (self.home / "model.new").symlink_to(self.dir / "victim")
        model.add(self.dir / "mine")
        self.assertEqual((self.dir / "victim").read_bytes(), b"keep")
        self.assertEqual(model.file().read_bytes(), DATA)

    def test_a_package_can_name_a_copy(self):
        with patch.object(config, "PACKAGED", self.dir / "hub.json"):
            for held, want in ((None, model.URL), ({"url": "x"}, model.URL), ({"model": "http://a.example/m"}, model.URL),
                               ({"model": "https://a.example/m"}, "https://a.example/m")):
                if held:
                    config.PACKAGED.write_text(json.dumps(held))
                self.assertEqual(model.source(), want)

    def test_machines_that_are_too_small(self):
        self.assertIsNone(model.why_not())
        with patch.object(model, "MEMORY", 10**15):
            self.assertIn("8 GB of memory", model.why_not())
        with patch.object(model, "SPARE", 10**17):
            self.assertIn("free disk space", model.why_not())
        with patch.object(model, "ENGINE", self.dir / "none"):
            self.assertIn("processor", model.why_not())
        (self.dir / "limit").write_text("4294967296\n")
        with patch.object(model, "LIMITS", (self.dir / "none", self.dir / "limit")):
            self.assertLessEqual(model.memory(), 4294967296)


class Setup(ModelBase):
    def go(self, **given):
        a = types.SimpleNamespace(**dict(ask=False, yes=False, eve=str(self.dir / "eve.json"), interface=None, hub=None, hub_key=None, sharing=None,
                                         name=None, contact=None, demo=False, lend=None, no_qwen=False) | given)
        for folder in ("etc", "var"):
            (self.dir / folder).mkdir(exist_ok=True)
        self.ran = []
        with patch.object(config, "ETC", self.dir / "etc"), patch.object(config, "VAR", self.dir / "var"), \
                patch.object(setup, "PACKAGED", self.dir / "hub.json"), patch.object(setup.os, "geteuid", lambda: 0), \
                patch.object(setup, "running_systemd", lambda: True), patch.object(setup, "command", lambda *c: self.ran.append(" ".join(c))), \
                patch.object(setup.Ask, "read", staticmethod(self.answer)), redirect_stdout(io.TextIOWrapper(io.BytesIO(), "utf-8")) as said:
            setup.run(a)
            self.cfg = config.read()
        said.flush()
        return said.buffer.getvalue().decode()

    def answer(self, question, default):
        raise EOFError

    def test_nothing_is_asked_and_the_model_comes_by_itself(self):
        (self.dir / "hub.json").write_text(json.dumps({"url": "https://hub.example", "key": "k", "privacy": "https://hub.example/p"}))
        said = self.go()
        self.assertIn("downloaded in the background", said)
        self.assertIn("systemctl restart --no-block cnd-model", self.ran)
        self.assertEqual((self.cfg["sharing"], self.cfg["hub"]), ("receive", {"url": "https://hub.example", "key": "k"}))

    def test_model_is_left_out_when_unwanted_and_stays_out(self):
        for given in ({"no_qwen": True}, {}):
            self.assertIn("you chose to leave it out", self.go(**given))
            self.assertFalse([c for c in self.ran if "cnd-model" in c])
        model.declined(False)
        with patch.object(model, "MEMORY", 10**15):
            self.assertIn("8 GB of memory", self.go())
        self.assertFalse([c for c in self.ran if "cnd-model" in c])

    def test_model_that_is_here_is_only_started(self):
        model.file().write_bytes(DATA)
        self.assertNotIn("downloaded", self.go())
        self.assertIn("systemctl restart --no-block cnd-qwen", self.ran)

    def test_contributing_needs_an_email_and_no_name(self):
        given = dict(sharing="contribute", hub="https://hub.example", hub_key="k")
        with patch.object(hubclient, "register") as register:
            self.assertIn("Request not sent", self.go(**given))
            register.assert_not_called()
            self.assertIn("Request sent", self.go(contact="ann@site.example", **given))
            self.assertEqual(register.call_args[0][1:], ("", "ann@site.example", ""))
            asked = []
            self.answer = lambda question, default: asked.append(question.strip()) or ("bob@site.example" if "email" in question else default)
            self.go(ask=True, **given)
            self.assertEqual(register.call_args[0][1:], ("", "bob@site.example", ""))
        asked = [q for q in asked if q.startswith("Your") or q.startswith("Why")]
        self.assertEqual(asked, ["Your email", "Your name or organisation (optional)", "Why you want to contribute (optional)"])

    def test_an_unknown_central_service_is_never_trusted_in_silence(self):
        with patch.object(hubclient, "call", return_value={"key": "k"}):
            with self.assertRaisesRegex(Invalid, "Trust this key"):
                self.go(hub="https://other.example")
            self.assertFalse((self.dir / "etc" / "config.json").exists())
            self.go(hub="https://other.example", yes=True)
        self.assertEqual(self.cfg["hub"]["url"], "https://other.example")

    def test_sensor_choices_without_questions(self):
        log = {"eve": None}
        with patch.object(setup, "interfaces", lambda: ["eth0", "eth1"]), patch.object(setup, "DROP_IN", self.dir / "drop"), \
                patch.object(setup, "install_sensor") as install, patch.object(setup.shutil, "which", lambda name: "/usr/bin/suricata"), \
                patch.dict(config.DEFAULT, eve=str(self.dir / "missing.json")):
            with self.assertRaisesRegex(Invalid, "already installed"):  # Somebody else's sensor is left alone.
                self.go(**log)
            install.assert_not_called()
            setup.DROP_IN.write_text("ExecStart=/usr/bin/suricata -D --af-packet=eth1 -c x")
            self.go(**log)
            self.assertEqual(install.call_args[0][0], "eth1")
            setup.DROP_IN.unlink()
            with patch.object(setup.shutil, "which", lambda name: None):
                (self.dir / "etc" / "config.json").unlink()
                self.go(**log)
            self.assertEqual(install.call_args[0][0], "eth0")

    def test_earlier_choices_are_kept(self):
        self.go()
        path = self.dir / "etc" / "config.json"
        path.write_text(json.dumps(json.loads(path.read_text()) | {"sharing": "off", "keep_days": 3}))
        self.go()
        self.assertEqual((self.cfg["sharing"], self.cfg["keep_days"]), ("off", 3))


if __name__ == "__main__":
    unittest.main()
