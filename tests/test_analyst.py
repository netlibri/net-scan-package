# SPDX-License-Identifier: GPL-3.0-or-later
"""Explanations: what the model is told, what it may say, and that nothing depends on it."""
import contextlib
import hashlib
import http.server
import json
import socketserver
import threading
import unittest
from unittest.mock import patch

from cnd import analyst, config, dashboard
from cnd.eve import stamp
from cnd.live import Live, now
from cnd.policy import Invalid
from tests.test_monitor import Browser, LiveBase, Site, alert

GOOD = "The sensor noticed traffic that may come from a tool that looks for open services. An inventory program can also cause this."


class FakeModel(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path, *answers, status=200):
        self.answers, self.status, self.asked = list(answers), status, []
        super().__init__(str(path), Answer)
        threading.Thread(target=self.serve_forever, args=(0.01,), daemon=True).start()

    def __exit__(self, *_):
        self.shutdown()
        self.server_close()


class Answer(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.server.asked.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        text = self.server.answers.pop(0) if len(self.server.answers) > 1 else self.server.answers[0]
        data = json.dumps({"choices": [{"message": {"content": text}}]}).encode()
        self.send_response(self.server.status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def address_string(self):
        return "local"

    def log_message(self, *_):
        pass


def item(kind="sensor", title="ET SCAN Something", local="192.0.2.1", subject="198.51.100.7", **detail):
    return {"id": 1, "kind": kind, "title": title, "local": local, "subject": subject, "subject_kind": "ip", "detail": detail}


class Words(unittest.TestCase):
    def test_every_kind_has_facts_and_steps_without_addresses(self):
        for f in (item(source="192.0.2.1", port=443), item(arrived=True, source="198.51.100.7", port=22), item(subject=""), item(source="198.51.100.7"),
                  item("contact", port=443), item("approval", reasons=["port_outside_scope"]), item("behaviour", reason="many_ports"),
                  item("behaviour", reason="large_upload"), item("community", reason="malware", confidence="high", severity="high"),
                  item("trial", reason="phishing"), item("weakness", reason="CVE-2025-1", package="git", fixed="1", pro=True),
                  item("weakness", reason="CVE-2025-1", package="git", fixed=None, pro=False), item("manual")):
            text = " ".join(analyst.facts(f) + analyst.checks(f))
            self.assertGreater(len(text), 40)
            self.assertNotRegex(text, r"192\.0\.2|198\.51|None")

    def test_every_reason_and_condition_has_words(self):
        from cnd import community, records
        self.assertEqual(set(analyst.REASONS), set(community.REASONS))
        self.assertEqual(set(analyst.CONDITIONS), set(records.CONDITIONS))

    def test_direction_is_told_as_the_sensor_saw_it(self):
        told = lambda **d: " ".join(analyst.facts(item(**d)))
        self.assertIn("outside address opened the connection", told(arrived=True, source="198.51.100.7"))
        self.assertIn("inside the network sent the matching traffic to an outside", told(source="192.0.2.1"))
        self.assertIn("came from an outside address. It can be the answer", told(source="198.51.100.7"))

    def test_answers_that_go_too_far_are_refused(self):
        out, came = item(source="192.0.2.1", port=443), item(arrived=True, source="198.51.100.7", port=22)
        self.assertEqual(analyst.check(GOOD + "\n", out), GOOD)
        for f, text in ((out, "Your machine is infected and it talks to its controller."), (out, "This traffic is harmless and comes from a normal program."),
                        (out, "The attack was blocked by the monitor before it reached the machine."), (out, "This proves that a program on the machine looks for services."),
                        (out, "This may be a scan. You can ignore it, there is no need to look further."), (out, "This may be a scan of 4000 ports on the outside address."),
                        (out, "This may be a scan. Run `ss -tnp` to find the program."), (out, "This may be a scan. See https://example.org for more."),
                        (out, "An outside address sent traffic that may be a scan of your machine."), (came, "A machine inside the network sent traffic that may be a scan."),
                        (out, "Too short."), (out, GOOD + " " + "Again and again. " * 50), (out, "This may be a scan of open services that was seen by the"),
                        (out, "这可能是一次扫描，也可能是网络中的普通程序造成的，目前还不能确定，请查看上面的事实，然后再决定下一步怎么做，谢谢您的耐心.")):
            with self.subTest(text[:60]), self.assertRaises(Invalid):
                analyst.check(text, f)
        with self.assertRaises(Invalid):
            analyst.check("An outside address contacted a machine inside your network. It may be ordinary use.", out)
        analyst.check("A machine outside your network tried many ports on another machine. It may be an inventory tool.", came)
        with self.assertRaises(Invalid):
            analyst.check("The address scanned a machine on your network, which later responded. This may have an ordinary cause.", item("contact"))
        analyst.check("This does not show that the machine is infected, and it may have an ordinary cause.", out)


class Explaining(LiveBase):
    def setUp(self):
        super().setUp()
        self.at = self.dir / "qwen.sock"
        self.enterContext(patch.object(analyst, "SOCKET", self.at))

    def test_important_items_are_explained_once_and_shown_as_qwens_words(self):
        with Site(self, self.dir / "s") as s, FakeModel(self.at, GOOD) as model:
            s.write(alert()).step()
            self.assertTrue(analyst.step(config.read()))
            self.assertFalse(analyst.step(config.read()))
            self.assertEqual(len(model.asked), 1)
            told = json.dumps(model.asked)
            self.assertNotIn(alert()["src_ip"], told)
            self.assertNotIn(alert()["dest_ip"], told)
            s.write(alert(minutes=1)).step()  # Seen again: the facts are the same.
            self.assertFalse(analyst.step(config.read()))
            page = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            text = page.get(f"/item?id={s.flags()[0]['id']}")[1]
            self.assertIn(GOOD, text)
            self.assertIn("Written by Qwen", text)
            self.assertIn("What to check", text)

    def test_button_asks_and_page_waits(self):
        with Site(self, self.dir / "s") as s, FakeModel(self.at, "It may be <b>bold</b> or it may not be, who can say for certain.", GOOD) as model:
            config.write(config.read() | {"explanations": "ask"})
            s.write(alert()).step()
            self.assertFalse(analyst.step(config.read()))
            page = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            where = s.flags()[0]["id"]
            self.assertIn("Explain in other words", page.get(f"/item?id={where}")[1])
            page.post("/explain", id=where)
            self.assertIn("http-equiv='refresh'", page.get(f"/item?id={where}")[1])
            self.assertNotIn("http-equiv='refresh'", page.get("/")[1])
            self.assertTrue(analyst.step(config.read()))
            self.assertEqual(len(model.asked), 2)  # The first answer had markup in it.
            self.assertIn(GOOD, page.get(f"/item?id={where}")[1])

    def test_refused_and_failed_answers_are_not_shown(self):
        with Site(self, self.dir / "s") as s:
            s.write(alert()).step()
            page = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            where = s.flags()[0]["id"]
            self.assertNotIn("Qwen", page.get(f"/item?id={where}")[1])  # Not installed.
            self.assertFalse(analyst.step(config.read()))
            with FakeModel(self.at, "Your machine is infected with a virus, act now.") as model:
                self.assertTrue(analyst.step(config.read()))
                self.assertEqual(len(model.asked), analyst.TRIES)
            text = page.get(f"/item?id={where}")[1]
            self.assertNotIn("infected", text)
            self.assertIn("did not pass our checks", text)
            page.post("/explain", id=where)  # The socket file is still there, and nobody answers.
            self.assertTrue(analyst.step(config.read()))
            text = page.get(f"/item?id={where}")[1]
            self.assertIn("Qwen did not finish", text)
            self.assertIn("What to check", text)

    def test_a_model_that_is_still_loading_gets_time(self):
        with FakeModel(self.at, GOOD, status=503) as model, patch.object(analyst, "WAIT", 0.01):
            with self.assertRaises(OSError):
                analyst.ask(item(), loading=0.03)
            self.assertGreater(len(model.asked), 1)
            threading.Timer(0.1, setattr, (model, "status", 200)).start()
            self.assertEqual(analyst.ask(item()), GOOD)

    def test_changed_facts_hide_the_old_explanation(self):
        with Site(self, self.dir / "s") as s, FakeModel(self.at, GOOD):
            s.write(alert()).step()
            analyst.step(config.read())
            with Live() as live:
                f = s.flags()[0]
                self.assertEqual(analyst.explained(live, f)["state"], "ready")
                self.assertIsNone(analyst.explained(live, dict(f, title="ET MALWARE Other")))

    def test_automatic_explanations_have_a_limit_and_off_means_off(self):
        with Site(self, self.dir / "s") as s, FakeModel(self.at, GOOD) as model, patch.object(analyst, "PER_HOUR", 2):
            rows = [alert(2000001 + n) for n in range(4)]
            s.write(*rows).step()
            config.write(config.read() | {"explanations": "off"})
            self.assertFalse(analyst.step(config.read()))
            config.write(config.read() | {"explanations": "auto"})
            while analyst.step(config.read()):
                pass
            self.assertEqual(len(model.asked), 2)

    def test_expired_items_do_not_block_the_queue(self):
        with Site(self, self.dir / "s") as s, FakeModel(self.at, GOOD):
            s.write(alert()).step()
            with Live() as live:
                live.db.execute("INSERT INTO explanations VALUES(999,'x','asked','','2020',0)")
            self.assertFalse(analyst.step(config.read()))
            self.assertTrue(analyst.step(config.read()))

    def test_who_goes_first_and_what_is_left_alone(self):
        with Site(self, self.dir / "s") as s, FakeModel(self.at, GOOD) as model:
            s.write(alert(1), alert(2), alert(3)).step()
            state = lambda n: s.query("SELECT state FROM explanations WHERE flag=?", n)
            with Live() as live:
                s.query = lambda sql, *a: [r[0] for r in live.db.execute(sql, a)]
                analyst.request(live, live.one(1), auto=True)
                analyst.request(live, live.one(2))
                live.db.execute("UPDATE flags SET detail=json_set(detail, '$.loud', json('false')) WHERE id=3")
                live.db.commit()
                config.write(config.read() | {"explanations": "off"})
                self.assertFalse(analyst.step(config.read()))
                config.write(config.read() | {"explanations": "auto"})
                self.assertTrue(analyst.step(config.read()))
                self.assertEqual((state(1), state(2)), (["asked"], ["ready"]))
                self.assertTrue(analyst.step(config.read()))
                self.assertFalse(analyst.step(config.read()))  # The third item is a less certain one.
                live.db.execute("UPDATE explanations SET state='failed', at=? WHERE flag=1", (stamp(now()),))
                live.db.commit()
                self.assertFalse(analyst.step(config.read()))  # Not again at once.
                live.db.execute("UPDATE explanations SET at='2020' WHERE flag=1")
                live.db.commit()
                self.assertTrue(analyst.step(config.read()))
                self.assertEqual(len(model.asked), 3)
                live.db.execute("DELETE FROM flags WHERE id=1")
                live.prune(config.read())
                self.assertEqual(state(1), [])
                with self.assertRaises(Invalid):
                    analyst.request(live, live.one(live.add_manual("ip", "8.8.8.8", True)))

    def test_text_is_escaped_even_if_a_check_misses_something(self):
        with Site(self, self.dir / "s") as s, FakeModel(self.at, GOOD):
            s.write(alert()).step()
            analyst.step(config.read())
            with Live() as live:
                live.db.execute("UPDATE explanations SET text='<img src=x>'")
            page = Browser(self.run_server(dashboard.serve(0)).server_port, "code-for-tests")
            text = page.get(f"/item?id={s.flags()[0]['id']}")[1]
            self.assertIn("&lt;img", text)
            self.assertNotIn("<img", text)

    def test_settings_written_before_this_version_still_load(self):
        with Site(self, self.dir / "s"):
            old = config.read()
            del old["explanations"]
            config.path().write_text(json.dumps(old))
            self.assertEqual(config.read()["explanations"], "auto")
            with self.assertRaises(Invalid):
                config.check(config.read() | {"explanations": "always"})


if __name__ == "__main__":
    unittest.main()
