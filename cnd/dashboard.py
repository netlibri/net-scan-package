# SPDX-License-Identifier: GPL-3.0-or-later
"""The operator's own dashboard. It listens on this machine only."""
import hmac
import ipaddress
import json
import sqlite3
import urllib.parse
from datetime import date, timedelta

from . import analyst, community, config, exchange, guidance, hubclient, model, packs, records, share
from .eve import instant, stamp
from .learn import Learner
from .live import OURS, Live, now, number_of
from .policy import Invalid
from .store import LABELS
from .web import Http, Page, Server, e, options, table

KIND = {"sensor": "Sensor alert", "community": "Community database", "approval": "Approval check", "manual": "Added by you",
        "behaviour": "Behaviour pattern", "weakness": "Installed software", "trial": "Trial", "contact": "Contact after a scan"}
ASSESS = {"expected_here": "Expected here", "confirmed_malicious_here": "Confirmed malicious here",
          "false_detection": "False detection", "withdrawn": "I was wrong, withdraw it"}
SHARING = {"off": "Off", "receive": "Receive updates only", "contribute": "Receive updates and contribute"}
DOING = {"new": "waiting for review", "published": "published to everyone", "rejected": "not published"}
SAY = {"seen_here": "Seen here too", "false_alarm": "False alarm", "wrong_details": "Right to list it, but a detail is wrong"}
FOUND = {"many_unanswered": "tried {n} addresses on port {port}, and most did not answer", "many_ports": "tried {n} closed ports on {who}",
         "regular_calls": "called {who} as evenly as a clock, for hours", "silent_addresses": "called {n} addresses that never answered",
         "missing_names": "looked up {n} names that do not exist", "missing_name": "looked up {who} {n} times, a name that does not exist",
         "large_upload": "sent {size} to {who} within an hour", "pattern": "called {who} in a way that a published pattern describes",
         "pointed_out": "contacted {who}, which you pointed out"}
TAUGHT = {"learned": "Learned a rule: slightly less even or shorter calls are now reported on all your machines. It adds at most one line "
                     "to what your network did in the last 30 days.",
          "only_watched": "This address is now watched on all your machines. No general rule was learned, because every rule that finds it would "
                          "also report ordinary traffic here.",
          "already_found": "The detector had found this already, so there was nothing to learn. The address is now watched on all your machines.",
          "too_early": "This address is now watched on all your machines. The detector needs seven days of measurements before it can learn a rule.",
          "nothing_measured": "This address is now watched on all your machines. The detector has no measurements of it, because it was not "
                              "contacted, or was seen as normal from the start."}
VERDICTS = {"harmful": "Harmful", "harmless": "Not harmful", "unsure": "I can't tell"}
RANKS = {"iron": "Receives updates.", "silver": "Sends reports.", "gold": "Proved right again and again. Reviews what Silver reported.",
         "platinum": "Proved right for months. Reviews what Gold and Silver reported.", "diamond": "Reviews reliably, and what everyone reported. The administrator decides."}
ALL = {"cores": 10**6, "memory": 10**6}
ENDED = {"withdrawn": "Withdrawn by the community", "resolved": "Resolved", "known_good": "Known to be harmless", "muted": "Muted by you"}


def when(text):
    return e((text or "")[:16].replace("T", " "))


def size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000


class Dashboard(Page):
    title = "NetLibri"
    nav = (("/", "Overview"), ("/flagged", "Flagged"), ("/experimental", "Experimental"), ("/traffic", "Traffic"), ("/community", "Community"), ("/settings", "Settings"))
    secret_name, cookie = "Access code", "cnd_session"

    def hosts(self):
        port = self.server.server_port
        return {f"127.0.0.1:{port}", f"localhost:{port}"}

    def sign_in(self, form):
        known = (config.VAR / "access-code").read_text().strip()
        return {} if hmac.compare_digest(form.get("password", "").strip().encode(), known.encode()) else None

    def route(self, method, path, form):
        cfg = config.read()
        try:
            with Live() as live:
                if method == "GET":
                    page = {"/": self.overview, "/flagged": self.flagged, "/traffic": self.traffic, "/item": self.item, "/alike": self.alike,
                            "/settings": self.settings, "/experimental": self.experimental, "/community": self.community}.get(path)
                    if page is None:
                        raise Http(404, "Nothing here.")
                    out = page(live, cfg)
                else:
                    action = {"/label": self.do_label, "/preview": self.do_preview, "/submit": self.do_submit,
                              "/manual": self.do_manual, "/settings": self.do_settings, "/contribute": self.do_contribute,
                              "/sync": self.do_sync, "/feedback": self.do_feedback, "/mute": self.do_mute, "/explain": self.do_explain,
                              "/wrong": self.do_wrong, "/ordinary": self.do_ordinary, "/real": self.do_real, "/missed": self.do_missed,
                              "/take-back": self.do_take_back, "/review": self.do_review, "/board": self.do_board}.get(path)
                    if action is None:
                        raise Http(404, "Nothing here.")
                    out = action(live, cfg, form)
        except (Invalid, KeyError, ValueError, OSError) as err:
            raise Http(400, f"Not done: {err}.") from None
        self.go(out) if isinstance(out, str) else self.html(*out)

    def health(self, live, cfg):
        notes, last = [], live.get("last_event")
        beat = live.get("beat")
        if not beat or now() - instant(beat) > timedelta(minutes=2):
            notes.append(("bad", "The monitoring service is not running, so nothing new is being checked."))
        if live.get("log_error"):
            notes.append(("bad", live.get("log_error")))
        elif not last:
            notes.append(("bad", "No traffic has been seen yet. Check that the sensor watches the right interface."))
        elif now() - instant(last) > timedelta(minutes=30):
            notes.append(("", f"The newest record is from {last[:16].replace('T', ' ')} UTC. The network may be quiet, or the "
                              "sensor may have stopped."))
        if live.get("gap") and now() - instant(live.get("gap")["at"]) < timedelta(days=1):
            notes.append(("", live.get("gap")["text"] + " Some traffic was not checked."))
        if cfg["monitor"]["sensor_alerts"] and config.DROP_IN.exists() and not config.RULES.exists():
            notes.append(("bad", "The public attack signatures are not installed, so the sensor raises no alerts. "
                                 "To fetch them, run: sudo systemctl start cnd-rules"))
        if live.get("drops"):
            notes.append(("", f"The sensor reports {live.get('drops')} dropped packets."))
        if cfg["monitor"]["approval_checks"] and live.get("review_error"):
            notes.append(("", live.get("review_error")))
        if cfg["sharing"] != "off":
            update, done = live.get("update"), live.get("sync")
            if not cfg["hub"]["url"]:
                notes.append(("", "No central service is set, so the community database is empty."))
            elif done and done["problem"]:
                notes.append(("", f"The last update failed: {done['problem']}."))
            if update and now() > instant(update["expires"]):
                notes.append(("bad", "The community database is out of date."))
        return "".join(f"<p class='notice {k}'>{e(t)}</p>" for k, t in notes) or "<p class='notice ok'>Monitoring is running.</p>"

    def overview(self, live, cfg):
        day = stamp(now() - timedelta(days=1))[:13]
        flows, volume, hosts = live.db.execute(
            "SELECT COALESCE(SUM(flows),0), COALESCE(SUM(bytes),0), COUNT(DISTINCT dest) FROM traffic WHERE hour>=?",
            (day,)).fetchone()
        held = dict(live.db.execute("SELECT type, COUNT(*) FROM records WHERE channel='public' GROUP BY type").fetchall())
        words = {"indicator": "addresses and domains", "behaviour": "behaviour patterns", "weakness": "weaknesses", "known_good": "known good"}
        entries = ", ".join(f"{held.get(t, 0):,} {w}" for t, w in words.items())
        open_flags = live.flags()
        loud = [f for f in open_flags if f["loud"]]
        update = live.get("update")
        listed = f"update {update['serial']}, installed {when(update['installed'])} UTC" if update else "not received yet"
        try:
            experimental = self.finding_table(live, cfg, True)
        except sqlite3.Error:  # The listed threats must stay visible whatever happens to the detector.
            experimental = ""
        return "Overview", self.health(live, cfg) + f"""<div class="tiles">
          <a class="tile" href="/flagged"><b>{len(loud)}</b><span>items need a look</span></a>
          <a class="tile" href="/flagged"><b>{len(open_flags) - len(loud)}</b><span>less certain items</span></a>
          <a class="tile" href="/traffic"><b>{flows:,}</b><span>connections in 24 hours</span></a>
          <a class="tile" href="/traffic"><b>{size(volume)}</b><span>moved in 24 hours</span></a>
          <a class="tile" href="/traffic"><b>{hosts:,}</b><span>destinations in 24 hours</span></a></div>
          {self.scan_note(live)}<h2>Most important flagged items</h2>{self.flag_table(open_flags, "Nothing needs a look.", 5)}
          {experimental}
          <p class="empty">Community database: {entries}. {listed.capitalize()}. Zero flagged items does not prove
          the network is safe. Only traffic that passes this sensor is seen, and encrypted content cannot be read.</p>"""

    @staticmethod
    def scan_note(live):
        found = live.scans()
        if not found:
            return ""
        return (f"<p class='empty'>Routine scans from the internet: {sum(r['records'] for r in found):,} records of {len(found)} kinds. Every "
                "machine that can be reached from outside gets these. <a href='/flagged#scans'>See them</a></p>")

    @staticmethod
    def alike_link(kind, title):
        return f"<a href='/alike?{e(urllib.parse.urlencode({'kind': kind, 'title': title}))}'>{e(title)}</a>"

    def flag_table(self, flags, empty, most=None):
        rows, together = [], {}
        for f in flags:  # The same thing from many strangers takes one line.
            if f["detail"].get("arrived") and f["state"] == "open" and not f["label"] and not f["sent"]:
                together.setdefault((f["kind"], f["title"]), []).append(f)
        together = {k: v for k, v in together.items() if len(v) > 2}
        for f in flags:
            if most and len(rows) == most:
                break
            same = together.get((f["kind"], f["title"]), [])
            if f in same:
                if f is same[0]:
                    rows.append((self.alike_link(f["kind"], f["title"]) + "<small>sent to you from outside</small>", f"<span class='tag'>{KIND[f['kind']]}</span>",
                                 e(", ".join(sorted({x["local"] for x in same})[:3])), f"{len({x['subject'] for x in same})} addresses",
                                 sum(x["records"] for x in same), when(max(x["last"] for x in same)), "Not assessed"))
                continue
            tag = "" if f["kind"] == "manual" or not f["loud"] else "warn" if f["kind"] in ("sensor", "approval") else "bad"
            state = f["label"] and ASSESS.get(f["label"], f["label"].replace("_", " ").capitalize()) or "Not assessed"
            if f["state"] != "open":
                state = ENDED[f["state"]]
            sent = f"<small>Sent, {DOING.get(f['sent_state'] or 'new', '')}</small>" if f["sent"] else ""
            sent += "<small>Feedback sent</small>" if f["detail"].get("said") else ""
            why = f["detail"].get("reason") or ", ".join(f["detail"].get("reasons", []))
            rows.append((f"<a href='/item?id={f['id']}'>{e(f['title'])}</a><small>{e(why.replace('_', ' '))}</small>",
                         f"<span class='tag {tag}'>{KIND[f['kind']]}</span>", e(f["local"]) or "-",
                         e(f["subject"] or f["detail"].get("destination", "")), f["records"], when(f["last"]), e(state) + sent))
        return table(("What", "Found by", "Your machine", "Other side", "Records", "Last seen (UTC)", "Your assessment"), rows, empty)

    def flagged(self, live, cfg):
        trial = f"""<h2>On trial</h2><p>These come from records that are still being tested. Your feedback helps to decide whether
          everyone gets them.</p>{self.flag_table(live.flags(trial=True), "No matches with records on trial.")}""" if cfg["trial"] else ""
        found = [(self.alike_link(r["kind"], r["title"]), KIND[r["kind"]], f"{r['n']:,}", f"{r['records']:,}", when(r["last"])) for r in live.scans()]
        scans = f"""<h2 id="scans">Routine scans from the internet</h2><p>Strangers try every machine that can be reached from outside. These
          attempts came to you and are not a sign that one worked. If a machine of yours later contacts one of these addresses, that is listed
          at the top.</p>{table(("What", "Found by", "Addresses", "Records", "Last seen (UTC)"), found, "")}""" if found else ""
        return "Flagged", f"""<p>What your own machines started, and what the community is sure about, comes first.</p>
          {self.flag_table(live.flags(), "Nothing needs a look.")}{scans}{trial}<h2>Report something yourself</h2>
          <form method="post" action="/manual" class="card row">{self.csrf()}
          <label>Type{options("kind", ("ip", "domain"), words={"ip": "Address"})}</label>
          <label>Address or domain outside your network<input name="value" required></label><button>Add</button></form>
          <h2>Settled</h2>{self.flag_table(live.flags(False), "Nothing yet.")}"""

    def alike(self, live, cfg):
        kind, title = self.query.get("kind", ""), self.query.get("title", "")
        rows = [(f"<a href='/item?id={f['id']}'>{e(f['subject'])}</a>", e(f["local"]), f["records"], when(f["first"]), when(f["last"]))
                for f in live.alike(kind, title)]
        return title or "Nothing here", f"""<p>Sent to you from outside. Open an address to say what you think of it or to report it. The newest 300 are shown.
          </p>{table(("Address", "Your machine", "Records", "First seen (UTC)", "Last seen (UTC)"), rows, "Nothing here any more.")}"""

    def item(self, live, cfg):
        f = live.one(int(self.query.get("id", "0")))
        d = f["detail"]
        facts = [("Found by", KIND[f["kind"]]), ("Your machine", f["local"]), ("Other side", f["subject"] or d.get("destination")),
                 ("First seen (UTC)", f["first"][:19].replace("T", " ")), ("Last seen (UTC)", f["last"][:19].replace("T", " ")),
                 ("Records" if f["kind"] not in ("behaviour", "weakness") else "", f["records"]), ("Port", d.get("port")),
                 ("Community record", d.get("record")), ("How bad, if true", d.get("severity")), ("How sure the community is", d.get("confidence")),
                 ("Measured", f"{d['measured']:,} {records.CONDITIONS[d['reason']][1]} within {d['window_hours']} h" if "measured" in d else None),
                 ("Installed version", d.get("installed")),
                 ("Fixed in version", d.get("fixed") and d["fixed"] + (" (needs an Ubuntu Pro subscription)" if d["pro"] else "")), ("Signature", d.get("signature_id")),
                 ("Reason", (d.get("reason") or ", ".join(d.get("reasons", []))).replace("_", " "))]
        body = table(("", ""), [(e(k), e(v)) for k, v in facts if k and v not in (None, "", [])], "")
        if d.get("found_in_history"):
            body += "<p class='notice'>This contact happened before the entry was published. It was found in kept traffic.</p>"
        body += self.meaning(live, cfg, f)
        if "package" in d:
            body += (f"<p>Details: https://ubuntu.com/security/{e(d['reason'])}</p><p class='empty'>Package data: Ubuntu security notices by Canonical, CC BY-SA 4.0, reduced to names and versions.</p>")
        if "package" not in d:
            body += f"""<h2>What do you think it is?</h2><form method="post" action="/label" class="card row">{self.csrf()}
          <input type="hidden" name="id" value="{f['id']}"><label>Assessment{options("label", LABELS, f["label"], ASSESS)}</label>
          <button>Save</button></form>"""
        if f["sent"]:
            numbers = {True: " The numbers about its behaviour went with it.", False: " The numbers about its behaviour could not be sent."}.get(d.get("behaviour_sent"), "")
            body += f"<p class='notice ok'>You sent this report. It is {DOING.get(f['sent_state'] or 'new')}.{numbers}</p>"
        if f["kind"] in OURS:
            return f["title"], body + self.about_record(live, cfg, f)
        if cfg["sharing"] != "contribute":
            body += "<p>To report this to the community, switch on contributing in <a href='/settings'>Settings</a>.</p>"
        elif live.get("standing") != "approved":
            body += "<p>You can send reports once the administrator has approved you.</p>"
        elif f["label"]:
            reasons = "" if f["kind"] == "approval" else f"<label>What kind of activity?{options('reason', community.REASONS, d.get('reason'))}</label>"
            body += f"""<h2>Report it to the community</h2><form method="post" action="/preview" class="card row">{self.csrf()}
              <input type="hidden" name="id" value="{f['id']}">{reasons}
              <label>Impact on you{options("impact", exchange.CHOICES["impact"], "unknown")}</label><button>Preview the report</button></form>"""
        return f["title"], body

    def meaning(self, live, cfg, f):
        """The standard explanation, then Qwen's words beside it, marked as such."""
        steps = "".join(f"<li>{e(s)}</li>" for s in analyst.checks(f))
        body = f"<h2>What this means</h2><p>{e(' '.join(analyst.facts(f)))}</p>"
        if cfg["explanations"] != "off" and analyst.installed() and f["kind"] != "manual":
            row = analyst.explained(live, f) or {"state": None}
            again = self.button("/explain", "Try again" if row["state"] else "Explain in other words", "quiet", id=f["id"])
            if row["state"] == "ready":
                body += (f"<div class='card'><p>{e(row['text'])}</p><p class='empty'>Written by Qwen, the AI model on this machine. It can be wrong, so "
                         f"trust the facts above where they differ. Nothing was sent anywhere.</p>{self.wrong_words(live, cfg, f)}</div>")
            elif row["state"] == "asked":
                body += "<p class='notice'>Qwen is writing an explanation. This usually takes less than a minute.</p>"
                if not row["auto"] and now() - instant(row["at"]) < timedelta(minutes=5):
                    self.refresh = 5
            elif row["state"] == "refused":
                body += f"<p class='empty'>Qwen's explanation did not pass our checks, so it is not shown.</p>{again}"
            elif row["state"] == "failed":
                body += f"<p class='empty'>Qwen did not finish: {e(row['text'])}.</p>{again}"
            else:
                body += again
        return body + f"<h2>What to check</h2><ul>{steps}</ul>"

    def wrong_words(self, live, cfg, f):
        """Contributors can tell the community that instructions lead to wrong explanations. Only the number of the instructions is sent."""
        pack = packs.current(live)
        if "id" not in pack:
            return ""
        text = f"<p class='empty'>It worked by the community's instructions {e(packs.name(pack))}.</p>"
        if live.get("instructions_said") == packs.name(pack):
            return text + "<p class='notice ok'>You told the community that these instructions lead to wrong explanations.</p>"
        if cfg["sharing"] != "contribute" or live.get("standing") != "approved":
            return text
        return text + (self.button("/wrong", "This explanation is wrong", "quiet", id=f["id"], pack=packs.name(pack))
                       + f"<p class='empty'>This sends the number {e(pack['id'])} and \"false alarm\" to {e(cfg['hub']['url'])}. "
                       "The explanation and the item stay here.</p>")

    def do_wrong(self, live, cfg, form):
        pack = packs.current(live)
        if form["pack"] != packs.name(pack) or "id" not in pack:
            raise Invalid("the instructions have changed since. Look at the new explanation")
        hubclient.feedback(cfg, {"schema": 2, "record": pack["id"], "say": "false_alarm", "reason": None, "severity": None})
        live.set("instructions_said", packs.name(pack))
        return f"/item?id={int(form['id'])}"

    def do_explain(self, live, cfg, form):
        analyst.request(live, live.one(int(form["id"])))
        return f"/item?id={int(form['id'])}"

    def about_record(self, live, cfg, f):
        """What the user can do with something the community database flagged: tell the community, or mute it."""
        d, body = f["detail"], ""
        views = [s for s in records.SAY if s != "seen_here" or "package" not in d]  # Never tell others that a weakness is here.
        here = "" if "package" in d else " If it is only expected on your network, set the assessment above instead. That stays here."
        if d.get("said"):
            body += f"<p class='notice ok'>You told the community: {SAY[d['said']].lower()}. You can change it below.</p>"
        if cfg["sharing"] == "contribute" and live.get("standing") == "approved" and "record" in d:
            body += f"""<h2>Tell the community</h2><p>This sends the record number {e(d['record'])} and your choice below to
              {e(cfg['hub']['url'])}, and nothing else.{here}</p><form method="post" action="/feedback" class="card row">{self.csrf()}<input type="hidden" name="id" value="{f['id']}">
              <label>Your view{options("say", views, d.get("said"), SAY)}</label>
              <label>Better reason{options("reason", ("", *community.REASONS), "", {"": "No change"})}</label>
              <label>Better severity{options("severity", ("", *records.LEVELS), "", {"": "No change"})}</label><button>Send feedback</button></form>"""
        elif cfg["sharing"] != "contribute":
            body += "<p>To give feedback to the community, switch on contributing in <a href='/settings'>Settings</a>.</p>"
        muted = f["state"] == "muted"
        return body + f"""<h2>Stop hearing about it</h2><p>Muting hides everything this one record flags on this machine.</p>
          {self.button("/mute", "Stop muting this record" if muted else "Mute this record", "quiet", id=f["id"], on="0" if muted else "1")}"""

    def do_feedback(self, live, cfg, form):
        wrong = form["say"] == "wrong_details"
        doc = live.feedback(int(form["id"]), form["say"], wrong and form.get("reason"), wrong and form.get("severity"))
        hubclient.feedback(cfg, doc)
        live.said(int(form["id"]), form["say"])
        return f"/item?id={int(form['id'])}"

    def do_mute(self, live, cfg, form):
        item = live.one(int(form["id"]))
        if item["kind"] not in OURS:
            raise Invalid("only records of the community database can be muted")
        live.mute(number_of(item["detail"]), form["on"] == "1")
        return f"/item?id={item['id']}"

    def do_label(self, live, cfg, form):
        live.label(int(form["id"]), form["label"])
        return f"/item?id={int(form['id'])}"

    def do_manual(self, live, cfg, form):
        return f"/item?id={live.add_manual(form['kind'], form['value'].strip(), cfg['demo'])}"

    def do_preview(self, live, cfg, form):
        doc = live.preview(int(form["id"]), form.get("reason", "other"), form["impact"], cfg)
        seen, more = self.behaviour(cfg, doc), ""
        if seen:
            more = f"""<h2>How it behaved</h2><p>Your machine called it by a clock. These numbers help to find the same program on other networks, even at
              another address. They go with the report, are deleted with it, and only the project team sees them.
              A pattern can be based on them. It then keeps a copy of the numbers, without your name, your email or the address.</p>
              <pre>{e(json.dumps(seen, indent=2))}</pre>"""
        send = lambda text, style="", **also: self.button("/submit", text, style, id=int(form["id"]), doc=json.dumps(doc), **also)
        return "Check before sending", f"""<p>This is everything that would leave your machine. It goes to
          <strong>{e(cfg['hub']['url'])}</strong> and is kept there for up to 30 days. If published, the address or domain becomes
          public. Until then, approved contributors may see the address or domain, the reason and the day, to help judge it. They don't see
          who sent it. Your email and name are not published.</p><pre>{e(json.dumps(doc, indent=2))}</pre>{more}
          {send("Send both", seen=json.dumps(seen)) + " " + send("Send only the report", "quiet") if seen else send("Send this report")}
          <p><a href="/item?id={int(form['id'])}">Go back without sending</a></p>"""

    @staticmethod
    def behaviour(cfg, doc):
        """The rhythm that the detector measured for a reported address, or None."""
        if "value" not in doc or doc["assessment"] not in ("suspicious", "confirmed_malicious_here") or not cfg["monitor"]["detector"]:
            return None
        with Learner() as known:
            return known.behaviour(doc["value"])

    def do_submit(self, live, cfg, form):
        # Send exactly what was previewed. The closed field list is applied to it again before it leaves.
        doc = json.loads(form["doc"])
        item = live.one(int(form["id"]))
        if "value" in doc and doc["value"] != item["subject"]:
            raise Invalid("the report does not match this item")
        seen = json.loads(form["seen"]) if form.get("seen") else None
        if seen:
            guidance.check_seen({"schema": 1, "report": 1, **seen})
        number = hubclient.submit(cfg, doc)
        live.db.execute("UPDATE flags SET sent=?, sent_state='new' WHERE id=?", (int(number), item["id"]))
        if seen:  # The report has arrived, so a problem with the numbers must not make it look unsent.
            try:
                told = hubclient.behaviour(cfg, int(number), seen)
            except (OSError, Invalid):
                told = False
            live.db.execute("UPDATE flags SET detail=? WHERE id=?", (json.dumps(item["detail"] | {"behaviour_sent": told}), item["id"]))
        return f"/item?id={item['id']}"

    # The pattern detector
    @staticmethod
    def missed_link(cfg, src, dest):
        """Lets the user point out a connection between a machine here and an address outside."""
        inside = [any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in cfg["home_networks"]) for ip in (src, dest)]
        if not cfg["monitor"]["detector"] or inside[0] == inside[1]:
            return ""
        machine, place = (src, dest) if inside[0] else (dest, src)
        return f"<a href='/experimental?{e(urllib.parse.urlencode({'place': place, 'machine': machine}))}#missed'>Missed?</a>"

    @staticmethod
    def finding(f):
        shown = f"{f['name']} ({f['address']})" if f["name"] else f["address"]
        text = FOUND[f["kind"]].format(n=f"{f['measured']:,}", port=f["port"], who=shown, size=size(f["measured"]))
        return text[0].upper() + text[1:]

    def finding_table(self, live, cfg, main=False):
        """Grouped by day and machine, newest first. On the main page only once the detector has proven itself here."""
        with Learner() as known:
            if main and not (cfg["monitor"]["detector"] and known.reliable()):
                return ""
            found = known.lines()
        rows = []
        for machine, day, list_ in found[:5 if main else 100]:
            where = e(machine), f"{date(1970, 1, 1) + timedelta(days=day):%d %b %Y}"
            for i, f in enumerate(list_[:5]):
                few = f"<small>{e(', '.join(map(str, f['examples'][:8])))}</small>" if f["examples"] else ""
                more = f"<small>And {len(list_) - 5:,} more on this day</small>" if i == 4 and len(list_) > 5 else ""
                rows.append((*(where if i == 0 else ("", "")), e(self.finding(f)) + few + more,
                             self.button("/ordinary", "This is ordinary", "quiet", id=f["id"]) + " " + self.button("/real", "This is a problem", "quiet", id=f["id"])))
        heading = "<h2>Unusual on your network</h2>" if main else ""
        return heading + table(("Your machine", "Day (UTC)", "What was unusual", "What do you think?"), rows, "Nothing unusual found.")

    @staticmethod
    def contacts(live, place):
        """When machines here contacted it, as far as traffic is kept."""
        r = live.db.execute("SELECT SUM(n) n, COUNT(DISTINCT m) m, MIN(hour) a, MAX(hour) b FROM (SELECT flows n, src m, hour FROM traffic WHERE dest=? "
                            "UNION ALL SELECT flows, dest, hour FROM traffic WHERE src=? UNION ALL SELECT seen, src, hour FROM names WHERE name=?)",
                            (place, place, place)).fetchone()
        return f"{r['n']:,} by {r['m']} of your machines, from {when(r['a'])}h to {when(r['b'])}h UTC" if r["n"] else "None in the kept traffic"

    def experimental(self, live, cfg):
        if not cfg["monitor"]["detector"]:
            return "Experimental", "<p>The pattern detector is switched off in <a href='/settings'>Settings</a>.</p>"
        with Learner() as known:
            machines, still = known.learning()
            reliable, taught, pointed = known.reliable(), known.get("taught"), known.pointed()
            aside = known.get("aside") is not None and known.get("aside") == known.get("central")
        state = ("No machine has been seen for long enough yet." if not machines else f"It is still learning what is normal for {still} of {machines} machines. "
                 "That takes seven days for each. Until then it only reports scans." if still else f"It has learned what is normal for {machines} machines.")
        place = " It has been right here for two weeks, so its findings are also on the Overview page." if reliable else ""
        rows = [(e(p["place"]), e(p["machine"]) or "-", e(self.contacts(live, p["place"])), e(TAUGHT[p["answer"]]), self.button("/take-back", "Take back", "quiet", id=p["id"])) for p in pointed]
        day = date.today()
        return "Experimental", f"""<p>The pattern detector looks for unusual behaviour that is on no list. It is new and makes mistakes, so its findings stay
          on this page and you get no messages about them. Your answers teach it. Everything it learns stays on this machine.</p>
          <p class='notice'>{state}{place}</p>{self.finding_table(live, cfg)}<h2 id="missed">Did it miss something?</h2>
          <p>Type the address or name that a machine of yours contacted. It is watched from now on, and the detector tries to learn from it.</p>
          <form method="post" action="/missed" class="card row">{self.csrf()}
          <label>Address or name<input name="place" value="{e(self.query.get('place', '')[:253])}" required maxlength="253"></label>
          <label>Your machine, if you know it<input name="machine" value="{e(self.query.get('machine', '')[:45])}" maxlength="45"></label>
          <label>Day, if you know it<input type="date" name="day" min="{day - timedelta(days=30)}" max="{day}"></label>
          <button>You missed this</button></form>
          {table(("You pointed out", "Your machine", "Earlier contacts", "What came of it", ""), rows, "") if rows else ""}
          {"<p class='empty'>A rule you taught is in use. It is taken back by itself if it leads to two wrong findings.</p>" if taught else ""}
          {"<p class='empty'>The limits from the community led to three wrong findings here, so the detector went back to its own.</p>" if aside else ""}"""

    def do_ordinary(self, live, cfg, form):
        with Learner() as known:
            known.ordinary(int(form["id"]))
        return "/experimental"

    def do_real(self, live, cfg, form):
        """The user confirms a finding. An address outside goes to the main list, where it can be reported."""
        with Learner() as known:
            f = known.one(int(form["id"]))
            known.real(f["id"])
        kind, value = ("domain", f["name"]) if f["name"] else ("domain" if f["kind"] == "missing_name" else "ip", f["address"])
        try:
            return f"/item?id={live.add_manual(kind, value, cfg['demo'])}"
        except Invalid:  # Not about one address, or about one that can't be reported.
            return "/experimental"

    def do_missed(self, live, cfg, form):
        place = form["place"].strip().lower().rstrip(".")
        try:
            place = str(ipaddress.ip_address(place))
            if any(ipaddress.ip_address(place) in ipaddress.ip_network(n) for n in cfg["home_networks"]):
                raise Invalid("this address is inside your own network")
        except ValueError as err:
            if isinstance(err, Invalid):
                raise
            place = community.subject("domain", place, cfg["demo"])
        machine = form.get("machine", "").strip()
        machine = str(ipaddress.ip_address(machine)) if machine else ""
        day = (date.fromisoformat(form["day"]) - date(1970, 1, 1)).days if form.get("day") else None
        found = live.db.execute("SELECT src FROM traffic WHERE dest=? UNION SELECT dest FROM traffic WHERE src=? UNION SELECT src FROM names WHERE name=?",
                                (place, place, place)).fetchall()
        with Learner() as known:
            known.missed(machine or known.caller(place) or (found[0][0] if found else ""), place, day)
        return "/experimental"

    def do_take_back(self, live, cfg, form):
        with Learner() as known:
            known.take_back(int(form["id"]))
        return "/experimental"

    def traffic(self, live, cfg):
        find = self.query.get("find", "").strip().lower()[:100]
        day = stamp(now() - timedelta(days=1))[:13]
        like = "%" + find.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        rows = live.db.execute("SELECT src, dest, port, proto, MAX(app) app, SUM(flows) n, SUM(bytes) b, MAX(hour) h FROM traffic "
                               "WHERE hour>=? AND (src LIKE ? ESCAPE '\\' OR dest LIKE ? ESCAPE '\\') "
                               "GROUP BY src, dest, port, proto ORDER BY b DESC LIMIT 100", (day, like, like)).fetchall()
        names = live.db.execute("SELECT name, COUNT(DISTINCT src) m, SUM(seen) n FROM names WHERE hour>=? AND name LIKE ? "
                                "ESCAPE '\\' GROUP BY name ORDER BY n DESC LIMIT 100", (day, like)).fetchall()
        return "Traffic in the last 24 hours", f"""<form method="get" action="/traffic" class="card row"><label>Find an address or name
          <input name="find" value="{e(find)}"></label><button>Search</button></form><h2>Connections, largest first</h2>""" + table(
            ("From", "To", "Port", "Type", "Connections", "Data", ""),
            [(e(r["src"]), e(r["dest"]), r["port"] or "-", e(r["proto"]) + (f"<small>{e(r['app'])}</small>" if r["app"] else ""),
              f"{r['n']:,}", size(r["b"]), self.missed_link(cfg, r["src"], r["dest"])) for r in rows], "No connections to show.") + "<h2>Names looked up or visited</h2>" + table(
            ("Name", "Machines", "Times"), [(e(r["name"]), r["m"], f"{r['n']:,}") for r in names], "No names to show.")

    def community(self, live, cfg):
        """The rank, how to move up, and reports of others that wait for a judgement."""
        if cfg["sharing"] == "off" or not cfg["hub"]["url"]:
            return "Community", "<p>There is no connection to a central service. You can change that in <a href='/settings'>Settings</a>.</p>"
        mine, hello = live.get("rank"), live.get("hello") or {}
        rank = mine["rank"] if mine and mine.get("rank") in RANKS else "iron"
        body = f"<div class='tiles'><div class='tile'><b>{rank.capitalize()}</b><span>your rank</span></div>"
        if not mine or rank == "iron":
            number = f" It has registered itself with the anonymous ID <code>{e(hello['id'])}</code>." if hello.get("id") and not hello.get("as") else ""
            return "Community", body + f"""</div><p>This installation receives updates.{number} Every rank has the same protection.</p><p>To send reports, review what
              others reported and move up, ask to contribute in <a href="/settings">Settings</a>. Only that needs an email.</p>"""
        number = lambda key: int(mine.get(key, 0))
        body += (f"<div class='tile'><b>{number('points')}</b><span>points, {number('from_capacity')} of them from lent capacity</span></div>"
                 f"<div class='tile'><b>{number('right_reports')} of {number('right_reports') + number('wrong_reports')}</b><span>decided reports were right</span></div>"
                 f"<div class='tile'><b>{number('right_reviews')} of {number('right_reviews') + number('wrong_reviews')}</b><span>decided reviews were right</span></div></div>")
        body += (f"<p>{RANKS[rank]} Every rank has the same protection.</p><p class='empty'>A right report gives 3 points, a right review 2 and a weekly capacity check 1 "
                 "or 2. A wrong report or review costs 3. Lent capacity gives at most half of the points. Gold needs 30 points and 30 days, Platinum 120 points and 120 "
                 "days, Diamond 240 points, 180 days and 50 decided reviews with 90% right, and the administrator confirms it.</p>")
        body += ("<p>Two members of a higher rank than the reporter judge each report. If they disagree, someone above both is asked. To review by rank, you also need 10 "
                 "right reports or reviews, with 80% of the decided ones right. While too few members can do this, everyone who contributes is asked.</p>")
        rows = [(f"{e(c['value'])}<small>{e(c['record'])}</small>", e(c["reason"].replace("_", " ").capitalize()), f"{c['sites'].capitalize()}<small>newest from {e(c['day'])}</small>",
                 e(self.contacts(live, c["value"])), " ".join(self.button("/review", t, "quiet", record=c["record"], say=s) for s, t in VERDICTS.items()))
                for c in live.get("cases") or []]
        return "Community", body + f"""<h2>What others reported</h2><p>Is it harmful? Look it up before you answer, and don't open it in a browser. If you don't know, say so,
          which costs nothing. You don't see who reported it, and they don't see your answer.</p>{table(("Address or domain", "Reported as", "Seen by", "In your own traffic",
          "Your judgement"), rows, "Nothing waits for your review.")}{self.board(live.get("board"))}"""

    def board(self, mine):
        """Being named in public is the member's own choice, and can be taken back here."""
        if not mine or not (mine.get("open") or mine["name"] or mine["wanted"]):
            return ""
        state = ""
        if mine["name"]:
            state += f"<p>You are listed as <b>{e(mine['name'])}</b>{', but the administrator has hidden this entry' if mine.get('hidden') else ''}.</p>"
        if mine["wanted"]:
            state += f"<p>The administrator still has to approve the name <b>{e(mine['wanted'])}</b>.</p>"
        elif mine.get("refused"):
            state += "<p class='notice'>The administrator did not accept the last name you asked for. You can choose another one.</p>"
        leave = self.button("/board", "Take my name off the board", "danger", name="") if mine["name"] or mine["wanted"] else ""
        form = f"""<form method="post" action="/board" class="card narrow">{self.csrf()}<label>Public name<small>Your own name, a nickname or an organisation you speak for.</small>
          <input name="name" minlength="2" maxlength="40" required></label><label class="tick"><input type="checkbox" name="agreed" value="1" required>
          <span>Show this name in public</span></label><button>{"Ask for another name" if mine["name"] else "Ask to be listed"}</button></form>""" if mine.get("open") else ""
        return f"""<h2>Public board of contributors</h2><p>The project's website can name the people who help. You are on it only if you ask, and the administrator approves the name.
          Everyone on the internet can then see that name, your rank, the month you joined, how many of your reports and reviews were right, whether you lend capacity, and a
          line of thanks if the administrator writes one.</p><p class="empty">Your email and what you reported are never shown. The numbers change once a week. Still, while there are few
          contributors, someone could guess from a change that a newly published address was yours. If you take your name away, it leaves the website within about 5 minutes, but
          copies that others made can remain.</p>{state}{form}{leave}"""

    def do_board(self, live, cfg, form):
        name = form["name"].strip()
        if name and form.get("agreed") != "1":
            raise Invalid("tick the box if you want this name to be public")
        live.set("board", hubclient.board(cfg, name))
        return "/community"

    def do_review(self, live, cfg, form):
        waiting = live.get("cases") or []
        if form["record"] not in [c["record"] for c in waiting]:
            raise Invalid("this is no longer on your list")
        try:
            hubclient.review(cfg, form["record"], form["say"])
        except hubclient.Refused as err:
            if err.status != 400:
                raise
            live.set("cases", [c for c in waiting if c["record"] != form["record"]])
            live.db.commit()
            raise
        live.set("cases", [c for c in waiting if c["record"] != form["record"]])
        return "/community"

    def settings(self, live, cfg):
        tick = lambda n, t, s: (f"<label class='tick'><input type='checkbox' name='{n}' value='1'"
                                f"{' checked' if cfg['monitor'][n] else ''}><span>{t}<small>{s}</small></span></label>")
        radios = "".join(f"<label class='tick'><input type='radio' name='sharing' value='{k}'{' checked' if cfg['sharing'] == k else ''}>"
                         f"<span>{t}</span></label>" for k, t in SHARING.items())
        state = live.get("standing")
        if cfg["sharing"] != "contribute":
            join = ""
        elif hubclient.credential():
            word = {"approved": "You are approved to contribute.", "refused": "Your request was refused.",
                    "suspended": "Your access is suspended."}.get(state, "Your request is waiting for the administrator.")
            join = f"<p class='notice {'ok' if state == 'approved' else ''}'>{word}</p>"
        else:
            notice = config.privacy_notice(cfg)
            notice = f' How your details are used: <a href="{e(notice)}" target="_blank" rel="noopener noreferrer">{e(notice)}</a>' if notice else ""
            join = f"""<h2>Ask to contribute</h2><form method="post" action="/contribute" class="card narrow">{self.csrf()}
              <p>The administrator of {e(cfg['hub']['url'])} sees these details and decides. You check every report before it is sent. Until the administrator decides,
              approved contributors may see the reported address or domain, but not who sent it.{notice}</p>
              <label>Email<input name="contact" type="email" maxlength="120" required></label>
              <label>Your name or organisation (optional)<input name="name" maxlength="80"></label>
              <label>Why you want to contribute<input name="reason" maxlength="400"></label><button>Send request</button></form>"""
        return "Settings", join + f"""<form method="post" action="/settings" class="card">{self.csrf()}
          <h2 style="margin-top:0">What to check</h2>
          {tick("sensor_alerts", "Sensor alerts", "Known attack signatures reported by Suricata.")}
          {tick("community_database", "Community database", "Contact with addresses and domains the community has published.")}
          {tick("behaviour_patterns", "Behaviour patterns", "Traffic that matches a pattern the community has published, such as one machine trying many ports.")}
          {tick("detector", "Unusual behaviour (experimental)", "Learns what is normal here for seven days, then lists what is not. It learns on this machine and sends nothing. "
                f"Its limits: {guidance.name(guidance.current(live)[0])}.")}
          {tick("weaknesses", "Installed software", "Ubuntu packages here with a weakness that attackers are using. The comparison happens on this machine.")}
          {tick("approval_checks", "Approval checks", "Scheduled activity that goes beyond what you approved. Needs site.json and approvals.json.")}
          <label>Flag sensor alerts{options("alert_level", (1, 2, 3), cfg["alert_level"], {1: "High only", 2: "High and medium", 3: "All, including low"})}</label>
          <h2>Explanations</h2><label>Explanations by Qwen, the AI model on this machine{options("explanations", ("auto", "ask", "off"), cfg["explanations"],
          {"auto": "For the most important items, and when I ask", "ask": "Only when I ask", "off": "Off"})}<small>{"Qwen is installed. It runs here and "
          f"sends nothing. Its instructions: {e(packs.name(packs.current(live)))}." if analyst.installed() else e(model.progress() or
          "Qwen is not installed, so you see the standard explanations.")}</small></label>
          <h2>How to check</h2><label>Sensor log file<input name="eve" value="{e(cfg['eve'])}"></label>
          <label>Your own networks, one per line<textarea name="home_networks">{e(chr(10).join(cfg['home_networks']))}</textarea></label>
          <label>Keep traffic history (days)<input type="number" name="keep_days" min="1" max="365" value="{cfg['keep_days']}"></label>
          <h2>Community</h2>{radios}<p class="empty">Unless this is off, the installation registers itself with a random ID, its version and the capacity it offers. No name or
          email. It is deleted there 90 days after the last contact, and at once when you ask to contribute.</p>
          <label class="tick"><input type="checkbox" name="trial" value="1"{" checked" if cfg["trial"] else ""}><span>Test new records
          <small>For approved contributors. Records on trial are matched quietly and listed separately.</small></span></label>
          <h2>Lend capacity</h2><p>Processor cores and memory that this machine may use for shared tests. They have the lowest priority, use public
          recordings only, and pause on battery. It counts towards your rank, but not alone. Work starts once you are an approved contributor. Enter 0 to
          lend nothing. This machine has {share.fits(ALL)[0]} cores and {share.fits(ALL)[1]} GB.</p><div class="row">
          <label>Cores<input type="number" name="cores" min="0" max="256" value="{cfg['lend']['cores']}"></label>
          <label>Memory (GB)<input type="number" name="memory" min="0" max="1024" value="{cfg['lend']['memory']}"></label></div>
          <h2>Central service</h2><label>Central service address<input name="url" value="{e(cfg['hub']['url'])}" placeholder="https://"></label>
          <label>Signing key of the central service<input name="key" value="{e(cfg['hub']['key'])}"></label>
          <button>Save settings</button></form>{self.button("/sync", "Get updates now", "quiet")}"""

    def do_settings(self, live, cfg, form):
        new = dict(cfg, eve=form["eve"].strip(), alert_level=int(form["alert_level"]), keep_days=int(form["keep_days"]),
                   home_networks=form["home_networks"].split(), sharing=form["sharing"], trial=form.get("trial") == "1",
                   lend={"cores": int(form.get("cores") or 0), "memory": int(form.get("memory") or 0)} if "cores" in form else cfg["lend"],
                   explanations=form.get("explanations", cfg["explanations"]),
                   monitor={k: form.get(k) == "1" for k in cfg["monitor"]},
                   hub={"url": form["url"].strip(), "key": form["key"].strip()})
        config.write(new)
        if new["hub"] != cfg["hub"]:
            for key in ("update", "trial_update", "standing", "instructions_public", "instructions_testers", "instructions_aside",
                        "instructions_said", "detector_public", "detector_testers", "hello", "rank", "cases", "board"):  # A different service has its own numbering.
                live.db.execute("DELETE FROM state WHERE key=?", (key,))
            live.db.execute("DELETE FROM records")
            live.records_changed()
            hubclient.forget()
        return "/settings"

    def do_contribute(self, live, cfg, form):
        hubclient.register(cfg, form.get("name", ""), form["contact"], form.get("reason", ""))
        live.set("standing", "pending")
        return "/settings"

    def do_sync(self, live, cfg, form):
        live.set("sync_now", True)
        return "/"


def serve(port):
    return Server(("127.0.0.1", port), Dashboard)
