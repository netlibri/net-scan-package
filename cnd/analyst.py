# SPDX-License-Identifier: GPL-3.0-or-later
"""Explain flagged items. The standard text is always there. Qwen, if installed on this machine, adds its own words.

Qwen gets sentences written here and the name of the signature. It never gets addresses, domain names or anything else
from the traffic. Its answer is checked, labelled as Qwen's, and changes nothing else."""
import hashlib
import http.client
import json
import re
import socket
import time
from datetime import timedelta
from pathlib import Path

from . import config, packs, records
from .eve import stamp
from .explain import TEXT
from .live import Live, now
from .policy import Invalid

SOCKET = Path("/run/cnd-qwen/qwen.sock")
TOP, PER_HOUR = 5, 20  # Automatic explanations: how far down the list, and how many.
TRIES = 3
WAIT = 3  # Seconds between questions to a model that is still loading.
PORTS = {21: "file transfer (FTP)", 22: "remote sign-in (SSH)", 23: "remote sign-in without encryption (Telnet)", 25: "mail between servers",
         53: "looking up names (DNS)", 80: "websites", 110: "collecting mail", 123: "setting the clock", 135: "Windows services",
         139: "Windows file sharing", 143: "collecting mail", 161: "managing network equipment (SNMP)", 443: "encrypted websites",
         445: "Windows file sharing", 587: "sending mail", 993: "collecting mail", 1433: "Microsoft SQL Server databases",
         1900: "finding devices nearby (UPnP)", 3306: "MySQL databases", 3389: "Windows remote desktop", 5060: "internet telephony",
         5432: "PostgreSQL databases", 5900: "remote screen control (VNC)", 6379: "Redis databases", 8080: "websites", 8443: "encrypted websites",
         27017: "MongoDB databases"}
_LISTED = "The signature only means that the outside address is on a public list of addresses with a bad reputation. It says nothing about what was sent."
_WEAK = ("Signatures of this group look for attempts to use a weakness in software. They match the attempt, whether or not that software is here. "
         "Automatic tools try this on many machines.")
_HARMFUL = "Signatures of this group look for traffic that harmful software is known to make. Now and then an ordinary program or website matches by chance."
_SERVICE = "Signatures of this group notice the use of a kind of service. That is often normal, and some organisations do not allow it."
GROUPS = {
    "SCAN": "Signatures of this group look for tools that search for open services or weak points. An inventory or security tool can cause this too.",
    "CINS": _LISTED, "DROP": _LISTED, "COMPROMISED": _LISTED,
    "TOR": "The signature only means that the outside address belongs to Tor, a public network that hides who is connecting. It has legitimate uses.",
    "INFO": "Signatures of this group note things that are often normal.",
    "POLICY": "Signatures of this group note things that are often normal, and that some organisations do not allow.",
    "HUNTING": "Signatures of this group are broad hints for investigators, and often match normal traffic.",
    "MALWARE": _HARMFUL, "MOBILE_MALWARE": _HARMFUL, "CNC": _HARMFUL, "WORM": _HARMFUL,
    "COINMINER": "Signatures of this group look for software that uses a computer to earn digital currency. Some people install it on purpose.",
    "ADWARE_PUP": "Signatures of this group look for unwanted programs, such as those that show advertisements.",
    "PHISHING": "Signatures of this group look for pages that imitate a real service to collect passwords. An ordinary page can match by chance.",
    "EXPLOIT": _WEAK, "WEB_SPECIFIC_APPS": _WEAK, "WEB_SERVER": _WEAK, "WEB_CLIENT": _WEAK, "ACTIVEX": _WEAK, "SHELLCODE": _WEAK,
    "EXPLOIT_KIT": "Signatures of this group look for web pages that try to break into the browser of a visitor. Visiting an ordinary website that was misused can cause this.",
    "ATTACK_RESPONSE": "Signatures of this group look for answers that a machine can give after a break-in. Harmless text can match too.",
    "DYN_DNS": "Signatures of this group notice names from services where anyone can register a name for free. Many of their users are harmless.",
    "USER_AGENTS": "Signatures of this group notice programs that introduce themselves to websites with an unusual name. Rare or old programs do this too.",
    "JA3": "Signatures of this group recognise how a program sets up encryption. Different programs can look the same.",
    "TA_ABUSED_SERVICES": "Signatures of this group notice ordinary online services that attackers use too.",
    "REMOTE_ACCESS": "Signatures of this group notice remote control software, which may be installed on purpose.",
    "DOS": "Signatures of this group look for attempts to overload a service.",
    "FILE_SHARING": _SERVICE, "P2P": _SERVICE, "CHAT": _SERVICE, "GAMES": _SERVICE, "VOIP": _SERVICE}
REASONS = {"scanning": "searching other machines for open services", "password_guessing": "guessing passwords", "malware": "harmful software",
           "phishing": "imitating a real service to collect passwords", "data_theft": "taking data", "unwanted": "unwanted activity",
           "other": "a reason that is not on the usual list"}
SURE = {"low": "not very sure", "medium": "fairly sure", "high": "very sure"}
HARM = {"low": "small", "medium": "moderate", "high": "serious"}
CONDITIONS = {"many_login_connections": "One machine made unusually many connections to the sign-in ports of another machine. This can be password guessing, "
                                        "or a program that connects often, such as a backup.",
              "many_ports": "One machine tried unusually many different ports on another machine. This can be a search for open services, "
                            "or an inventory tool.",
              "many_machines": "One machine contacted unusually many machines inside the network on the same port. This can be something spreading or "
                               "searching, or a management or printing tool.",
              "large_upload": "A machine inside the network sent an unusually large amount of data to one outside address. This can be a backup or a file "
                              "upload, or data leaving without permission."}


def facts(f):
    """What is known about a flagged item, in sentences without addresses or names from the traffic."""
    d, kind, out = f["detail"], f["kind"], []
    if kind == "manual":
        return ["You added this item yourself."]
    if "package" in d:
        out.append(f"The Ubuntu package {d['package']} on this machine has the weakness {d['reason']}, which attackers are using somewhere.")
        out.append("An update that repairs it is available" + (", with an Ubuntu Pro subscription." if d.get("pro") else ".") if d.get("fixed")
                   else "Ubuntu has not published a repair yet.")
        out.append("This comes from comparing version numbers. It does not mean that anyone used the weakness here.")
    elif kind == "sensor":
        out.append(f"The network sensor saw traffic that matches the signature \"{f['title']}\".")
        words = f["title"].split()
        if len(words) > 1 and words[0] in ("ET", "GPL") and words[1] in GROUPS:
            out.append(GROUPS[words[1]])
        if d.get("arrived"):
            out.append("An outside address opened the connection and sent the matching traffic to a machine inside the network.")
        elif not f["subject"]:
            out.append("The matching traffic went from one machine inside the network to another.")
        elif d.get("source") == f["local"]:
            out.append("A machine inside the network sent the matching traffic to an outside address.")
        else:
            out.append("The matching traffic came from an outside address. It can be the answer to something that a machine inside the network asked for.")
        if d.get("port") in PORTS:
            out.append(f"It went to port {d['port']}, which is normally used for {PORTS[d['port']]}.")
        out.append("A match does not show whether anything succeeded.")
    elif kind == "contact":
        out += ["An outside address had been scanning a machine inside the network.",
                "Later, that same machine started a connection of its own to this address, and the address answered.",
                "This was a new connection, not an answer to the scan.", "This is unusual. It can be harmless, for example when a scanner shares its address with a normal service."]
        if d.get("port") in PORTS:
            out.append(f"The connection went to port {d['port']}, which is normally used for {PORTS[d['port']]}.")
    elif kind == "approval":
        out.append("Scheduled activity on this network went beyond what was approved.")
        out += ["What did not fit: " + TEXT[r] + "." for r in d.get("reasons", []) if r in TEXT]
        out.append("It can be planned work that nobody added to the approvals.")
    elif d.get("reason") in CONDITIONS:
        out += ["The traffic fits a pattern that the community has published.", CONDITIONS[d["reason"]]]
        if d["reason"] != "large_upload":
            out.append(f"The machine that did this is {'outside' if d.get('arrived') else 'inside'} the network.")
    else:
        what = "domain" if f["subject_kind"] == "domain" else "address"
        out.append(f"A machine inside the network was in contact with an outside {what} that is in the community database.")
        out.append(f"Others listed this {what} for {REASONS.get(d.get('reason'), REASONS['other'])}.")
        if d.get("confidence"):
            out.append(f"The community is {SURE[d['confidence']]} that the entry is right. If it is, the harm can be {HARM[d['severity']]}.")
        out.append("The outside address made the contact." if d.get("arrived") else
                   "The database does not show what was exchanged." if what == "address" else "The name was looked up or visited from inside the network.")
        out.append("Addresses and names can change owner, so an entry can be out of date.")
    if kind == "trial":
        out.append("This entry is still on trial, so it may be wrong.")
    return out


def checks(f):
    """What to do next. Always our own words."""
    d, kind = f["detail"], f["kind"]
    if kind == "manual":
        return ["Search for the address or name under Traffic to see which of your machines used it."]
    if "package" in d:
        return (["Run: sudo apt update && sudo apt upgrade", "Restart the machine if a kernel was updated. The item settles by itself afterwards."]
                if d.get("fixed") else ["Remove the package if you do not need it.", "Install the update when Ubuntu publishes one."])
    if kind == "approval":
        return ["Ask the owner of the machine whether this was planned.", "If it was, add it to the approvals."]
    if d.get("arrived"):
        return ["Check whether this service has to be reachable from the internet. If not, close it.",
                "If it does, check that its software is up to date and that it has strong passwords."]
    if d.get("reason") == "large_upload":
        return ["Ask the user of the machine whether a backup or upload was running at that time.", "If not, find out which program sent the data."]
    if not f["subject"]:
        return ["Find out which program on the first machine did this, and whether it is meant to.", "Ask whoever looks after that machine."]
    return ["Find out which program on your machine was in contact with the other side, and whether someone was using it then.",
            "Look up the other side under Traffic to see whether more of your machines did the same."]


# Qwen
_CERTAIN = re.compile(r"\b(compromised|infected|hacked|breached|broken into|harmless|safe|benign|malicious|succeeded|successful(ly)?)\b", re.I)
_HEDGE = re.compile(r"\b(not|no|never|may|might|can|could|whether|if|often|possibly|possible|usually|sometimes|unclear|suggests?|normally|known|try|tries|"
                    r"attempts?|attempting|trying|looks?|designed|typically|perhaps|likely)\b", re.I)
_NEVER = re.compile(r"\b(definitely|certainly|undoubtedly|confirms|proves|guaranteed|blocked|prevented|stopped|quarantined|sudo (apt|systemctl|[a-z]+ -)|you should|please|"
                    r"no action|safe to ignore|nothing to worry|don't worry|do not worry|no need to|(just|only|simply|was|is) (a |an )?(normal|ordinary|legitimate))\b|https?:|www\.|[`<>{}\[\]*#]", re.I)
_OUTGOING = re.compile(r"\b(machine|computer|device|system)s? (inside|in|on) (the|your) network (has |have |had )?(opened|sent|started|contacted|connected|tried|"
                       r"attempted|made|reached|initiated)\b|(?<!outside )\byour (machine|computer|device|system|network) (has |had )?(opened|sent|started|contacted|"
                       r"connected|tried|attempted|made|reached|initiated)\b", re.I)
_INCOMING = re.compile(r"\b(outside|external|unknown|remote) (address|machine|computer|source|server|device|system)s? (has |have |had )?(opened|sent|started|contacted|"
                       r"connected|tried|attempted|scanned|initiated|probed)\b", re.I)
_NUMBER = re.compile(r"\d+(?:[.-]\d+)*")


def check(text, f):
    """Return Qwen's answer on one line, or raise Invalid if it says something that the facts do not hold."""
    text, known = " ".join(text.split()), " ".join(facts(f))
    if not 40 <= len(text) <= 700 or not text.isprintable() or text[-1] not in ".!\"”":
        raise Invalid("too short, too long or not finished")
    if any(ord(c) > 0x2122 for c in text):
        raise Invalid("not in English")
    if found := _NEVER.search(text):
        raise Invalid(f"it says \"{found[0]}\"")
    for sentence in re.split(r"(?<=[.!?]) ", text):
        bare = sentence.replace(f["title"], "")
        if (found := _CERTAIN.search(bare)) and not _HEDGE.search(bare):
            raise Invalid(f"it says \"{found[0]}\" as a fact")
    if stray := set(_NUMBER.findall(text)) - set(_NUMBER.findall(known)):
        raise Invalid(f"it has numbers that are not in the facts: {', '.join(sorted(stray))}")
    d = f["detail"]
    if f["kind"] == "contact" and re.search(r"\b(responded|replied|responding|replying)\b", text):
        raise Invalid("it calls a new connection an answer")
    if d.get("arrived") and _OUTGOING.search(text) or f["kind"] == "sensor" and f["subject"] and d.get("source") == f["local"] and _INCOMING.search(text):
        raise Invalid("it turns the direction around")
    return text


class _Local(http.client.HTTPConnection):
    """The model listens on a socket file, so nothing on the network can reach it."""

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(SOCKET))


def ask(f, attempt=0, timeout=240, loading=180, pack=packs.BUILT_IN):
    shown = [m for x in pack["examples"] for m in ({"role": "user", "content": x["facts"]}, {"role": "assistant", "content": x["answer"]})]
    body = json.dumps({"messages": [{"role": "system", "content": pack["system"]}, *shown, {"role": "user", "content": "- " + "\n- ".join(facts(f))}],
                       "temperature": 0.4 * bool(attempt), "seed": attempt, "max_tokens": 150, "chat_template_kwargs": {"enable_thinking": False}})
    return send(body, timeout, loading)


def send(body, timeout=240, loading=180):
    """Put one question to the model on this machine and return the text of its answer."""
    until = time.monotonic() + loading
    try:
        while True:
            conn = _Local("localhost", timeout=timeout)
            try:
                conn.request("POST", "/v1/chat/completions", body, {"Content-Type": "application/json"})
                reply = conn.getresponse()
                status, data = reply.status, reply.read(1 << 20)
            finally:
                conn.close()
            if status == 200:
                return json.loads(data)["choices"][0]["message"]["content"]
            if status != 503 or time.monotonic() > until:  # 503 means that it is still reading the model from disk.
                raise OSError(f"the model answered with status {status}")
            time.sleep(WAIT)
    except (http.client.HTTPException, KeyError, IndexError, TypeError, ValueError) as err:
        raise OSError(f"the model gave no usable answer ({type(err).__name__})") from None


def write(f, pack=packs.BUILT_IN):
    """An answer that passes the checks, after up to three tries."""
    for attempt in range(TRIES):
        try:
            return check(ask(f, attempt, pack=pack), f)
        except Invalid as err:
            problem = err
    raise problem


def digest(f, pack=packs.BUILT_IN):
    """Changes when the facts or the instructions do, so that an old explanation is not shown for them."""
    shown = str(tuple((x["facts"], x["answer"]) for x in pack["examples"]))
    return hashlib.sha256("\n".join([pack["system"], shown, *facts(f)]).encode()).hexdigest()


def installed():
    return SOCKET.exists()


def explained(live, f):
    """The explanation row for this item, if it is about the present facts."""
    row = live.db.execute("SELECT * FROM explanations WHERE flag=?", (f["id"],)).fetchone()
    return dict(row) if row and row["digest"] == digest(f, packs.current(live)) else None


def request(live, f, auto=False):
    if f["kind"] == "manual":
        raise Invalid("there is nothing to explain about an item that you added")
    live.db.execute("INSERT OR REPLACE INTO explanations VALUES(?,?,'asked',?,?,?)", (f["id"], digest(f, packs.current(live)), "", stamp(now()), auto))


def next_job(live, cfg):
    """What the user asked for comes first, then the most important items."""
    row = live.db.execute("SELECT flag FROM explanations WHERE state='asked' ORDER BY auto, at LIMIT 1").fetchone()
    if row:
        try:
            return live.one(row["flag"])
        except Invalid:  # The item has expired.
            live.db.execute("DELETE FROM explanations WHERE flag=?", (row["flag"],))
            return None
    if cfg["explanations"] != "auto":
        return None
    hour, soon = stamp(now() - timedelta(hours=1)), stamp(now() - timedelta(minutes=10))
    recent = live.db.execute("SELECT COUNT(*) FROM explanations WHERE auto=1 AND at>?", (hour,)).fetchone()[0]
    for f in live.flags()[:TOP]:
        had = explained(live, f)
        if recent < PER_HOUR and f["loud"] and f["kind"] != "manual" and (had is None or had["state"] == "failed" and had["at"] < soon):
            request(live, f, True)
            return f
    return None


def step(cfg):
    """Write one explanation, if one is wanted. The database is not held while Qwen works."""
    if cfg["explanations"] == "off" or not installed():
        return False
    with Live() as live:
        f, pack = next_job(live, cfg), packs.current(live)
    if f is None:
        return False
    try:
        state, text = "ready", write(f, pack)
    except Invalid as err:
        state, text = "refused", str(err)[:200]
    except OSError as err:
        state, text = "failed", str(err)[:200]
    with Live() as live:
        if state != "failed":
            packs.note(live, pack, state == "ready")
        live.db.execute("UPDATE explanations SET digest=?, state=?, text=?, at=? WHERE flag=?", (digest(f, pack), state, text, stamp(now()), f["id"]))
    return True


def work(stop):
    """Runs beside the monitor, so that a slow answer never delays the checking of traffic."""
    while not stop.is_set():
        try:
            busy = step(config.read())
        except Exception as err:  # Explanations are an extra. Nothing here may end the service.
            print(f"cnd-monitor: explanations: {type(err).__name__}: {err}", flush=True)
            busy = stop.wait(30)
        if not busy:
            stop.wait(2)
