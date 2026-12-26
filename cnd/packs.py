# SPDX-License-Identifier: GPL-3.0-or-later
"""The instructions that the AI model works by, called an instruction pack, and how a new pack travels from the central service.

A pack is text for the model and nothing else. It cannot change which facts the model gets, or the checks on its answers in analyst.py.
Each pack is written for one exact model file."""
import re
from datetime import datetime, timezone

from . import community, model, records
from .eve import instant
from .policy import _keys, need

SYSTEM = """You turn the facts about one item from a network monitor into plain English for a person without technical training.
Write 2 sentences, at most 50 words in all. The first says what was seen and in which direction. The second says what it may mean, with the ordinary cause if the facts give one.
Rules:
- Every statement must come from the facts. Do not add causes, effects or background of your own.
- You may put the name of the signature in ordinary words. Repeat names of products, malware and tools as they are, and do not say what they do.
- Say "may" or "can". Never say that something is certain, infected, blocked, successful, failed, or in order.
- Keep apart who started a connection and who answered it.
- Never call the traffic normal. Say that it may be.
- Do not give advice. Write only the 2 sentences."""
EXAMPLES = (
    ("""- The network sensor saw traffic that matches the signature "ET SCAN Potential VNC Scan 5900-5920".
- Signatures of this group look for tools that search for open services or weak points. An inventory or security tool can cause this too.
- An outside address opened the connection and sent the matching traffic to a machine inside the network.
- It went to port 5900, which is normally used for remote screen control (VNC).
- A match does not show whether anything succeeded.""",
     "An outside address contacted a machine inside your network in a way that looks like a search for remote screen control (VNC). It may be someone "
     "looking for open services, or an inventory or security tool."),
    ("""- The network sensor saw traffic that matches the signature "ET MALWARE Win32/Emotet CnC Activity (POST) M9".
- Signatures of this group look for traffic that harmful software is known to make. Now and then an ordinary program or website matches by chance.
- A machine inside the network sent the matching traffic to an outside address.
- It went to port 80, which is normally used for websites.
- A match does not show whether anything succeeded.""",
     "A machine inside your network sent traffic to an outside address that looks like the activity of harmful software called Emotet. It may mean that this "
     "software is on the machine, or an ordinary program may have matched by chance."))
BUILT_IN = {"model": model.SHA256, "system": SYSTEM, "examples": [{"facts": told, "answer": answer} for told, answer in EXAMPLES]}
FIELDS = ("model", "system", "examples")
DAYS = 365  # Longest life before a person renews it.
LONGEST = {"system": 3000, "facts": 1500, "answer": 700}
WHOLE, MOST = 8000, 4  # The model reads 4096 tokens in all, and the facts and the answer have to fit in too.
_MODEL = re.compile(r"[0-9a-f]{64}")
_REFUSED = re.compile(r"https?:|www\.|[<>{}`\\]|\b\d{1,3}(\.\d{1,3}){3}\b", re.I)


def _text(value, what):
    need(isinstance(value, str) and value == value.strip() and 20 <= len(value) <= LONGEST[what],
         f"{what} needs 20 to {LONGEST[what]} characters, without space around them")
    need(all((c.isprintable() or c == "\n") and ord(c) <= 0x2122 for c in value), f"{what} has characters that are not ordinary text")
    found = _REFUSED.search(value)
    need(not found, f"{what} must not have \"{found and found[0]}\" in it")


def check(body):
    """Return the text that identifies the subject, or refuse the pack."""
    _keys(body, "instructions", FIELDS)
    need(isinstance(body["model"], str) and _MODEL.fullmatch(body["model"]), "the model is named by the SHA-256 of its file")
    _text(body["system"], "system")
    need(isinstance(body["examples"], list) and len(body["examples"]) <= MOST, f"at most {MOST} examples")
    for x in body["examples"]:
        _keys(x, "example", ("facts", "answer"))
        _text(x["facts"], "facts")
        _text(x["answer"], "answer")
    need(len(body["system"]) + sum(len(t) for x in body["examples"] for t in x.values()) <= WHOLE, f"at most {WHOLE} characters in all")
    return "instructions " + body["model"][:12]


def check_update(body):
    """What the service signs for a channel: the pack in use, or nothing, which means the built-in one."""
    _keys(body, "update", ("schema", "channel", "serial", "issued", "expires", "instructions"))
    need(body["schema"] == 3, "unsupported update format")
    need(isinstance(body["channel"], str) and body["channel"] in records.CHANNELS, "channel has a value outside the approved list")
    need(type(body["serial"]) is int and 1 <= body["serial"] <= 10**12, "bad serial")
    instant(body["issued"]), instant(body["expires"])
    pack = body["instructions"]
    if pack is not None:
        _keys(pack, "instructions", ("id", "version", "valid_until", *FIELDS))
        records.serial(pack["id"])
        need(type(pack["version"]) is int and 1 <= pack["version"] <= 10**6, "bad version")
        records.day(pack["valid_until"])
        check({k: pack[k] for k in FIELDS})
    return body


# On the user's machine
RECENT, BAD = 10, 3  # A pack is set aside when this many of the last answers written with it did not pass the checks.


def name(pack):
    return f"{pack['id']} version {pack['version']}" if "id" in pack else "built in"


def current(live):
    """The pack to use now: one on trial, if this machine tests, then the published one, then the built-in one."""
    aside = live.get("instructions_aside", [])
    for channel in ("testers", "public"):
        held = (live.get("instructions_" + channel) or {}).get("pack")
        if held and held["model"] == model.SHA256 and name(held) not in aside and records.day(held["valid_until"]) > datetime.now(timezone.utc):
            return held
    return BUILT_IN


def install(live, body, have):
    pack = body["instructions"]
    live.set("instructions_" + body["channel"], {"serial": body["serial"], "issued": body["issued"], "have": have, "pack": pack})


def forget(live, channels=("public", "testers")):
    for channel in channels:
        live.set("instructions_" + channel, None)


def note(live, pack, passed):
    """Count how the answers under a pack do, and go back to an earlier one by ourselves if they keep failing."""
    if "id" not in pack:
        return
    seen = live.get("instructions_seen") or {}
    last = [*(seen["last"] if seen.get("pack") == name(pack) else []), bool(passed)][-RECENT:]
    live.set("instructions_seen", {"pack": name(pack), "last": last})
    if last.count(False) >= BAD:
        live.set("instructions_aside", [*live.get("instructions_aside", []), name(pack)][-20:])
