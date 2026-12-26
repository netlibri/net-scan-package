# SPDX-License-Identifier: GPL-3.0-or-later
"""Everything that talks to the central service. Only calls out, nothing in."""
import hashlib
import json
import os
import secrets
import urllib.error
import urllib.request

from . import VERSION, community, config, guidance, records
from .policy import Invalid, need

LIMIT = 16 << 20


class Unreachable(OSError):
    """The central service could not be reached."""


class Refused(Invalid):
    """The central service answered, but not with what we asked for."""

    def __init__(self, text, status):
        super().__init__(text)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def call(cfg, method, path, body=None, credential=None):
    need(cfg["hub"]["url"], "no central service is set")
    request = urllib.request.Request(config.hub_url(cfg["hub"]["url"], cfg["demo"]) + path, method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", "User-Agent": "cnd"})
    if credential:
        request.add_header("Authorization", "Bearer " + credential)
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=20) as reply:
            data = reply.read(LIMIT + 1)
        need(len(data) <= LIMIT, "the answer is too large")
        return json.loads(data)
    except urllib.error.HTTPError as err:
        try:
            text = str(json.loads(err.read(4096))["error"])[:200]
        except (ValueError, KeyError, TypeError):
            text = f"HTTP {err.code}"
        raise Refused(f"central service: {text}", err.code) from None
    except (OSError, ValueError) as err:
        if isinstance(err, Invalid):
            raise
        raise Unreachable(f"central service not reachable: {getattr(err, 'reason', err)}") from None


def credential():
    try:
        return (config.VAR / "credential").read_text().strip()
    except FileNotFoundError:
        return None


def register(cfg, name, contact, reason):
    """Ask to contribute. The secret is made here and only its hash is kept centrally."""
    need(credential() is None, "this installation has already asked to contribute")
    token = secrets.token_urlsafe(32)
    answer = call(cfg, "POST", "/api/register", {"name": name, "contact": contact, "reason": reason, "token": token})
    need(isinstance(answer, dict) and isinstance(answer.get("id"), str), "unexpected answer")
    config.save(config.VAR / "credential", f"{answer['id']}.{token}\n", 0o600)
    leave(cfg)


def member():
    """The anonymous ID of this installation with its secret, for as long as it only receives updates."""
    try:
        return (config.VAR / "member").read_text().strip()
    except FileNotFoundError:
        return None


def hello(cfg):
    """Register this installation, or say that it is still there. Contributors use the account they already have."""
    body = {"version": VERSION, "lend": cfg["lend"]}
    known = credential() or member()
    if known:
        try:
            return call(cfg, "POST", "/api/v2/hello", body, known)["id"]
        except Refused as err:
            if err.status != 401 or credential():
                raise
            (config.VAR / "member").unlink()  # Forgotten there after a long silence, so register again.
    token = secrets.token_urlsafe(32)
    answer = call(cfg, "POST", "/api/v2/hello", body | {"token": token})
    need(isinstance(answer, dict) and isinstance(answer.get("id"), str) and answer["id"].isalnum(), "unexpected answer")
    config.save(config.VAR / "member", f"{answer['id']}.{token}\n", 0o600)
    return answer["id"]


def leave(cfg):
    """Delete the anonymous registration, so that nobody can connect it with the contributor."""
    known = member()
    if known:
        try:
            call(cfg, "POST", "/api/v2/leave", {}, known)
        except (OSError, Invalid):  # It is deleted there anyway once it has been silent for long.
            pass
        (config.VAR / "member").unlink()


PATHS = {("records", "public"): "/api/v2/updates", ("records", "testers"): "/api/v2/trial",
         ("instructions", "public"): "/api/v2/instructions", ("instructions", "testers"): "/api/v2/trial-instructions",
         ("detector", "public"): "/api/v2/detector", ("detector", "testers"): "/api/v2/trial-detector"}


def updates(cfg, now, last, channel="public", what="records"):
    """Return (update, its fingerprint), or (None, fingerprint) when we already hold the current one."""
    need(cfg["hub"]["key"], "the signing key of the central service is not set")
    path = PATHS[what, channel]
    have = last.get("have", "")
    answer = call(cfg, "GET", path + (f"?have={have}" if have else ""), credential=credential())
    if have and answer == {"same": True}:
        return None, have
    body = community.verify(answer, cfg["hub"]["key"], now, last.get("serial", 0), last.get("issued", ""), cfg["demo"], channel, what)
    return body, hashlib.sha256(answer["signature"].encode()).hexdigest()


def status(cfg):
    return call(cfg, "GET", "/api/me", credential=credential()) if credential() else None


def submit(cfg, doc):
    need(cfg["sharing"] == "contribute", "contributing is switched off in the settings")
    need(credential(), "ask to contribute first")
    doc = community.check_submission(doc, cfg["demo"])
    try:  # Members may help to judge reports that arrive here. The older address below keeps them for the staff alone.
        return call(cfg, "POST", "/api/v2/submissions", doc, credential())["id"]
    except Refused as err:
        if err.status != 404:
            raise
    return call(cfg, "POST", "/api/submissions", doc, credential())["id"]


def behaviour(cfg, report, seen):
    """How the program behind a report behaved. False if this central service does not collect that."""
    need(cfg["sharing"] == "contribute" and credential(), "ask to contribute first, under Settings")
    try:
        call(cfg, "POST", "/api/v2/behaviour", guidance.check_seen({"schema": 1, "report": report, **seen}), credential())
        return True
    except Refused as err:
        if err.status != 404:
            raise
        return False


def cases(cfg):
    """Reports of others that wait for a judgement."""
    return community.check_cases(call(cfg, "GET", "/api/v2/cases", credential=credential()), cfg["demo"])


def review(cfg, record, say):
    need(say in community.VERDICTS, "choose an answer from the list")
    return call(cfg, "POST", "/api/v2/reviews", {"record": record, "say": say}, credential())["id"]


def board(cfg, name=None):
    """Our entry on the public board of contributors. With a name, ask to be listed under it. With an empty one, leave the board."""
    got = call(cfg, *(("GET", "/api/v2/board") if name is None else ("POST", "/api/v2/board", {"name": name})), credential=credential())
    need(isinstance(got, dict) and all(isinstance(got.get(k), str) for k in ("name", "wanted")), "unexpected answer")
    return got


def work(cfg):
    return call(cfg, "GET", "/api/v2/work", credential=credential())


def done(cfg, answers):
    return call(cfg, "POST", "/api/v2/work", answers, credential())["points"]


def feedback(cfg, doc):
    need(cfg["sharing"] == "contribute" and credential(), "ask to contribute first, under Settings")
    return call(cfg, "POST", "/api/v2/feedback", records.check_feedback(doc), credential())["id"]


def forget():
    for name in ("credential", "member"):
        if os.path.exists(config.VAR / name):
            os.unlink(config.VAR / name)
