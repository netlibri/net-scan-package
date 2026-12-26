# SPDX-License-Identifier: GPL-3.0-or-later
"""Watch network logs, flag suspicious activity and check it against approvals."""
import argparse
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import engine, exchange, policy
from .explain import MODEL, explain
from .store import LABELS, Store

HERE = Path(__file__).resolve().parent
WORDS = {"authorised": "EXPECTED", "review_required": "REVIEW", "insufficient_evidence": "NOT ENOUGH EVIDENCE"}


def _definitions(paths):
    files = []
    for p in map(Path, paths):
        files += sorted(p.glob("*.json")) if p.is_dir() else [p]
    return [policy.parse_check(policy.load(f)) for f in files]


def show(report, explanations):
    i, c = report["input"], report["coverage"]
    print(f"Read {i['alerts_read']} alerts ({i['new_records']} new, {i['duplicate_records']} already known, "
          f"{i['skipped_records']} lines skipped).")
    for f in i["files"]:
        for s in f["skipped"][:5]:
            print(f"  skipped {f['file']}:{s['line']} {s['reason']}")
        if f["incomplete_last_line"]:
            print(f"  {f['file']} ends in an unfinished line. It will be read next time.")
    for f in report["findings"]:
        print(f"\n[{WORDS[f['status']]}] {f['title']} | finding {f['id']}")
        print(f"  {f['source']} on sensor {f['sensor']}, {f['window']['start'][:16]} to {f['window']['end'][11:16]} UTC, "
              f"{f['events']} events, {len(f['destinations'])} destinations")
        for x in f["exceptions"]:
            e = x["evidence"][0]
            label = f" | operator label: {x['label']}" if x["label"] else ""
            print(f"  ! {x['destination']} port {x['port']} | {', '.join(x['reasons'])} | exception {x['id']}{label}")
            print(f"    evidence {e['file']}:{e['line']} at {e['time']} sha256 {e['sha256'][:16]}"
                  + (f" and {len(x['evidence']) - 1} more" if len(x["evidence"]) > 1 else ""))
        for n in f["notes"]:
            print(f"  note: {n.replace('_', ' ')}")
        why = explanations[f["id"]]
        print(f"  {why['facts']}")
        if why["model_draft"]:
            print(f"  Unverified draft from the local model: {why['model_draft']['summary']} "
                  f"{why['model_draft']['next_step']}")
        elif why["model_status"] != "off":
            print(f"  Local model {why['model_status']}")
    print(f"\nNew notifications: {len(report['notifications'])}. Corrections: {len(report['corrections'])}.")
    for k in report["checks"]:
        if k["applied"] != "active" or k["not_assessed"]:
            print(f"Check {k['check']} is {k['applied']}. Events left unassessed by its limit: {k['not_assessed']}.")
    if c["alerts_no_check_covers"]:
        print(f"No check covers these signature ids: {c['alerts_no_check_covers']}")
    if c["future_dated_alerts"]:
        print(f"{c['future_dated_alerts']} alerts are dated in the future. Check the sensor clock.")
    if c["capture_drops_reported"]:
        print(f"The sensor reported {c['capture_drops_reported']} dropped packets.")
    if c["history"] != "period_not_specified":
        print(f"History: {c['history']}. {c['history_detail']}")
    print(c["caution"])


def _check(a):
    # Validate everything before the state file is created or touched.
    site = policy.parse_site(policy.load(a.site))
    approvals = policy.parse_approvals(policy.load(a.approvals)) if a.approvals else None
    checks = _definitions(a.checks or [HERE / "builtin"])
    community = _definitions(a.community or [])
    since, until = (policy.instant(t) if t else None for t in (a.since, a.until))
    for f in a.eve:
        if not Path(f).is_file():
            raise FileNotFoundError(f"log file not found: {f}")
    with Store(a.state) as store:
        report = engine.run(store, a.eve, a.sensor, site, approvals, checks, community, since=since, until=until)
    why = {f["id"]: explain(f, a.explain, model=a.model) if a.explain else explain(f) for f in report["findings"]}
    if a.json:
        print(json.dumps(dict(report, explanations=why), indent=2))
    else:
        show(report, why)


def _existing(path):
    if not Path(path).is_file():
        raise FileNotFoundError(f"state file not found: {path}")
    return Store(path)


def _label(a):
    with _existing(a.state) as store:
        store.label(a.exception, a.label, a.note, datetime.now(timezone.utc))
    print("Label saved on this machine only.")


def _history(a):
    with _existing(a.state) as store:
        for r in store.history():
            print(f"{r['assessed_at'][:19]} {r['check_id']} r{r['check_revision']} revision {r['revision']} "
                  f"{r['status']:21} {r['dest_ip'] or 'record removed'} {','.join(json.loads(r['reasons']))}")
        for r in store.db.execute("SELECT * FROM journal ORDER BY id"):
            print(f"{r['at'][:19]} {r['kind']} {r['detail']}")


def _prune(a):
    with _existing(a.state) as store:
        print(store.prune(policy.instant(a.before), datetime.now(timezone.utc)), "retained records removed.")


def _preview(a):
    """Print the exact outbound report. There is no command that sends it."""
    doc = policy.load(a.report)
    for f in doc["findings"]:
        for x in f["exceptions"]:
            if x["id"].startswith(a.exception):
                origin = next(c["origin"] for c in doc["checks"] if c["check"] == f["check"])
                print(json.dumps(exchange.report(f, x, origin, a.impact), indent=2))
                return
    raise policy.Invalid("no exception in that report has this id")


def _demo(a):
    ex = next(p for p in (HERE.parent / "examples", Path("/usr/share/cnd/examples")) if p.is_dir())
    with tempfile.TemporaryDirectory() as tmp:
        args = ["check", "--eve", str(ex / "suricata-7.0.3-inventory.eve.json"), "--sensor", "gw-1",
                "--site", str(ex / "site.json"), "--approvals", str(ex / "approvals.json"),
                "--state", str(Path(tmp) / "state.db")]
        for title in ("First run", "Second run on the same input and state"):
            print(f"===== {title} =====")
            main(args + (["--explain", "--model", a.model] if a.explain else []))
            print()


def _setup(a):
    from . import setup
    setup.run(a)


def _service(a):
    """Dashboard and monitor in one process, as started by systemd."""
    from . import analyst, config, dashboard, live
    server = dashboard.serve(config.read()["dashboard_port"])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Thread(target=analyst.work, args=(threading.Event(),), daemon=True).start()
    live.monitor()


def _qwen(a):
    """Give the explanations their model, or stop and remove it."""
    from . import model, setup
    policy.need(os.geteuid() == 0, "run this with sudo")
    if a.remove:
        setup.command("systemctl", "disable", "--now", "cnd-model", "cnd-qwen")
        model.remove()
        model.declined(True)
        print("The model is removed. The standard explanations stay.")
        return
    problem = model.why_not()
    policy.need(not problem, problem)
    if a.model:
        model.add(a.model)
    model.declined(False)
    setup.start_model()
    print(f"{model.NAME} is ready. It explains flagged items in the dashboard, and sends nothing anywhere." if a.model else
          f"{model.NAME} is being downloaded in the background. Settings in the dashboard shows how far it is.")


def _fetch_model(a):
    from . import model
    model.fetch()


def _status(a):
    from . import analyst, config, live, model
    cfg = config.read()
    if not (config.VAR / "live.db").exists():
        print("The monitoring service has not started yet. See: systemctl status cnd-monitor")
        return
    with live.Live() as db:
        done, update = db.get("sync") or {}, db.get("update") or {}
        held = db.db.execute("SELECT COUNT(*) FROM records WHERE channel='public'").fetchone()[0]
        print(f"Log lines read   {db.get('lines', 0)} ({db.get('unreadable', 0)} unreadable)")
        print(f"Newest record    {db.get('last_event') or 'none yet'}")
        flags = db.flags()
        loud = sum(f["loud"] for f in flags)
        print(f"Need a look      {loud}, and {len(flags) - loud} less certain")
        print(f"Routine scans    {sum(r['records'] for r in db.scans())} from outside, listed separately")
        print(f"Community        {cfg['sharing']}, update {update.get('serial', 'none')}, {held} records"
              + (f", last problem: {done['problem']}" if done.get("problem") else ""))
        if cfg["sharing"] == "contribute":
            print(f"Contributing     {db.get('standing', 'waiting for approval')}")
        written = db.db.execute("SELECT COUNT(*) FROM explanations WHERE state='ready'").fetchone()[0]
        print(f"Explanations     {cfg['explanations']}, " + (f"Qwen is running, {written} written" if analyst.installed() else model.progress() or "Qwen is not installed"))
        gap = db.get("gap")
        recent = gap and live.now() - policy.instant(gap["at"]) < timedelta(days=1)
        for text in filter(None, (db.get("log_error"), recent and gap["text"])):
            print("Problem          " + text)
    _access(a)


def _update(a):
    """Fetch updates now. The running service does it, so that there is one writer."""
    from . import config, live
    cfg = config.read()
    policy.need(cfg["sharing"] != "off" and cfg["hub"]["url"], "there is no central service in the settings")
    with live.Live() as db:
        before, had, beat = db.get("sync"), (db.get("update") or {}).get("serial"), db.get("beat")
        policy.need(beat and live.now() - policy.instant(beat) < timedelta(minutes=2), "the monitoring service is not running. See: systemctl status cnd-monitor")
        db.set("sync_now", True)
    for _ in range(60):
        time.sleep(1)
        with live.Live() as db:
            done, update = db.get("sync"), db.get("update") or {}
        if done and done != before:
            policy.need(not done["problem"], str(done["problem"]))
            print(f"Update {update.get('serial', 'none')} is installed" + (", as before." if update.get("serial") == had else "."))
            return
    raise policy.Invalid("no answer within a minute. The service goes on trying")


def _share(a):
    from . import config, share
    print(share.run(config.read()))


def _access(a):
    from . import config
    port = config.read()["dashboard_port"]
    print(f"Dashboard        http://127.0.0.1:{port}")
    print(f"Access code      {(config.VAR / 'access-code').read_text().strip()}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="cnd", description=__doc__)
    s = p.add_subparsers(dest="command", required=True)
    c = s.add_parser("setup", help="set up live monitoring (run with sudo)")
    c.add_argument("--ask", action="store_true", help="ask about each choice instead of using safe defaults")
    c.add_argument("--yes", action="store_true", help="never ask anything, also not whether to trust a new central service")
    c.add_argument("--no-qwen", action="store_true", help="do not download the AI model, about 2.6 GB")
    c.add_argument("--lend", metavar="CORES,GB", help="processor cores and memory to lend for shared tests, such as 1,2, or 0,0 for nothing")
    c.add_argument("--eve", help="use this existing Suricata log")
    c.add_argument("--interface", help="network interface to watch with a new Suricata sensor")
    c.add_argument("--hub", help="address of the central service")
    c.add_argument("--hub-key", help="signing key of the central service")
    c.add_argument("--sharing", choices=("off", "receive", "contribute"))
    c.add_argument("--name", help="your name or organisation, when contributing (optional)")
    c.add_argument("--contact", help="your email, when contributing")
    c.add_argument("--demo", action="store_true", help=argparse.SUPPRESS)
    c.set_defaults(run=_setup)
    s.add_parser("status", help="show whether monitoring works, and how to open the dashboard").set_defaults(run=_status)
    s.add_parser("service", help="run the monitor and dashboard (started by systemd)").set_defaults(run=_service)
    s.add_parser("update", help="fetch updates from the central service now").set_defaults(run=_update)
    s.add_parser("share", help="do shared work with the capacity you lend (started by systemd)").set_defaults(run=_share)
    c = s.add_parser("qwen", help="add or remove the AI model that explains flagged items (run with sudo)")
    one = c.add_mutually_exclusive_group(required=True)
    one.add_argument("--download", action="store_true", help="download the model in the background")
    one.add_argument("--model", metavar="FILE", help="use a model file that you already have")
    one.add_argument("--remove", action="store_true", help="stop it and delete the model")
    c.set_defaults(run=_qwen)
    s.add_parser("fetch-model", help="download the model now (started by systemd)").set_defaults(run=_fetch_model)
    c = s.add_parser("check", help="review EVE files against approvals")
    c.add_argument("--eve", action="append", default=[], metavar="FILE", help="repeat for rotated files")
    c.add_argument("--sensor", required=True)
    c.add_argument("--site", required=True)
    c.add_argument("--approvals", help="leave out if the records are unavailable")
    c.add_argument("--checks", action="append", metavar="PATH", help="replaces the built-in checks")
    c.add_argument("--community", action="append", metavar="PATH", help="reviewed community definitions")
    c.add_argument("--state", required=True)
    c.add_argument("--since")
    c.add_argument("--until")
    c.add_argument("--json", action="store_true")
    c.add_argument("--explain", action="store_true", help="ask a local Ollama model for an extra draft")
    c.add_argument("--model", default=MODEL)
    c.set_defaults(run=_check)
    c = s.add_parser("label", help="record an operator decision about one exception")
    c.add_argument("--state", required=True)
    c.add_argument("--exception", required=True)
    c.add_argument("--label", required=True, choices=LABELS)
    c.add_argument("--note", default="")
    c.set_defaults(run=_label)
    c = s.add_parser("history", help="show assessments, corrections and the audit journal")
    c.add_argument("--state", required=True)
    c.set_defaults(run=_history)
    c = s.add_parser("prune", help="remove retained records older than a time")
    c.add_argument("--state", required=True)
    c.add_argument("--before", required=True)
    c.set_defaults(run=_prune)
    c = s.add_parser("preview", help="print what a community report would contain, without sending it")
    c.add_argument("--report", required=True, help="output of check --json")
    c.add_argument("--exception", required=True)
    c.add_argument("--impact", default="unknown", choices=exchange.CHOICES["impact"])
    c.set_defaults(run=_preview)
    c = s.add_parser("demo", help="offline demonstration")
    c.add_argument("--explain", action="store_true", help="also ask a local Ollama model")
    c.add_argument("--model", default=MODEL)
    c.set_defaults(run=_demo)
    a = p.parse_args(argv)
    try:
        a.run(a)
    except (ValueError, OSError, sqlite3.Error) as err:
        p.exit(2, f"cnd: {err}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
