# SPDX-License-Identifier: GPL-3.0-or-later
"""Guided setup. Explains each step, changes only what it names, and can be run again."""
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

from . import config, hubclient, model, share
from .config import DROP_IN, PACKAGED
from .policy import Invalid, need



class Ask:
    def __init__(self, silent):
        self.silent = silent

    def text(self, question, default="", optional=False):
        if self.silent:
            return default
        try:
            return self.read(question, default)
        except EOFError:
            if optional:
                return default
            raise Invalid(f"an answer is needed here: {question.strip()}") from None

    @staticmethod
    def read(question, default):
        return input(f"{question}{f' [{default}]' if default else ''}: ").strip() or default

    def yes(self, question, default=True):
        while True:
            answer = self.text(f"{question} (yes/no)", "yes" if default else "no").lower()
            if answer in ("yes", "y", "no", "n"):
                return answer[0] == "y"

    def choose(self, question, choices, default):
        if self.silent:
            return default
        print(question)
        for i, (_, words) in enumerate(choices, 1):
            print(f"  {i}. {words}")
        values = [v for v, _ in choices]
        while True:
            answer = self.text("Number", str(values.index(default) + 1))
            if answer.isdigit() and 1 <= int(answer) <= len(values):
                return values[int(answer) - 1]


def interfaces():
    """Interface names, the one with the default route first."""
    names = sorted(n for n in os.listdir("/sys/class/net") if n != "lo")
    try:
        routes = [line.split() for line in Path("/proc/net/route").read_text().splitlines()[1:]]
        main = [r[0] for r in routes if r[1] == "00000000"]
    except (OSError, IndexError):
        main = []
    return [n for n in main if n in names][:1] + [n for n in names if n not in main[:1]]


def own_networks():
    """Private ranges plus this machine's own addresses, so a rented server knows which side it is."""
    nets = list(config.PRIVATE)
    try:
        out = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=10, check=True).stdout
        for link in json.loads(out):
            for a in link.get("addr_info", []):
                ip = ipaddress.ip_address(a["local"])
                if ip.is_global:
                    nets.append(str(ipaddress.ip_network(ip)))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        pass
    return nets


def command(*args):
    """Run one step. Its own output is only shown if it fails."""
    print("  running: " + " ".join(args))
    done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                          env=os.environ | {"DEBIAN_FRONTEND": "noninteractive"})
    if done.returncode:
        print(done.stdout[-3000:])
        raise Invalid(f"{args[0]} did not finish. Fix the problem above and run the setup again")


def running_systemd():
    return Path("/run/systemd/system").is_dir()


def install_sensor(interface, networks):
    need(interface in interfaces() and re.fullmatch(r"[A-Za-z0-9_.@-]{1,15}", interface), f"no interface {interface}")
    if not shutil.which("suricata"):
        print("  This takes about a minute.")
        command("apt-get", "update", "-q")
        command("apt-get", "install", "-y", "-q", "suricata", "suricata-update")
    DROP_IN.parent.mkdir(parents=True, exist_ok=True)
    v4 = ",".join(networks)
    DROP_IN.write_text("# Written by cnd setup. Delete this file to return Suricata to its own settings.\n[Service]\nExecStart=\n"
                       f"ExecStart=/usr/bin/suricata -D --af-packet={interface} -c /etc/suricata/suricata.yaml "
                       f"--pidfile /run/suricata.pid --set vars.address-groups.HOME_NET=[{v4}]\n")
    if shutil.which("suricata-update") and subprocess.run(["suricata-update", "-q"], capture_output=True).returncode:
        print("  The public attack signatures could not be downloaded, so there will be no sensor alerts yet.\n"
              "  Traffic and the community database still work. The download is tried again every day.")
    if running_systemd():
        command("systemctl", "daemon-reload")
        command("systemctl", "enable", "suricata")
        command("systemctl", "restart", "suricata")
        command("systemctl", "enable", "--now", "cnd-rules.timer")


def start_model():
    if running_systemd():
        command("systemctl", "enable", "cnd-qwen", "cnd-model")
        command("systemctl", "restart", "--no-block", "cnd-qwen" if model.file().exists() else "cnd-model")


def offer_model(a):
    """Bring in the AI model in the background, unless the machine is too small or the user has said no."""
    if a.no_qwen:
        model.declined(True)
    problem = "you chose to leave it out" if model.declined() else model.why_not()
    print("\nExplanations")
    if problem:
        print(f"  Every flagged item is explained in plain words. The AI model Qwen is not added: {problem}.")
        return
    if not model.file().exists():
        print(f"  The AI model {model.NAME} is downloaded in the background, {model.SIZE / 1e9:.1f} GB. It adds its own explanations, runs on this\n"
              "  machine and sends nothing. To stop and remove it: sudo cnd qwen --remove")
    start_model()


def lending(a, cfg, new):
    """The one question of a first setup. Enter is enough, and without a terminal nothing is lent."""
    if a.lend:
        cores, _, memory = a.lend.partition(",")
        need(cores.isdigit() and memory.isdigit(), "write the cores and the GB of memory to lend like this: --lend 1,2")
        return config.check_lend({"cores": int(cores), "memory": int(memory)})
    offers = share.offers()
    if a.yes or not (new or a.ask) or not offers or cfg["sharing"] == "off" or not (a.ask or sys.stdin.isatty()):
        return cfg["lend"]
    print("\nLending capacity\n  Your machine can help to test new patterns for everyone. The work has the lowest priority and uses public recordings,\n"
          "  never your traffic. It counts towards your rank, and starts once you are an approved contributor.")
    choices = [({"cores": 0, "memory": 0}, "Lend nothing"), *((o, f"Lend up to {o['cores']} processor {'core' if o['cores'] == 1 else 'cores'} and {o['memory']} GB of memory")
                                                               for o in offers)]
    if cfg["lend"] not in [c for c, _ in choices]:
        choices.append((cfg["lend"], f"Keep {cfg['lend']['cores']} cores and {cfg['lend']['memory']} GB"))
    return Ask(False).choose("  How much may it use? Settings can change this at any time.", choices, cfg["lend"])


def run(a):
    sys.stdout.reconfigure(line_buffering=True)  # Keep our text in order with the output of apt and systemctl.
    need(os.geteuid() == 0, "run the setup with sudo")
    need(config.ETC.is_dir() and config.VAR.is_dir(), "install the cnd package first")
    ask, must = Ask(not a.ask), Ask(a.yes)  # Without --ask only what has no safe answer is asked.
    try:
        cfg = config.read()
    except (OSError, ValueError):
        cfg = json.loads(json.dumps(config.DEFAULT))
        cfg["home_networks"] = own_networks()
    new = not config.path().exists()
    ready = PACKAGED.exists() and not cfg["hub"]["url"]  # Keep a service that was chosen earlier.
    if ready:
        packaged = json.loads(PACKAGED.read_text())
        cfg["hub"] = {"url": packaged["url"], "key": packaged["key"]}
    cfg["demo"] = bool(a.demo or cfg["demo"])

    if a.ask:
        print("\nStep 1 of 3. Where the traffic comes from")
    sensor = None
    if a.eve:
        cfg["eve"] = a.eve
    elif a.interface:
        sensor = a.interface
    elif Path(cfg["eve"]).exists() and not DROP_IN.exists():
        print(f"  Found an existing Suricata log at {cfg['eve']}. It will only be read.")
    else:
        chosen = re.search(r"--af-packet=(\S+)", DROP_IN.read_text()) if DROP_IN.exists() else None
        need(a.ask or a.yes or chosen or not shutil.which("suricata"), f"Suricata is already installed here, but its log is not at {cfg['eve']}, and NetLibri does "
             "not change it without asking. Run: sudo cnd setup --eve FULL_PATH_OF_EVE_JSON, or: sudo cnd setup --ask")
        print("  Suricata, a free network sensor, will watch one interface of this machine. It only listens.\n"
              "  It sees traffic that passes this machine, not the rest of your network.")
        names = interfaces()
        need(names, "no network interface was found")
        first = chosen[1] if chosen and chosen[1] in names else names[0]  # Keep an earlier choice.
        if ask.yes("  Install and start it here?"):
            sensor = ask.choose("  Which interface?", [(n, n) for n in names], first) if len(names) > 1 else first
        else:
            cfg["eve"] = ask.text("  Full path of an existing Suricata eve.json", cfg["eve"])

    if a.ask:
        print("\nStep 2 of 3. What to flag")
    cfg["monitor"]["sensor_alerts"] = ask.yes("  Known attack signatures seen by the sensor?", cfg["monitor"]["sensor_alerts"])
    cfg["monitor"]["community_database"] = ask.yes("  Contact with addresses and domains in the community database?",
                                                   cfg["monitor"]["community_database"])

    if a.ask:
        print("\nStep 3 of 3. The community database")
    modes = [("receive", "Receive updates only. Nothing about your network is sent"),
             ("contribute", "Receive updates and contribute. You check every report before it is sent"),
             ("off", "Off. No connection to the central service")]
    cfg["sharing"] = a.sharing or ask.choose("  Choose one", modes, cfg["sharing"])
    if cfg["sharing"] != "off":
        old = dict(cfg["hub"])
        cfg["hub"]["url"] = a.hub or (cfg["hub"]["url"] if ready else
                                      ask.text("  Address of the central service (leave empty to add it later)", cfg["hub"]["url"]))
        if a.hub_key:
            cfg["hub"]["key"] = a.hub_key
        cfg["hub"] = config.moved(cfg["hub"])
        if cfg["hub"]["url"] and (not cfg["hub"]["key"] or (cfg["hub"]["url"] != old["url"] and not a.hub_key)):
            cfg["hub"]["key"] = str(hubclient.call(cfg, "GET", "/api/key")["key"])
            print(f"  Signing key of this service: {cfg['hub']['key']}\n  Compare it with the one its administrator gave you.")
            need(must.yes("  Trust this key?"), "setup stopped, and nothing was saved")
        if cfg["hub"] != old:
            hubclient.forget()
    cfg["lend"] = lending(a, cfg, new)
    config.check(cfg)

    if sensor:
        print(f"\nInstalling the sensor on {sensor}")
        cfg["eve"] = "/var/log/suricata/eve.json"
        install_sensor(sensor, cfg["home_networks"])
    config.write(cfg)
    if not a.ask:
        where = cfg["hub"]["url"] or "a central service, once you enter its address in Settings"
        print("\nCommunity database\n  " + {"off": "Off. There is no connection to the central service.",
              "receive": f"Receives updates from {where}. Nothing about your network is sent.\n"
                         "  This installation registers itself there with a random ID, its version and what it lends. No name or email.",
              "contribute": f"Receives updates from {where}. You check every report before it is sent."}[cfg["sharing"]])
    code = config.VAR / "access-code"
    if not code.exists():
        config.save(code, secrets.token_hex(8) + "\n", 0o600)
    if cfg["sharing"] == "contribute" and cfg["hub"]["url"] and not hubclient.credential():
        print("\nThe administrator approves contributors. They will see what you enter here.\n"
              "Other approved contributors may see an address or domain that you report, but not that it came from you.")
        if notice := config.privacy_notice(cfg):
            print(f"  How your details are used: {notice}")
        try:
            contact = a.contact or must.text("  Your email")
            who = a.name or must.text("  Your name or organisation (optional)", optional=True)
            hubclient.register(cfg, who, contact, must.text("  Why you want to contribute (optional)", optional=True))
            print("  Request sent. You receive updates meanwhile, and can send reports once approved.")
        except (Invalid, OSError) as err:
            print(f"  Request not sent: {err}. You can ask again from the dashboard, under Settings.")
    if running_systemd():
        command("systemctl", "enable", "cnd-monitor")
        command("systemctl", "restart", "cnd-monitor")
        command("systemctl", "enable", "--now", "cnd-share.timer")
    offer_model(a)
    print(f"""
Ready. Open http://127.0.0.1:{cfg['dashboard_port']} on this machine.
Access code: {code.read_text().strip()}
From another computer, first run: ssh -L {cfg['dashboard_port']}:127.0.0.1:{cfg['dashboard_port']} YOU@THIS-MACHINE
Check that it works at any time with: sudo cnd status
Change what it does in Settings, or answer each question with: sudo cnd setup --ask""")
