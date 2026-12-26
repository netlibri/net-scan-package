# SPDX-License-Identifier: GPL-3.0-or-later
"""Settings of one installation, checked on every load."""
import ipaddress
import json
import os
import urllib.parse
from pathlib import Path

from .policy import Invalid, _int, _keys, load, name, need

ETC = Path(os.environ.get("CND_ETC", "/etc/cnd"))
VAR = Path(os.environ.get("CND_VAR", "/var/lib/cnd"))
DROP_IN = Path("/etc/systemd/system/suricata.service.d/cnd.conf")  # Present when our setup installed the sensor
RULES = Path("/var/lib/suricata/rules/suricata.rules")
PACKAGED = Path("/usr/share/cnd/hub.json")  # The project owner can build the package with these filled in.
MODES = ("off", "receive", "contribute")
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"]
DEFAULT = {
    "schema": 1, "sensor": "sensor-1", "eve": "/var/log/suricata/eve.json", "home_networks": PRIVATE,
    "monitor": {"sensor_alerts": True, "community_database": True, "approval_checks": False,
                "behaviour_patterns": True, "weaknesses": True, "detector": True},
    "alert_level": 2, "keep_days": 14, "sharing": "receive", "trial": False, "sync_minutes": 15,
    "explanations": "auto", "lend": {"cores": 0, "memory": 0},
    "hub": {"url": "", "key": ""}, "dashboard_port": 8470, "demo": False}


def hub_url(text, demo=False):
    """HTTPS is required, except to a service on this same machine."""
    url = urllib.parse.urlsplit(text)
    need(url.scheme in ("http", "https") and url.hostname and not url.username and not url.query and not url.fragment
         and url.path in ("", "/"), "the central service address should look like https://defence.example.org")
    local = url.hostname in ("localhost", "127.0.0.1", "::1")
    need(url.scheme == "https" or local or demo, "the central service address must start with https://")
    return f"{url.scheme}://{url.netloc}"


def moved(hub):
    """The same central service under its new address, if the package says that it has moved. Its signing key must be the same."""
    try:
        ready = json.loads(PACKAGED.read_text())
        if hub["key"] and hub["key"] == ready["key"] and hub["url"] in [hub_url(old) for old in ready["formerly"]]:
            return hub | {"url": hub_url(ready["url"])}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):  # No package made for one service, or one that never moved.
        pass
    return hub


def web_page(text, what="privacy notice"):
    url = urllib.parse.urlsplit(text)
    need(url.scheme == "https" and url.hostname and not url.username and text.isprintable() and " " not in text,
         f"the {what} address should be a full one that starts with https://")
    return text


def privacy_notice(cfg):
    """Address of the privacy notice that came with the package, if it is about the service in use."""
    try:
        ready = json.loads(PACKAGED.read_text())
        return web_page(ready["privacy"]) if hub_url(ready["url"]) == cfg["hub"]["url"] else ""
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return ""


def check_lend(obj):
    """Processor cores and GB of memory. Work needs both."""
    _keys(obj, "lend", ("cores", "memory"))
    _int(obj["cores"], "cores to lend", 0, 256)
    _int(obj["memory"], "memory to lend", 0, 1024)
    need((obj["cores"] == 0) == (obj["memory"] == 0), "lend at least one core and 1 GB of memory, or nothing")
    return obj


def check(obj):
    if isinstance(obj, dict) and isinstance(obj.get("monitor"), dict):  # Written by 0.2, before these switches existed.
        obj.setdefault("trial", False)
        for key in ("behaviour_patterns", "weaknesses", "detector"):
            obj["monitor"].setdefault(key, True)
    if isinstance(obj, dict):  # Added in 0.5.
        obj.setdefault("explanations", "auto")
        obj.setdefault("lend", {"cores": 0, "memory": 0})  # Added in 0.9.
    _keys(obj, "settings", DEFAULT)
    need(obj["schema"] == 1, "unsupported settings version")
    name(obj["sensor"], "sensor")
    need(isinstance(obj["eve"], str) and obj["eve"].startswith("/"), "the log location must be a full path")
    need(isinstance(obj["home_networks"], list) and obj["home_networks"], "list at least one home network")
    try:
        obj["home_networks"] = [str(ipaddress.ip_network(n.strip(), strict=False)) for n in obj["home_networks"]]
    except (ValueError, AttributeError) as err:
        raise Invalid(f"home network: {err}") from None
    _keys(obj["monitor"], "monitor", DEFAULT["monitor"])
    need(all(type(v) is bool for v in obj["monitor"].values()) and type(obj["demo"]) is type(obj["trial"]) is bool, "switches are on or off")
    check_lend(obj["lend"])
    _int(obj["alert_level"], "alert_level", 1, 3)
    _int(obj["keep_days"], "keep_days", 1, 365)
    _int(obj["sync_minutes"], "sync_minutes", 5, 1440)
    _int(obj["dashboard_port"], "dashboard_port", 1024, 65535)
    need(obj["explanations"] in ("off", "ask", "auto"), "explanations must be off, ask or auto")
    need(obj["sharing"] in MODES, f"sharing must be one of {MODES}")
    _keys(obj["hub"], "hub", ("url", "key"))
    if obj["hub"]["url"]:
        obj["hub"]["url"] = hub_url(obj["hub"]["url"], obj["demo"])
        obj["hub"] = moved(obj["hub"])
    return obj


def path():
    return ETC / "config.json"


def read():
    return check(load(path()))


def write(obj):
    save(path(), json.dumps(check(obj), indent=2) + "\n", 0o660)


def save(where, text, mode):
    """Replace a file in one step, keeping its owner, so a crash cannot leave half of it."""
    where = Path(where)
    tmp = where.with_name("." + where.name + ".new")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w") as f:
        os.fchmod(f.fileno(), mode)
        if os.geteuid() == 0:
            owner = where.stat() if where.exists() else where.parent.stat()
            os.fchown(f.fileno(), owner.st_uid, owner.st_gid)
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, where)
