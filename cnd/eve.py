# SPDX-License-Identifier: GPL-3.0-or-later
"""Read Suricata EVE JSON Lines. Source files are opened read-only and never changed."""
import hashlib
import ipaddress
import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

MAX_LINE = 1 << 20


def instant(text):
    """Parse a timestamp and convert it to UTC. A missing offset is an error, not a guess."""
    if not isinstance(text, str):
        raise ValueError("timestamp missing")
    try:
        value = datetime.fromisoformat(text)
        if value.utcoffset() is None:
            raise ValueError("timestamp has no UTC offset")
        return value.astimezone(timezone.utc)
    except OverflowError:
        raise ValueError("timestamp out of range") from None


def stamp(value):
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


@dataclass(frozen=True)
class Event:
    occurrence: str
    sensor: str
    ts: str
    flow_id: int | None
    src_ip: str
    src_port: int | None
    dest_ip: str
    dest_port: int | None
    proto: str
    sid: int
    signature: str
    file: str
    line: int
    offset: int
    sha256: str
    raw: str


@dataclass
class Reading:
    file: str
    events: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    other_types: Counter = field(default_factory=Counter)
    lines: int = 0
    incomplete_last_line: bool = False
    capture_drops: int | None = None


def _port(row, key):
    value = row.get(key)
    if value is not None and (type(value) is not int or not 0 <= value <= 65535):
        raise ValueError(f"{key} is not a port number")
    return value


def _constant(name):
    raise ValueError(f"{name} is not valid JSON")


def _identity(sensor, row, ts):
    """Hash of the whole record, with equivalent UTC offsets and key order normalised."""
    same = dict(row, timestamp=ts)
    flow = same.get("flow")
    if isinstance(flow, dict) and "start" in flow:
        try:
            same["flow"] = dict(flow, start=stamp(instant(flow["start"])))
        except ValueError:
            pass
    body = json.dumps([sensor, same], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def _event(row, sensor, file, line, offset, data, text):
    ts = stamp(instant(row.get("timestamp")))
    alert = row.get("alert")
    if not isinstance(alert, dict) or type(alert.get("signature_id")) is not int:
        raise ValueError("alert has no signature_id")
    if alert["signature_id"].bit_length() > 63:
        raise ValueError("signature_id out of range")
    ips = []
    for key in ("src_ip", "dest_ip"):
        if not isinstance(row.get(key), str):
            raise ValueError(f"{key} missing")
        ips.append(str(ipaddress.ip_address(row[key])))
    if not isinstance(row.get("proto"), str):
        raise ValueError("proto missing")
    flow_id = row.get("flow_id")
    if flow_id is not None and (type(flow_id) is not int or flow_id.bit_length() > 63):
        raise ValueError("flow_id is not a 64-bit integer")
    return Event(_identity(sensor, row, ts), sensor, ts, flow_id, ips[0], _port(row, "src_port"), ips[1],
                 _port(row, "dest_port"), row["proto"].upper(), alert["signature_id"],
                 str(alert.get("signature", ""))[:200], file, line, offset,
                 hashlib.sha256(data).hexdigest(), text)


def read(path, sensor):
    """Return alerts, plus an account of every line that did not become one."""
    out = Reading(str(path))
    offset = 0
    with open(path, "rb") as stream:
        while data := stream.readline(MAX_LINE + 1):
            out.lines += 1
            start, line = offset, out.lines
            offset += len(data)
            too_long = len(data) > MAX_LINE and not data.endswith(b"\n")
            while too_long and not data.endswith(b"\n"):
                data = stream.readline(MAX_LINE)
                offset += len(data)
                if not data:
                    break
            if too_long:
                out.skipped.append({"line": line, "reason": f"line longer than {MAX_LINE} bytes"})
                continue
            complete = data.endswith(b"\n")
            data = data.rstrip(b"\r\n")
            if not data.strip():
                continue
            try:
                text = data.decode("utf-8")
                row = json.loads(text, parse_constant=_constant)
                if not isinstance(row, dict):
                    raise ValueError("not a JSON object")
                kind = row.get("event_type")
                if not isinstance(kind, str):
                    raise ValueError("event_type missing")
                if kind != "alert":
                    out.other_types[kind[:40]] += 1
                    if kind == "stats":
                        drops = row.get("stats", {}).get("capture", {}).get("kernel_drops")
                        if type(drops) is int:
                            out.capture_drops = max(drops, out.capture_drops or 0)
                    continue
                out.events.append(_event(row, sensor, out.file, line, start, data, text))
            except (ValueError, RecursionError, AttributeError) as err:
                if not complete:
                    out.incomplete_last_line = True  # The writer may not have finished. Read again later.
                else:
                    out.skipped.append({"line": line, "reason": (str(err) or type(err).__name__)[:160]})
    return out
