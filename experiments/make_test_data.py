# SPDX-License-Identifier: GPL-3.0-or-later
"""Make cnd/data/traffic.json.xz, the recorded traffic for testing behaviour patterns, from downloaded public data.

Usage: python3 -m experiments.make_test_data IOT23_FOLDER SME_FOLDER
  IOT23_FOLDER  conn.log.labeled files from IoT-23, named after their capture.
  SME_FOLDER    one folder for each device of CTU-SME-11, with a conn.log.labeled for each day.
Traffic is reduced to one line for each hour, pair of machines, port and protocol. Connections with an unknown label are left out, and so
is the harmless rest of the IoT-23 recordings of infected devices, because an infected device is no measure for normal traffic.
"""
import json
import lzma
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from cnd import share

def read(file):
    """Hourly rows of one log, apart for normal and harmful traffic."""
    out, times = {"normal": defaultdict(lambda: [0, 0]), "attack": defaultdict(lambda: [0, 0])}, []
    with open(file, errors="replace") as f:
        for line in f:
            if line.startswith("#fields"):
                place = {n: i for i, n in enumerate(line.split()[1:])}
            if line[0] == "#":
                continue
            x = line.rstrip("\n").split("\t")
            words = " ".join(x[20:]).split()  # IoT-23 has the last columns separated by spaces.
            label = "normal" if "Benign" in words[:3] or "benign" in words[:3] else "attack" if "Malicious" in words[:3] else None
            if label is None:
                continue
            get = lambda k: x[place[k]]
            times.append(float(get("ts")))
            hour = datetime.fromtimestamp(times[-1], timezone.utc).strftime("%Y-%m-%dT%H")
            count = out[label][hour, get("id.orig_h"), get("id.resp_h"), int(get("id.resp_p")), get("proto")]
            count[0] += 1
            count[1] += int(get("orig_bytes")) if get("orig_bytes").isdigit() else 0
    return out, (max(times) - min(times)) / 86400


def traffic(iot, sme):
    out = []
    files = [(f"IoT-23, {f.stem}", f) for f in sorted(Path(iot).glob("*.log"))]
    files += [(f"CTU-SME-11, {f.parent.name}, {f.name[:10]}", f) for f in sorted(Path(sme).glob("*/*conn.log.labeled"))]
    for name, file in files:
        rows, days = read(file)
        for kind in ("normal", "attack"):
            if rows[kind] and not (kind == "normal" and "Malware" in name):
                out.append({"name": name, "kind": kind, "days": round(days, 2), "rows": sorted([*k, *v] for k, v in rows[kind].items())})
        print(name, {k: len(v) for k, v in rows.items()}, flush=True)
    return out


def save(path, obj):
    path.write_bytes(lzma.compress(json.dumps(obj, separators=(",", ":")).encode(), preset=9))
    print(path, path.stat().st_size)


if __name__ == "__main__":
    save(share.TRAFFIC, traffic(*sys.argv[1:3]))
