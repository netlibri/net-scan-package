# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare installed Ubuntu packages with weakness records. Everything happens on this machine and nothing is sent."""
import os
import subprocess
from pathlib import Path

STATUS = Path("/var/lib/dpkg/status")
OS_RELEASE = Path("/etc/os-release")


def release():
    """Ubuntu release such as 24.04, or None on another system."""
    try:
        lines = dict(line.rstrip().split("=", 1) for line in OS_RELEASE.read_text().splitlines() if "=" in line)
    except OSError:
        return None
    return lines.get("VERSION_ID", "").strip('"') if lines.get("ID") == "ubuntu" else None


def installed():
    """Rows of (package, source package, source version) for everything that is installed."""
    out = subprocess.run(["dpkg-query", "-W", "-f", "${db:Status-Status}\t${binary:Package}\t${source:Package}\t${source:Version}\n"],
                         capture_output=True, text=True, timeout=60, check=True).stdout
    return [tuple(r[1:]) for line in out.splitlines() if len(r := line.split("\t")) == 4 and r[0] == "installed"]


def older(a, b):
    return subprocess.run(["dpkg", "--compare-versions", a, "lt", b], timeout=20).returncode == 0


def stamp():
    """Changes whenever packages do, or another kernel is running."""
    try:
        return f"{STATUS.stat().st_mtime_ns} {os.uname().release}"
    except OSError:
        return None


def affected(record, have, here, kernel):
    """The packages here that this record is about: (source, installed version, fixed version or None, needs Pro)."""
    out = []
    for a in record["body"]["affected"]:
        if a["release"] != here:
            continue
        versions = {v for name, source, v in have if source == a["package"]
                    # Old kernels stay installed beside the running one, and only the running one matters.
                    and (not (source == "linux" or source.startswith("linux-")) or kernel in name)}
        for v in sorted(versions):
            if a["fixed"] is None or older(v, a["fixed"]):
                out.append((a["package"], v, a["fixed"], a["pro"]))
    return out
