# SPDX-License-Identifier: GPL-3.0-or-later
"""Create synthetic EVE-style subsets. No sensor, traffic or real customer records."""
from copy import deepcopy
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "cases"
FAMILIES = [
    ("inventory", "Scheduled inventory scan", 443),
    ("backup", "Recurring backup transfer", 8443),
    ("monitor", "Service health check", 9443),
]

def create():
    ROOT.mkdir(exist_ok=True)
    for i, (name, label, port) in enumerate(FAMILIES, start=1):
        source = f"192.0.2.{i}"
        target = f"198.51.100.{i}"
        sid = 9900000 + i
        times = [f"2026-12-08T09:0{m}:00+00:00" for m in range(5)]
        events = [
            dict(timestamp=t, event_type="alert", flow_id=i * 100 + j,
                 src_ip=source, dest_ip=target, dest_port=port, proto="TCP",
                 alert=dict(signature_id=sid, signature=label))
            for j, t in enumerate(times, 1)
        ]
        approval = dict(src_ip=source, dest_ip=target, dest_port=port,
                        proto="TCP", signature_id=sid, start=times[0],
                        end="2026-12-08T09:05:00+00:00")
        for variant in ("approved", "expired", "missing", "boundary", "extra-target"):
            folder = ROOT / f"{name}-{variant}"
            folder.mkdir(exist_ok=True)
            rows = deepcopy(events)
            grant = approval.copy()
            if variant == "missing":
                grant = None
            elif variant == "expired":
                grant["start"] = "2026-12-08T08:00:00+00:00"
                grant["end"] = times[0]
            elif variant == "boundary":
                grant["end"] = times[-1]
            elif variant == "extra-target":
                rows[-1]["dest_ip"] = f"203.0.113.{i}"
            (folder / "eve.json").write_text("".join(json.dumps(r)+"\n" for r in rows))
            (folder / "approval.json").write_text(json.dumps(grant, indent=2)+"\n")

if __name__ == "__main__":
    create()
