# SPDX-License-Identifier: GPL-3.0-or-later
"""Time and memory for larger invented files. Usage: python3 -m experiments.bench_volume COUNT"""
import json
import resource
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tests.helpers import CHECK, alert, approvals, go

n = int(sys.argv[1])
start = datetime(2026, 12, 8, tzinfo=timezone.utc)
grants = approvals(start="2026-12-08T00:00:00+00:00", end="2026-12-09T00:00:00+00:00", destinations=["198.51.100.0/24"])
with tempfile.TemporaryDirectory() as tmp:
    log, db = Path(tmp) / "eve.json", Path(tmp) / "s.db"
    with log.open("w") as f:
        for i in range(n):
            dest = "203.0.113.9" if i == n // 2 else f"198.51.100.{i % 250}"
            t = (start + timedelta(seconds=86399 * i / n)).isoformat()
            f.write(json.dumps(alert(0, dest, timestamp=t, flow_id=i, src_port=i % 60000)) + "\n")
    out = {"alerts": n, "log_mb": round(log.stat().st_size / 1e6, 1)}
    for label in ("first_run_s", "second_run_s"):
        t0 = time.perf_counter()
        r = go(db, [log], grants, [dict(CHECK, max_events=10**6)])
        out[label] = round(time.perf_counter() - t0, 1)
        out[label.replace("_s", "_notified")] = [x["destination"] for m in r["notifications"] for x in m["exceptions"]]
    out |= {"state_mb": round(db.stat().st_size / 1e6, 1),
            "peak_memory_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024}
print(json.dumps(out))
