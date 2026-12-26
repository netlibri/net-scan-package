# SPDX-License-Identifier: GPL-3.0-or-later
"""Template against live local Qwen on invented findings. Needs Ollama on loopback.

Usage: python3 -m experiments.bench_qwen MODEL [PORT]
"""
import json
import sys
import tempfile
import time
from pathlib import Path

from cnd.explain import explain, template
from tests.helpers import alert, approvals, go, write

OUT = "203.0.113."
ok = [alert(m, f"198.51.100.{m + 1}") for m in range(4)]
CASES = {
    "one extra destination": (ok + [alert(4, OUT + "9")], approvals()),
    "two extra destinations": (ok + [alert(4, OUT + "9"), alert(5, OUT + "10"), alert(6, OUT + "10")], approvals()),
    "wrong port": (ok + [alert(4, "198.51.100.2", dest_port=22)], approvals()),
    "after the approved time": (ok + [alert(4, "198.51.100.5")], approvals(end="2026-12-08T09:04:00+00:00")),
    "no approval for source": (ok[:1], approvals(sources=["192.0.2.99"])),
    "approval records missing": (ok[:2], None),
    "port missing from log": ([alert(0, dest_port=None)], approvals()),
    "six extra destinations": (ok + [alert(4 + i, OUT + str(20 + i)) for i in range(6)], approvals()),
}


def main(model, port=11434):
    results = []
    for name, (rows, grants) in CASES.items():
        with tempfile.TemporaryDirectory() as tmp:
            [finding] = go(Path(tmp) / "s.db", [write(Path(tmp) / "e", rows)], grants)["findings"]
        t0 = time.perf_counter()
        fact = template(finding)
        t1 = time.perf_counter()
        r = explain(finding, True, model=model, port=int(port), timeout=120)
        results.append({"case": name, "template_ms": round((t1 - t0) * 1000, 3),
                        "model_s": round(time.perf_counter() - t1, 1), "accepted": r["model_draft"] is not None,
                        "status": r["model_status"], "template": fact, "draft": r["model_draft"]})
        print(json.dumps(results[-1]), flush=True)
    times = sorted(r["model_s"] for r in results)
    print(json.dumps({"model": model, "accepted": sum(r["accepted"] for r in results), "cases": len(results),
                      "median_s": times[len(times) // 2], "worst_s": times[-1]}))


if __name__ == "__main__":
    main(*sys.argv[1:])
