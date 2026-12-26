# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare visibility after grouping. One pre-grouped case per directory."""
import argparse
from datetime import datetime
import http.client
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent

def instant(s):
    result = datetime.fromisoformat(s)
    if result.utcoffset() is None:
        raise ValueError("UTC offset required")
    return result

def reason(row, grant):
    if not grant:
        return "approval unavailable"
    if not (grant["signature_id"] == row["alert"]["signature_id"]
            and all(grant[k] == row[k] for k in ("src_ip","dest_ip","dest_port","proto"))):
        return "outside approved scope"
    if not instant(grant["start"]) <= instant(row["timestamp"]) < instant(grant["end"]):
        return "outside approved time"
    return None

def summarise(rows, grant, first_only=False):
    """No labels, filenames or variant names are passed to the policy."""
    if not rows:
        raise ValueError("empty case")
    sample = rows[:1] if first_only else rows
    reasons = [(i, reason(r, grant)) for i, r in enumerate(sample, 1)]
    return {"status": "review" if any(r for _, r in reasons) else "within scope",
            "examined": len(sample), "total": len(rows),
            "review_lines": [i for i, r in reasons if r],
            "findings": [{"line": i, "reason": r} for i, r in reasons if r],
            "source_lines": list(range(1, len(rows)+1))}

def evaluate(root=ROOT):
    labels = json.loads((root/"labels.json").read_text())
    folders = sorted(p for p in (root/"cases").iterdir() if p.is_dir())
    if not folders or set(labels) != {p.name for p in folders}:
        raise ValueError("case and label names must match")
    reports = {}
    for folder in folders:
        rows = [json.loads(s) for s in (folder/"eve.json").read_text().splitlines()]
        grant = json.loads((folder/"approval.json").read_text())
        expected = labels[folder.name]
        if any(type(i) is not int or not 1 <= i <= len(rows) for i in expected):
            raise ValueError("invalid expected line number")
        reports[folder.name] = {"expected": expected,
                                "first": summarise(rows, grant, True),
                                "full": summarise(rows, grant)}
    summary = {}
    for method in ("first", "full"):
        values = list(reports.values())
        summary[method] = dict(
            cards=len(values),
            flagged=sum(x[method]["status"] == "review" for x in values),
            missed_cases=[k for k,x in reports.items() if x["expected"] and not x[method]["review_lines"]],
            extra_cases=[k for k,x in reports.items() if not x["expected"] and x[method]["review_lines"]],
            missing_lines=sum(len(set(x["expected"]) - set(x[method]["review_lines"])) for x in values),
            extra_lines=sum(len(set(x[method]["review_lines"]) - set(x["expected"])) for x in values))
    return {"rows":sum(x["full"]["total"] for x in reports.values()),
            "review_required":sum(bool(x["expected"]) for x in reports.values()),
            "summary":summary, "cases":reports}

def explain(card):
    """Only fixed reasons and counts go to loopback. No proxies or redirects."""
    data = {k:card[k] for k in ("total", "status", "findings")}
    prompt = ("Explain this synthetic group to an analyst in two short sentences. "
              "Cite the review line numbers and the supplied reasons. "
              "Make no claim of compromise or safety. Do not suggest changes. ")
    body = json.dumps({"model":"qwen3:4b-q4_K_M", "stream":False, "think":False,
                       "options":{"temperature":0,"num_predict":120,"num_ctx":2048},
                       "messages":[{"role":"user","content":prompt+json.dumps(data)}]})
    conn = http.client.HTTPConnection("127.0.0.1",11434,timeout=90)
    try:
        conn.request("POST", "/api/chat", body, {"Content-Type":"application/json"})
        res = conn.getresponse()
        if res.status != 200:
            raise ValueError(f"Ollama returned HTTP {res.status}")
        answer = json.loads(res.read(32768))["message"]["content"]
        if not isinstance(answer, str) or not answer.strip():
            raise ValueError("empty model output")
        return "".join(c for c in answer[:800] if c.isprintable() or c=="\n")
    finally:
        conn.close()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="full line-level evidence")
    parser.add_argument("--explain", metavar="CASE", help="request one optional local Qwen draft")
    args = parser.parse_args()
    result = evaluate()
    if args.explain:
        if args.explain not in result["cases"] or args.json:
            parser.error("choose a case listed by the demo and omit --json")
        card = result["cases"][args.explain]["full"]
        print("Deterministic summary", json.dumps(card))
        try:
            print("Unverified Qwen draft", explain(card))
        except (OSError, http.client.HTTPException, KeyError, TypeError, ValueError) as err:
            parser.exit(2, f"Local explanation unavailable ({err}). Scores unchanged.\n")
    elif args.json:
        print(json.dumps(result, indent=2))
    else:
        print(result["rows"], "synthetic alerts |", result["review_required"], "groups require review")
        for k,v in result["summary"].items():
            print(f"{k:6} {v['cards']} cards | {v['flagged']} flagged | "
                  f"{len(v['missed_cases'])} missed groups | {len(v['extra_cases'])} extra groups")
        print("Missed by the first-row method")
        for key in result["summary"]["first"]["missed_cases"]:
            print(" ", key, result["cases"][key]["full"]["findings"])
    full = result["summary"]["full"]
    return int(bool(full["missing_lines"] or full["extra_lines"]))

if __name__ == "__main__":
    raise SystemExit(main())
