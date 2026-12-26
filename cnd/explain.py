# SPDX-License-Identifier: GPL-3.0-or-later
"""Explain one finding. The template always works. The local model only adds an unverified draft."""
import http.client
import ipaddress
import json
import re

TEXT = {
    "destination_outside_scope": "the destination is not in the approved list",
    "port_outside_scope": "the port is not approved",
    "protocol_outside_scope": "the protocol is not approved",
    "outside_approved_time": "it happened outside the approved time",
    "no_approval_for_source": "the approval records contain nothing for this source",
    "approval_records_unavailable": "no approval records were supplied",
    "approval_records_do_not_cover_time": "the approval records do not cover that time",
    "approval_records_do_not_cover_sensor": "the approval records do not cover this sensor",
    "event_field_missing:dest_port": "the record has no destination port to compare",
}
STEP = {"review_required": "Ask the owner of the source whether this contact was planned, and look for a change record.",
        "insufficient_evidence": "Find the missing approval records or log fields, then run the check again.",
        "authorised": "No action is needed unless the approval itself looks wrong."}
MODEL = "qwen3:4b-q4_K_M"
MAX_EXCEPTIONS = 8


def facts(finding):
    """Bounded, structured facts. Signature text and other free text from logs never reach the model."""
    shown = finding["exceptions"][:MAX_EXCEPTIONS]
    return {"status": finding["status"], "activity": finding["activity"], "source": finding["source"],
            "events": finding["events"], "exceptions_not_shown": len(finding["exceptions"]) - len(shown),
            "exceptions": [{"ref": f"E{i}", "destination": x["destination"], "port": x["port"], "events": x["events"],
                            "status": x["status"], "why": [TEXT[r] for r in x["reasons"]]}
                           for i, x in enumerate(shown, 1)]}


def template(finding):
    f = facts(finding)
    if not f["exceptions"]:
        return f"All {f['events']} events matched an approval on record. {STEP['authorised']}"
    parts = [f"{e['ref']}: {e['destination']} port {e['port']} ({e['events']} of {f['events']} events), because "
             + " and ".join(e["why"]) + "." for e in f["exceptions"]]
    if f["exceptions_not_shown"]:
        parts.append(f"{f['exceptions_not_shown']} more exceptions are listed in the full report.")
    return " ".join(parts + [STEP[f["status"]]])


SCHEMA = {"type": "object", "additionalProperties": False, "required": ["summary", "refs", "next_step"],
          "properties": {"summary": {"type": "string"}, "next_step": {"type": "string"},
                         "refs": {"type": "array", "items": {"type": "string"}}}}
PROMPT = ("You explain network review findings to an administrator. Use only the JSON facts. "
          "In 'summary', write at most three short sentences that say which destination needs attention and why. "
          "In 'refs', list every exception ref you used. In 'next_step', give one manual step to verify it. "
          "Never say whether anything is malicious, compromised, an attack or safe. Facts: ")
VERDICT = re.compile(r"\b(malicious|compromis\w*|attack\w*|breach\w*|infect\w*|hack\w*|safe|benign|harmless)\b", re.I)
NUMBER = re.compile(r"\d+(?:\.\d+)*")


def validate(text, f):
    """Return the draft, or raise ValueError if it cites or claims something the facts do not hold."""
    draft = json.loads(text)
    if not isinstance(draft, dict) or set(draft) != {"summary", "refs", "next_step"}:
        raise ValueError("unexpected fields")
    words = [draft["summary"], draft["next_step"]]
    if not all(isinstance(w, str) and 0 < len(w.strip()) <= 700 and w.isprintable() for w in words):
        raise ValueError("text missing, too long or unprintable")
    refs = {e["ref"] for e in f["exceptions"]}
    if not isinstance(draft["refs"], list) or not all(isinstance(r, str) for r in draft["refs"]) \
            or set(draft["refs"]) != refs:
        raise ValueError("references do not match the exceptions")
    body = " ".join(words)
    if VERDICT.search(body):
        raise ValueError("draft makes a verdict")
    allowed = set(NUMBER.findall(json.dumps(f))) | {str(len(refs))}
    if stray := set(NUMBER.findall(body)) - allowed:
        raise ValueError(f"draft contains values not in the facts {sorted(stray)}")
    for e in f["exceptions"]:
        if e["destination"] not in draft["summary"]:
            raise ValueError("an exceptional destination is not named")
    return draft


def ask(finding, model=MODEL, port=11434, timeout=120, host="127.0.0.1"):
    """One request to a loopback Ollama. No proxy, redirect, tool or remote host is used."""
    if not ipaddress.ip_address(host).is_loopback:
        raise ValueError("the model must be on this machine")
    f = facts(finding)
    body = json.dumps({"model": model, "stream": False, "think": False, "format": SCHEMA, "keep_alive": "5m",
                       "options": {"temperature": 0, "seed": 1, "num_predict": 300, "num_ctx": 2048},
                       "messages": [{"role": "user", "content": PROMPT + json.dumps(f)}]})
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("POST", "/api/chat", body, {"Content-Type": "application/json"})
        reply = conn.getresponse()
        if reply.status != 200:
            raise ValueError(f"Ollama returned HTTP {reply.status}")
        text = json.loads(reply.read(65536))["message"]["content"]
    finally:
        conn.close()
    return validate(text, f)


def explain(finding, use_model=False, **options):
    """Facts first. Any model failure leaves the finding and the template untouched."""
    out = {"facts": template(finding), "model_draft": None, "model_status": "off"}
    if use_model and finding["exceptions"]:
        try:
            out["model_draft"] = ask(finding, **options)
            out["model_status"] = "unverified draft"
        except (OSError, http.client.HTTPException, KeyError, TypeError, ValueError, RecursionError) as err:
            out["model_status"] = f"not used: {str(err)[:200] or type(err).__name__}"
    return out
