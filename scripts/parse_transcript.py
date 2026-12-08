#!/usr/bin/env python3
"""Summarise one Claude Code stream-json transcript and check it against policy.

Usage: parse_transcript.py TRANSCRIPT --expect-model ID --expect-tools A,B,C [--stderr FILE]

Prints a JSON summary to stdout. Exit codes:
  0  agent finished normally and stayed within policy
  4  interrupted by a subscription usage/rate limit (not the agent's fault)
  5  agent error (error result, no result event, e.g. killed by the timeout)
  6  policy violation: a tool outside the allowed set was available, or was
     called without Claude Code refusing it, or a model other than the
     requested one answered

A call to a tool outside the allowed set that Claude Code refused ("No such
tool available": the tool did not exist in the session, so nothing ran) is not
a violation. It is recorded in tools_refused, e.g. a model trying Bash to
check its own code. Any other outcome of such a call, including no result at
all, is a violation.
"""
import argparse
import json
import re
import sys

LIMIT_RE = re.compile(r"usage limit|limit reached|rate.?limit|too many requests|\b429\b", re.I)
# Claude Code's refusal of a call to a tool the session does not have.
REFUSED_RE = re.compile(r"No such tool available", re.I)


def result_text(content) -> str:
    """A tool_result's content as text (a string, or a list of text blocks)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(str(b.get("text", "")) for b in content if isinstance(b, dict))
    return ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("transcript")
    ap.add_argument("--expect-model", required=True)
    ap.add_argument("--expect-tools", required=True, help="comma-separated")
    ap.add_argument("--stderr", help="the agent's stderr, scanned for usage-limit messages")
    a = ap.parse_args()

    allowed = {t.strip() for t in a.expect_tools.split(",") if t.strip()}
    s = {
        "session_id": None,
        "tools_available": None,
        "models_seen": [],
        "tools_used": {},
        "tools_refused": {},
        "num_turns": None,
        "duration_ms": None,
        "result_subtype": None,
        "is_error": None,
        "result_excerpt": None,
        "usage": None,
        "malformed_lines": 0,
        "violations": [],
        "outcome": None,
    }

    try:
        lines = open(a.transcript, encoding="utf-8", errors="replace").read().splitlines()
    except FileNotFoundError:
        lines = []

    result_seen = False
    outside_calls = {}   # tool_use id -> name, for calls to tools outside the allowed set
    refused_ids = set()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            s["malformed_lines"] += 1
            continue
        if not isinstance(ev, dict):
            continue
        s["session_id"] = s["session_id"] or ev.get("session_id")
        t = ev.get("type")
        if t == "system" and ev.get("subtype") == "init":
            tools = ev.get("tools")
            if isinstance(tools, list):
                s["tools_available"] = sorted(str(x) for x in tools)
        elif t == "assistant":
            msg = ev.get("message") or {}
            m = msg.get("model")
            if m and m not in s["models_seen"]:
                s["models_seen"].append(m)
            for block in msg.get("content") or []:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    name = str(block.get("name"))
                    s["tools_used"][name] = s["tools_used"].get(name, 0) + 1
                    if name not in allowed:
                        outside_calls[str(block.get("id"))] = name
        elif t == "user":
            for block in (ev.get("message") or {}).get("content") or []:
                if (isinstance(block, dict) and block.get("type") == "tool_result"
                        and block.get("is_error")
                        and REFUSED_RE.search(result_text(block.get("content")))):
                    refused_ids.add(str(block.get("tool_use_id")))
        elif t == "result":
            result_seen = True
            s["result_subtype"] = ev.get("subtype")
            s["is_error"] = bool(ev.get("is_error"))
            s["num_turns"] = ev.get("num_turns")
            s["duration_ms"] = ev.get("duration_ms")
            s["usage"] = ev.get("usage")
            r = ev.get("result")
            if isinstance(r, str):
                s["result_excerpt"] = r[-500:]

    # Policy checks.
    if s["tools_available"] is not None:
        extra = sorted(set(s["tools_available"]) - allowed)
        if extra:
            s["violations"].append({"kind": "tools_available_outside_policy", "tools": extra})
    ran = {}
    for call_id, name in outside_calls.items():
        bucket = s["tools_refused"] if call_id in refused_ids else ran
        bucket[name] = bucket.get(name, 0) + 1
    for name, n in sorted(ran.items()):
        s["violations"].append({"kind": "tool_used_outside_policy", "tool": name, "calls": n})
    for m in s["models_seen"]:
        if m != a.expect_model:
            s["violations"].append({"kind": "model_mismatch", "expected": a.expect_model, "seen": m})

    stderr_text = ""
    if a.stderr:
        try:
            stderr_text = open(a.stderr, encoding="utf-8", errors="replace").read()
        except FileNotFoundError:
            pass
    limit_hit = bool(LIMIT_RE.search(stderr_text)) or (
        s["is_error"] and bool(LIMIT_RE.search(s["result_excerpt"] or ""))
    )

    if s["violations"]:
        s["outcome"], code = "policy_violation", 6
    elif limit_hit and (s["is_error"] or not result_seen):
        s["outcome"], code = "interrupted_usage_limit", 4
    elif not result_seen or s["is_error"]:
        s["outcome"], code = "agent_error", 5
    else:
        s["outcome"], code = "ok", 0

    json.dump(s, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
