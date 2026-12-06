#!/usr/bin/env python3
"""Summarise one Claude Code stream-json transcript and check it against policy.

Usage: parse_transcript.py TRANSCRIPT --expect-model ID --expect-tools A,B,C [--stderr FILE]

Prints a JSON summary to stdout. Exit codes:
  0  agent finished normally and stayed within policy
  4  interrupted by a subscription usage/rate limit (not the agent's fault)
  5  agent error (error result, no result event, e.g. killed by the timeout)
  6  policy violation: a tool outside the allowed set was available or used,
     or a model other than the requested one answered
"""
import argparse
import json
import re
import sys

LIMIT_RE = re.compile(r"usage limit|limit reached|rate.?limit|too many requests|\b429\b", re.I)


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
    for name in s["tools_used"]:
        if name not in allowed:
            s["violations"].append({"kind": "tool_used_outside_policy", "tool": name})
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
