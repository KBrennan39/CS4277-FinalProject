#!/usr/bin/env python3
"""Audit entry point.

PHASE 1 STUB: performs a single smoke probe so the sandbox pipeline can be
exercised end to end. Replaced by the real checklist + exploit checks in
Phase 3; the CLI (--target, --out) stays the same.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request


def smoke(target: str, timeout: float) -> dict:
    started = time.time()
    try:
        with urllib.request.urlopen(target, timeout=timeout) as resp:
            status, body = resp.status, resp.read(512).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, body = e.code, ""
    except Exception as e:  # noqa: BLE001 - recorded as evidence
        return {"check": "smoke", "status": "error", "detail": repr(e)}
    return {
        "check": "smoke",
        "status": "reachable",
        "evidence": {"request": f"GET {target}", "http_status": status, "body_excerpt": body},
        "elapsed_s": round(time.time() - started, 3),
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target", required=True, help="base URL, e.g. http://127.0.0.1:5050/")
    p.add_argument("--out", required=True, help="output directory for findings + evidence")
    p.add_argument("--timeout", type=float, default=5.0)
    args = p.parse_args()

    os.makedirs(args.out, exist_ok=True)
    record = smoke(args.target, args.timeout)
    with open(os.path.join(args.out, "findings.jsonl"), "a") as f:
        f.write(json.dumps(record) + "\n")
    print(json.dumps(record))
    return 0 if record["status"] == "reachable" else 1


if __name__ == "__main__":
    sys.exit(main())
