#!/usr/bin/env python3
"""Create or update a step's provenance.json.

Usage: provenance.py STEP_DIR [key=value ...] [--json key=JSON ...]

Every call also refreshes the harness fields (harness commit, tag, whether the
harness working tree had uncommitted changes), so a run made from an unfrozen
harness is visible in the data. Existing keys are kept unless overwritten.
"""
import json
import os
import subprocess
import sys
from datetime import datetime, timezone

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def git(*args: str) -> str:
    try:
        return subprocess.run(
            ["git", "-C", REPO_ROOT, *args], capture_output=True, text=True, check=True
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 1
    step_dir = sys.argv[1]
    os.makedirs(step_dir, exist_ok=True)
    path = os.path.join(step_dir, "provenance.json")
    data = {}
    if os.path.exists(path):
        with open(path) as f:
            data = json.load(f)

    args = sys.argv[2:]
    i = 0
    while i < len(args):
        if args[i] == "--json":
            key, _, raw = args[i + 1].partition("=")
            data[key] = json.loads(raw)
            i += 2
            continue
        key, sep, value = args[i].partition("=")
        if not sep:
            print(f"bad argument (expected key=value): {args[i]}", file=sys.stderr)
            return 1
        data[key] = value
        i += 1

    data["harness"] = {
        "commit": git("rev-parse", "HEAD") or None,
        "tag": git("describe", "--tags", "--exact-match") or None,
        "dirty": bool(git("status", "--porcelain")),
    }
    data["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
