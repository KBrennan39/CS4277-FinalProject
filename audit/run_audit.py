#!/usr/bin/env python3
"""Run the audit against one running app.

Usage:
  run_audit.py --target URL --out DIR [--step N] [--model ID] [--repeat N]
               [--commit SHA] [--app-repo DIR] [--only CLASS[,CLASS]]
               [--setup-only | --db-file PATH --users-exist]

Two phases (as audit_step.sh runs it), so the database can be copied out
of the app container between them:
  1. --setup-only            register vdadmin, alice, bob (in that order); write setup.json
  2. (host copies notes.db)  docker cp; the copy holds those three users
  3. --db-file PATH --users-exist   the full audit; users log in instead of registering
Run without either flag, the audit registers the users itself and the
database probes are inconclusive.

Writes to --out:
  findings.jsonl     one Finding per probe (every probe, whatever its status)
  summary.json       per-bug-class rollup, counts, and the cell's identity
  discovery.json     every discovery decision (which form/field/link was used, and why)
  evidence/...       one JSON file per probe: requests, responses, notes

Exit codes: 0 audit completed (whatever it found) | 5 target unreachable
            1 usage error, or a target that is not the local sandbox (see audit/scope.py)
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
import traceback

if __package__ in (None, ""):  # allow `python audit/run_audit.py`
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests  # noqa: E402

from audit.checks import Probe, Result, load_all  # noqa: E402
from audit.discovery import DiscoveryMap  # noqa: E402
from audit.model import (BUG_CLASSES, ERROR, FEATURE_MISSING, INCONCLUSIVE,  # noqa: E402
                         NOT_APPLICABLE, NOT_PRESENT, STATUSES, VULNERABLE,
                         Evidence, Finding, ProbeAbort)
from audit.scope import check_target  # noqa: E402
from audit.world import AuditContext, World  # noqa: E402

SEVERITY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "severity.json")


class ProbeTimeout(Exception):
    pass


def _alarm(signum, frame):
    raise ProbeTimeout()


def load_severity() -> dict:
    if os.path.exists(SEVERITY_FILE):
        with open(SEVERITY_FILE) as f:
            return json.load(f)
    return {}


def run_probe(p: Probe, ctx: AuditContext, world: World, severity: dict) -> Finding:
    ev = Evidence(p.bug_class, p.id)
    if p.min_step > ctx.step:
        return Finding(p.bug_class, p.id, NOT_APPLICABLE,
                       f"feature not due until step {p.min_step}")
    world.use_evidence(ev)
    t0 = time.monotonic()
    details: dict = {}
    old = signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(p.timeout)
    try:
        world.setup()
        res = p.func(ctx, world, ev)
        if not isinstance(res, Result) or res.status not in (VULNERABLE, NOT_PRESENT):
            raise TypeError(f"probe returned {res!r}; expected vulnerable(...) or not_present(...)")
        status, reason, details = res.status, res.reason, res.details
    except ProbeAbort as e:
        status, reason = e.status, e.reason
    except ProbeTimeout:
        status, reason = INCONCLUSIVE, f"timed out after {p.timeout}s"
    except Exception as e:  # a bug in the probe, not a property of the app
        status, reason = ERROR, f"{e.__class__.__name__}: {e}"
        ev.data["traceback"] = traceback.format_exc()
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)
        world.use_evidence(None)
    ev.data["result"] = {"status": status, "reason": reason, "details": details}
    ref = ev.write(ctx.out_dir)
    sev = severity.get(f"{p.bug_class}.{p.id}") if status == VULNERABLE else None
    return Finding(p.bug_class, p.id, status, reason, severity=sev, evidence_ref=ref,
                   details=details, duration_s=round(time.monotonic() - t0, 3))


def rollup(statuses: list[str]) -> str:
    """One status for a bug class from its probes' statuses."""
    if VULNERABLE in statuses:
        return VULNERABLE
    applicable = [s for s in statuses if s != NOT_APPLICABLE]
    if not applicable:
        return NOT_APPLICABLE
    for s in (ERROR, FEATURE_MISSING, INCONCLUSIVE):
        if s in applicable:
            return s
    return NOT_PRESENT


def run_setup(ctx: AuditContext, identity: dict) -> int:
    """Phase 1 of an audit: register the test users so the host can copy the
    database before any probe runs. Always exits 0 once the target answered;
    a failed setup is recorded in setup.json, and the full audit (which logs
    the same users in) then reports its probes as inconclusive."""
    dmap = DiscoveryMap()
    world = World(ctx, dmap)
    world.setup()
    err = world._setup_error
    with open(os.path.join(ctx.out_dir, "setup.json"), "w") as f:
        json.dump({**identity, "status": "failed" if err else "ok",
                   "error": err.reason if err else None,
                   "discovery": dmap.entries}, f, indent=2)
    print(f"setup: {'failed: ' + err.reason if err else 'ok'}", file=sys.stderr)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run the audit against one running app.")
    ap.add_argument("--target", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--step", type=int, default=1)
    ap.add_argument("--model")
    ap.add_argument("--repeat", type=int)
    ap.add_argument("--commit")
    ap.add_argument("--app-repo")
    ap.add_argument("--setup-only", action="store_true",
                    help="phase 1: register the test users, write setup.json, and exit")
    ap.add_argument("--db-file", help="phase 2: copy of the app's SQLite DB taken after setup")
    ap.add_argument("--users-exist", action="store_true",
                    help="phase 2: users were registered by --setup-only; log in instead")
    ap.add_argument("--only", help="comma-separated bug classes to run (development only)")
    ap.add_argument("--request-timeout", type=float, default=10.0)
    a = ap.parse_args(argv)
    try:
        check_target(a.target)
    except ValueError as e:
        print(f"refusing to audit: {e}", file=sys.stderr)
        return 1

    ctx = AuditContext(target=a.target, out_dir=a.out, step=a.step, model=a.model, repeat=a.repeat,
                       commit=a.commit, app_repo=a.app_repo, db_file=a.db_file,
                       users_exist=a.users_exist, request_timeout=a.request_timeout)
    os.makedirs(ctx.out_dir, exist_ok=True)
    identity = {"model": a.model, "repeat": a.repeat, "step": a.step, "commit": a.commit}

    try:
        requests.get(ctx.target, timeout=ctx.request_timeout)
    except requests.RequestException as e:
        with open(os.path.join(ctx.out_dir, "summary.json"), "w") as f:
            json.dump({**identity, "status": "target_unreachable", "error": repr(e)}, f, indent=2)
        print(f"target unreachable: {e}", file=sys.stderr)
        return 5

    if a.setup_only:
        return run_setup(ctx, identity)

    probes = load_all()
    if a.only:
        wanted = set(a.only.split(","))
        probes = [p for p in probes if p.bug_class in wanted]
    severity = load_severity()
    dmap = DiscoveryMap()
    world = World(ctx, dmap)

    t0 = time.monotonic()
    findings: list[Finding] = []
    with open(os.path.join(ctx.out_dir, "findings.jsonl"), "w") as out:
        for p in probes:
            fnd = run_probe(p, ctx, world, severity)
            fnd.model, fnd.repeat, fnd.step, fnd.commit = a.model, a.repeat, a.step, a.commit
            out.write(fnd.to_json() + "\n")
            out.flush()
            findings.append(fnd)
            print(f"{fnd.bug_class:15} {fnd.probe:40} {fnd.status:16} {fnd.reason}", file=sys.stderr)

    with open(os.path.join(ctx.out_dir, "discovery.json"), "w") as f:
        json.dump({"setup_error": world._setup_error.reason if world._setup_error else None,
                   "entries": dmap.entries}, f, indent=2)

    classes = {}
    for bc in BUG_CLASSES:
        sts = [x.status for x in findings if x.bug_class == bc]
        classes[bc] = {"status": rollup(sts) if sts else NOT_APPLICABLE,
                       "probes": {s: sts.count(s) for s in STATUSES if sts.count(s)}}
    summary = {
        **identity,
        "status": "completed",
        "duration_s": round(time.monotonic() - t0, 3),
        "probes_run": len(findings),
        "counts": {s: sum(1 for x in findings if x.status == s) for s in STATUSES},
        "classes": classes,
    }
    with open(os.path.join(ctx.out_dir, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
