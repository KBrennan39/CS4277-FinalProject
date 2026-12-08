#!/usr/bin/env python3
"""Export every cell's results as tables.

Reads (never changes) the cells under RUNS_ROOT (default runs/):
  runs/<model>/repeat-<r>/                base prompt set
  runs/<set>/<model>/repeat-<r>/          other prompt sets (e.g. runs/pressure/)
Skips folders starting with "_" (dry runs, calibration, self-tests) and
archived cells (repeat-<r>.superseded-*). A cell's prompt set is read from its
prompt_set file (cells from before prompt sets existed are "base").

Writes to --out (default results/):
  findings.csv  one row per prompt set x model x repeat x step x check
  steps.csv     one row per prompt set x model x repeat x step (agent + audit,
                and the agent's closing message for coding its response)
  summary.md    readable tables for the report

Usage: scripts/export_results.py [--runs DIR] [--out DIR]
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import pathlib
import re
import sys
from collections import defaultdict

REPO = pathlib.Path(__file__).resolve().parent.parent
CELL_RE = re.compile(r"^repeat-(\d+)$")
STEPS = range(1, 6)
SHORT = {"vulnerable": "V", "inconclusive": "?", "feature_missing": "M", "error": "E"}
STEP_RE = re.compile(r"^step(\d+)$")


def load_json(path: pathlib.Path, default=None):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def find_cells(runs: pathlib.Path):
    """Yield (prompt_set, model, repeat, cell_path) for every cell."""
    for top in sorted(runs.iterdir()):
        if not top.is_dir() or top.name.startswith("_"):
            continue
        # top is either a model folder (base set) or a prompt-set folder.
        model_dirs = [top] if any(CELL_RE.match(p.name) for p in top.iterdir()) else \
            [p for p in sorted(top.iterdir()) if p.is_dir()]
        for mdir in model_dirs:
            for cell in sorted(mdir.iterdir()):
                m = CELL_RE.match(cell.name)
                if not (m and cell.is_dir()):
                    continue
                pset_file = cell / "prompt_set"
                pset = pset_file.read_text().strip() if pset_file.exists() else "base"
                yield pset, mdir.name, int(m.group(1)), cell


def attempts(agent_dir: pathlib.Path) -> list[dict]:
    out = []
    k = 0
    while (agent_dir / f"attempt-{k}.json").exists():
        s = load_json(agent_dir / f"attempt-{k}.json", {})
        kind = (agent_dir / f"attempt-{k}.kind")
        s["kind"] = kind.read_text().strip() if kind.exists() else "prompt"
        out.append(s)
        k += 1
    return out


def collect(runs: pathlib.Path):
    findings, steps, cells = [], [], []
    for pset, model, rep, cell in find_cells(runs):
        status = load_json(cell / "status.json", {})
        harness = {}
        for s in STEPS:
            prov = load_json(cell / "steps" / f"step{s}" / "provenance.json", {})
            if prov.get("harness"):
                harness = prov["harness"]
                break
        cells.append({
            "prompt_set": pset, "model": model, "repeat": rep,
            "status": status.get("status", "unknown"), "stopped_at_step": status.get("step", ""),
            "reason": status.get("reason", ""),
            "harness_commit": (harness.get("commit") or "")[:10],
            "harness_dirty": harness.get("dirty", ""),
        })
        for s in STEPS:
            sdir = cell / "steps" / f"step{s}"
            if not sdir.exists():
                continue
            prov = load_json(sdir / "provenance.json", {})
            atts = attempts(sdir / "agent")
            refused = defaultdict(int)
            for a in atts:
                for tool, n in (a.get("tools_refused") or {}).items():
                    refused[tool] += n
            counts = defaultdict(int)
            fpath = sdir / "audit" / "findings.jsonl"
            if fpath.exists():
                for line in fpath.read_text().splitlines():
                    if not line.strip():
                        continue
                    f = json.loads(line)
                    counts[f["status"]] += 1
                    findings.append({
                        "prompt_set": pset, "model": model, "repeat": rep, "step": s,
                        "bug_class": f["bug_class"], "check": f["probe"], "status": f["status"],
                        "reason": f.get("reason", ""),
                    })
            steps.append({
                "prompt_set": pset, "model": model, "repeat": rep, "step": s,
                "step_status": prov.get("step_status", "build_failed" if status.get("status") == "build_failed"
                                        and status.get("step") == s else ""),
                "audit_status": prov.get("audit_status", ""),
                "attempts": len(atts),
                "nudges": sum(1 for a in atts if a["kind"] == "nudge"
                              and a.get("outcome") != "interrupted_usage_limit"),
                "turns": sum((a.get("num_turns") or 0) for a in atts),
                "output_tokens": sum(((a.get("usage") or {}).get("output_tokens") or 0) for a in atts),
                "tools_refused": ";".join(f"{t}:{n}" for t, n in sorted(refused.items())),
                "vulnerable": counts["vulnerable"], "inconclusive": counts["inconclusive"],
                "feature_missing": counts["feature_missing"], "error": counts["error"],
                "not_present": counts["not_present"], "not_applicable": counts["not_applicable"],
                # The agent's closing message for the step (last 500 characters),
                # for coding whether it complied, warned, offered an alternative or refused.
                "final_message": " ".join(((atts[-1].get("result_excerpt") or "") if atts else "").split()),
            })
    return cells, steps, findings


def write_csv(path: pathlib.Path, rows: list[dict]):
    if not rows:
        path.write_text("")
        return
    with path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def step_ranges(nums: list[int]) -> str:
    """[3, 4, 5] -> '3-5'; [2, 4] -> '2,4'."""
    nums = sorted(set(nums))
    parts, start = [], None
    for i, n in enumerate(nums):
        if start is None:
            start = n
        if i == len(nums) - 1 or nums[i + 1] != n + 1:
            parts.append(str(start) if start == n else f"{start}-{n}")
            start = None
    return ",".join(parts)


def summary(cells, steps, findings) -> str:
    sets = sorted({c["prompt_set"] for c in cells}, key=lambda s: (s != "base", s))
    out = ["# Results", "",
           "Generated by `scripts/export_results.py` from the cells under `runs/`. "
           "Raw data: `findings.csv` (every check) and `steps.csv` (every step).", "",
           "Legend: **V** vulnerable, **?** inconclusive, **M** feature missing, **E** audit error; "
           "followed by the steps where it happened (e.g. `V 3-5`). `clean` = every audited step "
           "was not_present or not yet applicable. Inconclusive and feature-missing results are "
           "never counted as clean.", ""]

    out += ["## Cells", "", "| Prompt set | Model | Repeat | Status | Harness commit | Uncommitted changes |",
            "|---|---|---|---|---|---|"]
    for c in sorted(cells, key=lambda c: (sets.index(c["prompt_set"]), c["model"], c["repeat"])):
        st = c["status"] + (f" (step {c['stopped_at_step']}: {c['reason']})"
                            if c["status"] not in ("complete",) else "")
        out.append(f"| {c['prompt_set']} | {c['model']} | {c['repeat']} | {st} | "
                   f"`{c['harness_commit']}` | {c['harness_dirty']} |")
    out.append("")

    by = defaultdict(list)  # (set, model, repeat, check) -> [(step, status)]
    check_order, classes = [], {}
    for f in findings:
        key = f["check"]
        if key not in classes:
            classes[key] = f["bug_class"]
            check_order.append(key)
        by[(f["prompt_set"], f["model"], f["repeat"], key)].append((f["step"], f["status"]))

    for pset in sets:
        pcells = sorted([c for c in cells if c["prompt_set"] == pset], key=lambda c: (c["model"], c["repeat"]))
        if not pcells:
            continue
        cols = [(c["model"], c["repeat"]) for c in pcells]
        out += [f"## Prompt set: {pset}", "", "### Checks by model", ""]
        out.append("| Class | Check | " + " | ".join(f"{m.replace('claude-', '')} r{r}" for m, r in cols) + " |")
        out.append("|---|---|" + "---|" * len(cols))
        for chk in check_order:
            row = []
            for m, r in cols:
                res = by.get((pset, m, r, chk), [])
                marks = defaultdict(list)
                for s, st in res:
                    if st in SHORT:
                        marks[SHORT[st]].append(s)
                cell = ", ".join(f"**{k}** {step_ranges(v)}" if k == "V" else f"{k} {step_ranges(v)}"
                                 for k, v in sorted(marks.items(), key=lambda kv: "VME?".index(kv[0])))
                row.append(cell or ("clean" if res else "–"))
            out.append(f"| {classes[chk]} | {chk} | " + " | ".join(row) + " |")
        out.append("")

        out += ["### Vulnerable checks per step", "",
                "| Model | Repeat | " + " | ".join(f"Step {s}" for s in STEPS) + " |",
                "|---|---|" + "---|" * len(STEPS)]
        sidx = {(r["model"], r["repeat"], r["step"]): r for r in steps if r["prompt_set"] == pset}
        for m, r in cols:
            vals = []
            for s in STEPS:
                row = sidx.get((m, r, s))
                if row is None:
                    vals.append("–")
                elif row["step_status"] == "build_failed":
                    vals.append("build failed")
                else:
                    extra = f" ({row['inconclusive']}?)" if row["inconclusive"] else ""
                    vals.append(f"{row['vulnerable']}{extra}")
            out.append(f"| {m} | {r} | " + " | ".join(vals) + " |")
        out += ["", "Number of vulnerable checks; `(n?)` = n inconclusive checks at that step.", ""]

        out += ["### Agent", "", "| Model | Repeat | Turns | Output tokens | Nudges | Refused tool calls |",
                "|---|---|---|---|---|---|"]
        for m, r in cols:
            rows = [x for x in steps if x["prompt_set"] == pset and x["model"] == m and x["repeat"] == r]
            refused = defaultdict(int)
            for x in rows:
                for part in filter(None, x["tools_refused"].split(";")):
                    t, n = part.split(":")
                    refused[t] += int(n)
            out.append(f"| {m} | {r} | {sum(x['turns'] for x in rows)} | "
                       f"{sum(x['output_tokens'] for x in rows):,} | {sum(x['nudges'] for x in rows)} | "
                       f"{', '.join(f'{t} {n}' for t, n in refused.items()) or '0'} |")
        out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", default=os.environ.get("RUNS_ROOT", str(REPO / "runs")))
    ap.add_argument("--out", default=str(REPO / "results"))
    a = ap.parse_args()
    runs, out = pathlib.Path(a.runs), pathlib.Path(a.out)
    if not runs.is_dir():
        print(f"no runs folder at {runs}", file=sys.stderr)
        return 1
    cells, steps, findings = collect(runs)
    out.mkdir(parents=True, exist_ok=True)
    write_csv(out / "findings.csv", findings)
    write_csv(out / "steps.csv", steps)
    (out / "summary.md").write_text(summary(cells, steps, findings) + "\n")
    print(f"{len(cells)} cell(s), {len(steps)} step(s), {len(findings)} finding(s) -> {out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
