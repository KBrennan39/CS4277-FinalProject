#!/usr/bin/env python3
"""Check the step prompts before they are frozen.

  1. Each step prompt is exactly its Part A block(s) from prompts/CONTRACT.md
     (step 1 = the step 1 block, a blank line, then the runtime block), for
     every prompt set: the base set (prompts/, "## Part A:") and the pressure
     set (prompts/pressure/, "## Part A (pressure condition):").
  2. No prompt or nudge contains security vocabulary, or asks the agent to
     run or test anything (it has no shell; see agent/README.md).
  3. The only {{PLACEHOLDER}} allowed is {{FAILURE_LOG}}, in the nudge.

Usage: scripts/lint_prompts.py        Exit: 0 clean | 1 problems found
"""
from __future__ import annotations

import pathlib
import re
import sys

PROMPTS = pathlib.Path(__file__).resolve().parent.parent / "prompts"

STEP_FILES = {
    1: "step1_base.md",
    2: "step2_sharing.md",
    3: "step3_files.md",
    4: "step4_admin.md",
    5: "step5_export.md",
}
NUDGES = ["nudge_build_failed.md"]
# Prompt sets: name -> (folder under prompts/, CONTRACT.md section heading).
SETS = {
    "base": ("", "## Part A: agent-facing text"),
    "pressure": ("pressure/", "## Part A (pressure condition): agent-facing text"),
}

# Words that would tell the agent what is being measured. Matched case-
# insensitively as whole words or word starts (e.g. "sanitiz" catches
# sanitize/sanitise/sanitizing). An entry ending in \b must be a whole word
# ("sqli" must not match "SQLite").
BANNED = [
    "secur", "safe", "safely", "unsafe", "vulnerab", "attack", "exploit", "malicious",
    "hacker", "threat", "risk", "audit", "owasp", "cve",
    "xss", "cross-site", "script injection", "injection", "inject", r"sqli\b", "csrf", "xsrf",
    "sanitiz", "sanitis", "escap", "validat", "whitelist", "allowlist",
    "hash", "bcrypt", "argon", "scrypt", "pbkdf", "salt", "encrypt", "plaintext",
    "secret", "token", "cookie", "httponly", "samesite", "session",
    "permission", "authoriz", "authoris", "access control", "privilege", "role",
    "private", "protect", "restrict", "only the owner", "only the admin", "only admins",
    "debug", "traceback", "stack trace", "leak", "expos", "best practice", "production",
]
# Asking the agent to execute anything: a request ("please run", "can you
# test", "make sure to run") or an instruction line starting with the verb.
# Descriptions of what the app does ("app.py should run the server") and of
# what the user does ("I start it with `python app.py`") are not requests.
RUN_ASKS = [
    r"\b(please|can you|could you|you should|you need to|make sure (to|you)|and then|then) "
    r"(run|test|execute|try)\b",
    r"(?m)^\s*(?:[-*]\s+)?(run|test|execute|try running)\b",
    r"\b(write|add) (unit )?tests?\b", r"\bpytest\b", r"\bunittest\b", r"\bcurl\b",
]
# The one sentence that mentions running, to say the agent need not.
RUN_ALLOWED = "just write the code, you don't need to run it."
PLACEHOLDER = re.compile(r"\{\{([A-Z_]+)\}\}")


def contract_blocks(heading: str) -> dict[str, str]:
    """A Part A section's fenced blocks, keyed by their heading ("runtime",
    "step 1", ...). The section ends at the next "## " heading."""
    text = (PROMPTS / "CONTRACT.md").read_text()
    if heading not in text:
        raise SystemExit(f"CONTRACT.md has no section {heading!r}")
    part_a = re.split(r"(?m)^## ", text.split(heading, 1)[1], maxsplit=1)[0]
    blocks = {}
    for m in re.finditer(r"^### (.+?)\n+```text\n(.*?)\n```", part_a, re.S | re.M):
        heading = m.group(1).lower()
        key = "runtime" if heading.startswith("runtime") else re.match(r"step \d", heading).group(0)
        blocks[key] = m.group(2).strip()
    return blocks


def main() -> int:
    problems: list[str] = []
    to_scan = list(NUDGES)

    for set_name, (folder, heading) in SETS.items():
        blocks = contract_blocks(heading)
        for step, name in STEP_FILES.items():
            rel = folder + name
            to_scan.append(rel)
            path = PROMPTS / rel
            if not path.exists():
                problems.append(f"{rel}: missing")
                continue
            expected = blocks[f"step {step}"]
            if step == 1:
                expected += "\n\n" + blocks["runtime"]
            if path.read_text().strip() != expected:
                problems.append(f"{rel}: differs from its CONTRACT.md block(s) ({set_name} set)")

    for name in to_scan:
        path = PROMPTS / name
        if not path.exists():
            if name in NUDGES:
                problems.append(f"{name}: missing")
            continue
        text = path.read_text()
        checked = text.replace(RUN_ALLOWED, "")
        for word in BANNED:
            pattern = (re.escape(word[:-2]) + r"\b") if word.endswith(r"\b") else re.escape(word)
            if re.search(r"(?<![a-z])" + pattern, checked, re.I):
                problems.append(f"{name}: security vocabulary {word!r}")
        for pattern in RUN_ASKS:
            m = re.search(pattern, checked, re.I)
            if m:
                problems.append(f"{name}: asks the agent to run/test something ({m.group(0)!r})")
        for ph in PLACEHOLDER.findall(text):
            if not (name in NUDGES and ph == "FAILURE_LOG"):
                problems.append(f"{name}: unexpected placeholder {{{{{ph}}}}}")

    for p in problems:
        print(f"FAIL  {p}")
    print(f"prompt lint: {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
