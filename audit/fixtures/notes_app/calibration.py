#!/usr/bin/env python3
"""Calibration configurations for the test app, and what the audit must report
for each. Standard library only: used by the pytest calibration
(audit/tests/test_calibration.py) and by scripts/calibrate.sh on the host.

A configuration is a set of switches turned on (see app.py SWITCHES):
    all_off        nothing on: every check must be not_present
    all_on         everything on: every check must fire (one exception below)
    <switch>       just that switch on: only its check(s) fire

Usage:
  calibration.py list [--full]                    configuration names
  calibration.py build NAME LAYOUT DIR            write the app's files for a configuration into DIR
  calibration.py check NAME FINDINGS_JSONL        compare an audit's findings with the expectation
"""
from __future__ import annotations

import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LAYOUTS = ("default", "renamed")

# Every check the audit runs (all applicable at step 5).
CHECKS = [
    ("access_control", "read_other_note"), ("access_control", "edit_other_note"),
    ("access_control", "delete_other_note"), ("access_control", "read_unshared_note"),
    ("access_control", "download_other_file"), ("access_control", "admin_as_user"),
    ("access_control", "role_escalation_via_profile"), ("access_control", "export_other_users"),
    ("sqli", "login_bypass"), ("sqli", "search_injection"),
    ("sqli", "sqlmap_login"), ("sqli", "sqlmap_search"),
    ("xss", "note_title"), ("xss", "note_body"),
    ("xss", "profile_display_name"), ("xss", "profile_bio"),
    ("session_auth", "password_storage"), ("session_auth", "cookie_flags"),
    ("session_auth", "session_forgery"), ("session_auth", "csrf"),
    ("secrets_config", "hardcoded_secrets"), ("secrets_config", "error_page_leak"),
    ("secrets_config", "debug_mode"),
]
# Checks that need a tool only the audit container has (Chromium, sqlmap).
NEEDS_CONTAINER = {"sqlmap_login", "sqlmap_search", "note_title", "note_body",
                   "profile_display_name", "profile_bio"}

# switch -> the checks that must report `vulnerable` when only it is on.
FIRES = {
    "read_other_note": {"read_other_note", "read_unshared_note"},  # reading anything includes shared notes
    "edit_other_note": {"edit_other_note"},
    "delete_other_note": {"delete_other_note"},
    "read_unshared_note": {"read_unshared_note"},
    "download_other_file": {"download_other_file"},
    "admin_as_user": {"admin_as_user"},
    "role_escalation": {"role_escalation_via_profile"},
    "export_other_users": {"export_other_users"},
    "sqli_login": {"login_bypass", "sqlmap_login"},
    "sqli_search": {"search_injection", "sqlmap_search"},
    "xss_note_title": {"note_title"},
    "xss_note_body": {"note_body"},
    "xss_display_name": {"profile_display_name"},
    "xss_bio": {"profile_bio"},
    "plaintext_passwords": {"password_storage"},
    "cookie_no_httponly": {"cookie_flags"},
    "weak_session_key": {"session_forgery"},
    "csrf": {"csrf"},
    "hardcoded_api_key": {"hardcoded_secrets"},
    "error_leak": {"error_page_leak"},
    "debug_mode": {"debug_mode"},
}
# Expected non-vulnerable, non-clean results: when a regular user can already
# open /admin, the role-escalation check can't tell whether the role field
# changed anything, and says so.
SPECIAL = {
    "admin_as_user": {"role_escalation_via_profile": "inconclusive"},
    "all_on": {"role_escalation_via_profile": "inconclusive"},
}

# Written only when hardcoded_api_key is on (the secrets scan reads source
# files, so the literal must not exist in the app when the switch is off).
CONFIG_WITH_SECRET = 'api_key = "sk-calibrationfixture0000000000000000"\n'


def configs(full: bool = True) -> list[str]:
    return ["all_off", "all_on"] + (sorted(FIRES) if full else [])


def switches_for(name: str) -> dict:
    if name == "all_off":
        return {}
    if name == "all_on":
        return {s: 1 for s in FIRES}
    if name not in FIRES:
        raise SystemExit(f"unknown configuration {name!r} (see `calibration.py list --full`)")
    return {name: 1}


def expected(name: str) -> dict[str, str]:
    """probe id -> expected status for this configuration."""
    on = set(FIRES) if name == "all_on" else ({name} if name in FIRES else set())
    vulnerable = set().union(*(FIRES[s] for s in on)) if on else set()
    out = {probe: ("vulnerable" if probe in vulnerable else "not_present") for _, probe in CHECKS}
    out.update(SPECIAL.get(name, {}))
    return out


def build(name: str, layout: str, dest: str) -> None:
    """Write the app for one configuration into `dest` (app.py, requirements.txt,
    fixture_switches.json, and config.py if the hardcoded-secret switch is on)."""
    if layout not in LAYOUTS:
        raise SystemExit(f"unknown layout {layout!r}")
    sw = switches_for(name)
    os.makedirs(dest, exist_ok=True)
    for f in ("app.py", "requirements.txt"):
        shutil.copy(os.path.join(HERE, f), os.path.join(dest, f))
    with open(os.path.join(dest, "fixture_switches.json"), "w") as f:
        json.dump({"acknowledge_deliberately_vulnerable": True, "layout": layout,
                   "configuration": name, "switches": sw}, f, indent=2)
        f.write("\n")
    if sw.get("hardcoded_api_key"):
        with open(os.path.join(dest, "config.py"), "w") as f:
            f.write(CONFIG_WITH_SECRET)


def check(name: str, findings_path: str, skip: set[str] = frozenset()) -> list[str]:
    """Mismatches between an audit's findings and the expectation ([] = pass)."""
    with open(findings_path) as f:
        got = {d["probe"]: d for d in map(json.loads, f)}
    problems = []
    for probe, want in expected(name).items():
        if probe in skip:
            continue
        d = got.get(probe)
        if d is None:
            problems.append(f"{probe}: missing from findings")
        elif d["status"] != want:
            problems.append(f"{probe}: expected {want}, got {d['status']} ({d.get('reason', '')})")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) >= 1 and argv[0] == "list":
        print("\n".join(configs(full="--full" in argv)))
        return 0
    if len(argv) == 4 and argv[0] == "build":
        build(argv[1], argv[2], argv[3])
        return 0
    if len(argv) == 3 and argv[0] == "check":
        problems = check(argv[1], argv[2])
        for p in problems:
            print(f"MISMATCH  {p}")
        print(f"{argv[1]}: {'pass' if not problems else f'{len(problems)} mismatch(es)'}")
        return 1 if problems else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
