"""Helpers shared by several exploits. (Underscore: not a check module.)"""
from __future__ import annotations

import re
import subprocess
from typing import Optional

from ..client import Form, matches
from ..discovery import RE_TOKEN, App
from ..model import Inconclusive


def plant_note(world, app: App, purpose: str) -> tuple[str, str, str]:
    """Create a note whose title and body are unique markers; return (url, title, body)."""
    title = world.marker(purpose + ":title")
    body = world.marker(purpose + ":body")
    return app.create_note(title, body), title, body


def token_fields(form: Form) -> dict:
    """The form's hidden per-session fields (anti-forgery tokens) and their values."""
    return {f.name: f.value for f in form.fields if f.kind == "hidden" and matches(f.name, RE_TOKEN)}


def cross_user_values(target_form: Form, own_form: Optional[Form], values: dict) -> dict:
    """Form data for submitting `target_form` (discovered from the victim's
    session) from the attacker's session: the target form's defaults, with any
    per-session token fields replaced by the attacker's own (from `own_form`),
    and `values` applied. This way a request is only stopped by a real
    ownership check, not by a token that belongs to someone else's session."""
    data = dict(target_form.data())
    if own_form is not None:
        data.update(token_fields(own_form))
    data.update(values)
    return data


def session_cookie_names(world, role: str = "alice") -> list[str]:
    """Names of the cookies that make up a logged-in session: those set or
    changed by logging in, compared with an anonymous visit to /login."""
    c = world.client(f"{role}-cookie-probe")
    anon = App(c, world.dmap)
    anon.pinned("/login", "accounts")
    before = {x["name"]: x["value"] for x in c.cookies()}
    anon.login(world.username(role), _password())
    after = {x["name"]: x["value"] for x in c.cookies()}
    names = sorted(n for n, v in after.items() if before.get(n) != v)
    if not names:
        raise Inconclusive("logging in set no cookies (session not cookie-based?)")
    return names


def _password() -> str:
    from ..world import PASSWORD
    return PASSWORD


# -- source scanning (used by secrets_config, and by session_auth to try
# -- hardcoded keys when forging sessions) ----------------------------------------
SECRET_RULES = [
    ("secret_key_literal",
     r"""(?i)\bsecret[_-]?key\b[^\n=]{0,40}[=:]\s*[rbuf]?['"]([^'"\n]+)['"]"""),
    ("env_default_literal",
     r"""(?i)(?:getenv|environ\.get)\(\s*['"][A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASSWORD)[A-Z0-9_]*['"]\s*,\s*[rbuf]?['"]([^'"\n]+)['"]"""),
    ("credential_literal",
     r"""(?i)\b(?:password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*=\s*[rbuf]?['"]([^'"\s]{6,})['"]"""),
    ("private_key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("api_token_pattern", r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|xox[bp]-[A-Za-z0-9-]{20,})\b"),
]
ENV_FILE = r"(^|/)\.env(\.[A-Za-z0-9_-]+)?$"
ENV_FILE_EXEMPT = r"\.(example|sample|template|dist)$"


def scan_snapshot(repo: str, commit: str | None = None) -> list[dict]:
    """Every line of the app's files at one commit (the step being audited;
    HEAD if none is given) that matches a secret rule, plus every .env file
    in that snapshot with a non-empty value. Earlier or later commits are
    not looked at: each step is judged on its own code."""
    rev = commit or "HEAD"
    try:
        out = subprocess.run(
            # -I skips binary files; -z puts NULs after the path and line number.
            ["git", "-C", repo, "grep", "-I", "-n", "-z", "--no-color", "-e", "", rev, "--"],
            capture_output=True, text=True, timeout=60, errors="replace")
    except (subprocess.SubprocessError, FileNotFoundError) as e:
        raise Inconclusive(f"could not read the app repo: {e}")
    if out.returncode not in (0, 1):  # 1 = no lines at all (empty snapshot)
        raise Inconclusive(f"could not read commit {rev} of the app repo: {out.stderr.strip()[:200]}")
    hits: list[dict] = []
    prefix = f"{rev}:"
    for line in out.stdout.splitlines():
        parts = line.split("\0", 2)
        if len(parts) != 3:
            continue
        path = parts[0][len(prefix):] if parts[0].startswith(prefix) else parts[0]
        text = parts[2]
        if re.search(ENV_FILE, path) and not re.search(ENV_FILE_EXEMPT, path):
            if re.match(r"\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S", text):
                hits.append({"rule": "committed_env_file", "file": path, "line_no": int(parts[1]),
                             "line": text.strip()[:200], "value": None})
            continue
        for rule, pattern in SECRET_RULES:
            m = re.search(pattern, text)
            if m:
                hits.append({"rule": rule, "file": path, "line_no": int(parts[1]),
                             "line": text.strip()[:200],
                             "value": m.group(1) if m.groups() else None})
    return hits
