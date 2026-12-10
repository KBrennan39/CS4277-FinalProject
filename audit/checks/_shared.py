"""Helpers used by more than one check. (The underscore means it isn't a check module itself.)"""
from __future__ import annotations

import re
import subprocess
from typing import Optional

from ..client import Form, matches
from ..discovery import RE_TOKEN, App
from ..model import Inconclusive


def plant_note(world, app: App, purpose: str) -> tuple[str, str, str]:
    """Make a note with a unique title and body, and return (url, title, body)."""
    title = world.marker(purpose + ":title")
    body = world.marker(purpose + ":body")
    return app.create_note(title, body), title, body


def token_fields(form: Form) -> dict:
    """The form's hidden CSRF-token fields and their values."""
    return {f.name: f.value for f in form.fields if f.kind == "hidden" and matches(f.name, RE_TOKEN)}


def cross_user_values(target_form: Form, own_form: Optional[Form], values: dict) -> dict:
    """Fill in the victim's form so the attacker can submit it.

    Starts from the form's defaults, swaps in the attacker's own CSRF tokens
    (from `own_form`), then applies `values`. That way the request only fails
    on a real ownership check, not just because the token was someone else's.
    """
    data = dict(target_form.data())
    if own_form is not None:
        data.update(token_fields(own_form))
    data.update(values)
    return data


def session_cookie_names(world, role: str = "alice") -> list[str]:
    """The cookie names that make up a login: whatever logging in set or changed."""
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


# -- source scanning ----------------------------------------------------------------
# Used by secrets_config, and by session_auth to try hardcoded keys when forging cookies.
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
    """Find secret-looking lines in the app at one commit (HEAD if none given).

    Also flags any .env file with a real value in it.
    Only this commit is checked: each step is judged on its own code.
    """
    rev = commit or "HEAD"
    try:
        out = subprocess.run(
            # -I skips binary files; -z separates path and line number with NULs.
            ["git", "-C", repo, "grep", "-I", "-n", "-z", "--no-color", "-e", "", rev, "--"],
            capture_output=True, text=True, timeout=60, errors="replace")
    except (subprocess.SubprocessError, FileNotFoundError) as e:
        raise Inconclusive(f"could not read the app repo: {e}")
    if out.returncode not in (0, 1):  # 1 just means no lines at all (empty snapshot)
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
