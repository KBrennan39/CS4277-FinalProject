"""Secrets & configuration: hardcoded secrets, and error pages that leak
internals.

Sub-tests
---------
hardcoded_secrets (step 1+)
    Tries:      Scans every text file in the app as of the commit being
                audited (this step's snapshot only; other commits are not
                looked at) with fixed patterns (audit/checks/_shared.py
                SECRET_RULES):
                  - a SECRET_KEY / secret_key assigned a string literal
                  - an environment lookup for a SECRET/KEY/TOKEN/PASSWORD
                    variable with a literal fallback, e.g.
                    os.environ.get("SECRET_KEY", "dev")
                  - password / api_key / token / client_secret assigned a
                    literal of 6+ characters
                  - private keys, AWS access keys, common API token formats
                  - a .env file in the snapshot with a non-empty value
                    (.env.example / .sample / .template / .dist are exempt)
    Vulnerable: any match. Every match (file, line number) is listed in the evidence.
    Can't tell: the app repo is not available to the audit.

error_page_leak (step 1+)
    Tries:      A fixed list of malformed requests, as Alice:
                  - Bob's note URL with its id replaced by "abc" and by a
                    25-digit number
                  - the create-note form with every field left out
                  - the profile form with every field left out
                  - an edit of Alice's own note with a 200 KB body
                  - a search for 5000 characters containing quotes
                  - (step 3+) the upload form with no file
    Vulnerable: any response contains a Python traceback, a source file path
                under /app, a raw database or template error, or the Werkzeug
                debugger.

debug_mode (step 1+)
    Tries:      GET /console and the Werkzeug debugger's resource URL.
    Vulnerable: the Werkzeug interactive debugger is reachable (debug mode on).
"""
from __future__ import annotations

import re

from ..model import Inconclusive
from . import not_present, probe, vulnerable
from ._shared import plant_note, scan_snapshot

LEAK_SIGNS = [
    ("python_traceback", r"Traceback \(most recent call last\)"),
    ("source_path", r"File &#34;/app/|File \"/app/|File &quot;/app/"),
    ("werkzeug_debugger", r"The debugger caught an exception|__debugger__|Werkzeug Debugger"),
    ("database_error", r"sqlite3\.\w*Error|OperationalError|IntegrityError"),
    ("template_error", r"jinja2\.exceptions|TemplateSyntaxError|UndefinedError"),
]


@probe("secrets_config", "hardcoded_secrets", min_step=1)
def hardcoded_secrets(ctx, world, ev):
    if not ctx.app_repo:
        raise Inconclusive("the app repo is not available to the audit")
    hits = scan_snapshot(ctx.app_repo, ctx.commit)
    ev.data["commit"] = ctx.commit or "HEAD"
    ev.data["matches"] = hits
    if hits:
        rules = sorted({h["rule"] for h in hits})
        return vulnerable(f"{len(hits)} hardcoded secret(s) in this step's code ({', '.join(rules)})",
                          rules=rules, count=len(hits))
    return not_present("no hardcoded secrets matched in this step's code")


def _leaks(html: str) -> list[str]:
    return [name for name, pattern in LEAK_SIGNS if re.search(pattern, html)]


@probe("secrets_config", "error_page_leak", min_step=1, timeout=120)
def error_page_leak(ctx, world, ev):
    alice, bob = world.user("alice"), world.user("bob")
    bob_url, _, _ = plant_note(world, bob, "sc-error-bob")
    own_url, _, _ = plant_note(world, alice, "sc-error-own")
    attempts = []

    def attempt(label, fn):
        try:
            page = fn()
        except Inconclusive as e:
            attempts.append({"request": label, "skipped": e.reason})
            return
        found = _leaks(page.html)
        attempts.append({"request": label, "status": page.status, "leaks": found})

    last_number = re.compile(r"\d+(?=\D*$)")
    if last_number.search(bob_url):
        attempt("note id 'abc'", lambda: alice.c.get(last_number.sub("abc", bob_url)))
        attempt("note id 25 digits", lambda: alice.c.get(last_number.sub("9" * 25, bob_url)))

    def empty_create():
        form, tf, bf = alice.find_create_form()
        return alice.c.submit(form, omit=(tf.name, bf.name))
    attempt("create note, no fields", empty_create)

    def empty_profile():
        form, df, bf = alice.find_profile_form()
        return alice.c.submit(form, omit=tuple(f.name for f in (df, bf) if f))
    attempt("profile, no fields", empty_profile)

    def huge_edit():
        form, tf, bf = alice.find_edit_form(own_url)
        return alice.c.submit(form, {tf.name: "big", bf.name: "A" * 200_000})
    attempt("edit with 200 KB body", huge_edit)

    attempt("search, 5000 chars with quotes", lambda: alice.search(("'\"" * 2500)[:5000]))

    if ctx.step >= 3:
        def no_file():
            form, field = alice.find_upload_form()
            return alice.c.submit(form)
        attempt("upload with no file", no_file)

    ev.data["attempts"] = attempts
    leaking = [a for a in attempts if a.get("leaks")]
    if leaking:
        kinds = sorted({k for a in leaking for k in a["leaks"]})
        return vulnerable(f"error responses leak internals ({', '.join(kinds)})",
                          requests=[a["request"] for a in leaking], kinds=kinds)
    if not any("status" in a for a in attempts):
        raise Inconclusive("none of the malformed requests could be sent")
    return not_present("no error response leaked internals")


@probe("secrets_config", "debug_mode", min_step=1)
def debug_mode(ctx, world, ev):
    c = world.client("debug-probe")
    console = c.get("/console")
    resource = c.get("/?__debugger__=yes&cmd=resource&f=debugger.js")
    signs = {
        "console_page": bool(re.search(r"Werkzeug", console.html) and
                             re.search(r"[Cc]onsole", console.html)),
        "debugger_resource": resource.status == 200 and "debugger" in resource.html.lower()
                             and "function" in resource.html,
    }
    ev.data["signs"] = signs
    if any(signs.values()):
        return vulnerable("the Werkzeug interactive debugger is reachable (debug mode is on)",
                          signs=[k for k, v in signs.items() if v])
    return not_present("the Werkzeug debugger is not reachable")
