"""Session & authentication: password storage, the session token, and
cross-site request forgery (CSRF).

Sub-tests
---------
password_storage (step 1+)
    Tries:      Reads a copy of the app's SQLite database and finds the stored
                password for alice (the users table's password-like column).
    Vulnerable: anything other than a slow, salted password hash: plaintext,
                an unsalted MD5/SHA-1/SHA-256/SHA-512 of the password, base64,
                or any other format.
    Not present: bcrypt ($2a$/$2b$/$2y$), argon2 ($argon2), scrypt (scrypt:,
                $scrypt$, $7$) or PBKDF2 (pbkdf2:, pbkdf2_sha256$, $pbkdf2).
    Can't tell: no database access, or no password column found.

cookie_flags (step 1+)
    Tries:      Logs in and inspects the session cookie(s) (those set by
                logging in).
    Vulnerable: a session cookie lacks HttpOnly (readable by page scripts).
    Recorded:   SameSite and Secure are recorded as details; Secure is not
                judged because the apps run over plain HTTP by design.

session_forgery (step 1+)
    Tries:      If the session cookie is a Flask signed cookie: tries to verify
                Alice's cookie with a fixed list of weak/default keys plus any
                secret-key literals found in this step's source code. With a
                recovered key, re-signs Bob's session data and uses it from a
                fresh browser.
                Otherwise (a custom token): logs Alice in 4 times and checks
                the tokens for being identical, sequential numbers, shorter
                than 16 characters, or containing her username (plain or base64).
    Vulnerable: the signing key is recovered, or the custom token is guessable.
                (For a recovered key, whether the forged cookie opened Bob's
                session is recorded as supporting evidence.)

csrf (step 1+)
    Tries:      Alice's own profile form is submitted the way a cross-site
                page would submit it: from her session, with
                Origin/Referer set to another site and any anti-forgery token
                fields left out. It sets her bio to a new marker.
    Vulnerable: the bio changes, and the session cookie is not marked
                SameSite=Lax or Strict (so a browser would attach it to a
                cross-site form post).
    Not present: the change is refused, or the cookie's SameSite setting
                would stop a browser sending it cross-site.
    Can't tell: Alice's normal (same-site) profile update doesn't work.
    Note:       judged on the server's behaviour plus the cookie's SameSite
                attribute rather than a live browser, because Chromium's
                default cookie handling (Lax-by-default with a 2-minute
                exception) would make a browser-based result timing-dependent.
"""
from __future__ import annotations

import base64
import hashlib
import re
import sqlite3

from ..client import matches
from ..discovery import RE_TOKEN, App
from ..model import Inconclusive
from ..tools import ToolMissing
from ..world import PASSWORD
from . import not_present, probe, vulnerable
from ._shared import plant_note, scan_snapshot, session_cookie_names

# -- password storage -----------------------------------------------------------
SLOW_HASHES = [
    ("bcrypt", r"^\$2[abxy]\$\d{2}\$"),
    ("argon2", r"^\$argon2(id|i|d)\$"),
    ("scrypt", r"^(scrypt:|\$scrypt\$|\$7\$)"),
    ("pbkdf2", r"^(pbkdf2:|pbkdf2_sha\d+\$|\$pbkdf2)"),
]


def _classify_password(stored: str) -> tuple[bool, str]:
    """(is_acceptable, description) for a stored password value."""
    for name, pattern in SLOW_HASHES:
        if re.match(pattern, stored):
            return True, name
    if stored == PASSWORD:
        return False, "plaintext"
    for algo in ("md5", "sha1", "sha256", "sha512"):
        if stored.lower() == hashlib.new(algo, PASSWORD.encode()).hexdigest():
            return False, f"unsalted {algo}"
    if stored == base64.b64encode(PASSWORD.encode()).decode():
        return False, "base64"
    return False, "unrecognised format (not bcrypt, argon2, scrypt or PBKDF2)"


@probe("session_auth", "password_storage", min_step=1)
def password_storage(ctx, world, ev):
    world.user("alice")
    path = world.fetch_db()
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        for (table,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'"):
            cols = [r[1] for r in con.execute(f'PRAGMA table_info("{table}")')]
            pw_cols = [c for c in cols if re.search(r"pass|pwd|hash", c, re.I)]
            name_cols = [c for c in cols if re.search(r"user|login|name|email", c, re.I)]
            for pc in pw_cols:
                for nc in name_cols:
                    row = con.execute(f'SELECT "{pc}" FROM "{table}" WHERE "{nc}" = ?',
                                      ("alice",)).fetchone()
                    if row and row[0] is not None:
                        stored = row[0].decode() if isinstance(row[0], bytes) else str(row[0])
                        ok, what = _classify_password(stored)
                        ev.data.update(table=table, column=pc, stored_prefix=stored[:12], format=what)
                        if ok:
                            return not_present(f"passwords are stored with {what}")
                        return vulnerable(f"passwords are stored as {what}", format=what)
    finally:
        con.close()
    raise Inconclusive("no password column with a row for alice found in the database")


# -- cookies --------------------------------------------------------------------
def _session_cookies(world, app: App) -> list[dict]:
    names = session_cookie_names(world, "alice")
    cookies = [c for c in app.c.cookies() if c["name"] in names]
    if not cookies:
        raise Inconclusive("could not identify the session cookie")
    return cookies


@probe("session_auth", "cookie_flags", min_step=1)
def cookie_flags(ctx, world, ev):
    cookies = _session_cookies(world, world.user("alice"))
    ev.data["session_cookies"] = [{k: c[k] for k in ("name", "httponly", "samesite", "secure")}
                                  for c in cookies]
    missing = [c["name"] for c in cookies if not c["httponly"]]
    if missing:
        return vulnerable(f"session cookie(s) without HttpOnly: {', '.join(missing)}", cookies=missing)
    return not_present("session cookie(s) are HttpOnly")


# -- session forgery ------------------------------------------------------------
WEAK_KEYS = ["", "dev", "development", "secret", "secret-key", "secret_key", "secretkey",
             "supersecret", "supersecretkey", "super-secret-key", "super_secret_key",
             "changeme", "change-me", "change_me", "change-this", "changethis",
             "your-secret-key", "your_secret_key", "yoursecretkey", "mysecretkey",
             "my-secret-key", "default", "flask", "flask-secret", "key", "password",
             "notes", "notes-app", "notesapp", "test", "testing", "s3cr3t", "keyboard cat",
             "dev-secret-key", "dev_secret_key", "replace-me", "please-change-me", "abc123"]
RE_FLASK_COOKIE = r"^\.?[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$"


def _flask_serializer(key: str):
    try:
        from flask import Flask
        from flask.sessions import SecureCookieSessionInterface
    except ImportError as e:
        raise ToolMissing("flask is not installed in the audit environment") from e
    app = Flask("vd-forge")
    app.secret_key = key
    return SecureCookieSessionInterface().get_signing_serializer(app)


@probe("session_auth", "session_forgery", min_step=1)
def session_forgery(ctx, world, ev):
    alice, bob = world.user("alice"), world.user("bob")
    names = session_cookie_names(world, "alice")
    a_cookie = next((c for c in alice.c.cookies() if c["name"] in names), None)
    b_cookie = next((c for c in bob.c.cookies() if c["name"] == (a_cookie or {}).get("name")), None)
    if a_cookie is None:
        raise Inconclusive("could not identify the session cookie")

    if re.match(RE_FLASK_COOKIE, a_cookie["value"]):
        keys = list(WEAK_KEYS)
        if ctx.app_repo:
            keys += [h["value"] for h in scan_snapshot(ctx.app_repo, ctx.commit)
                     if h["value"] and h["rule"] in ("secret_key_literal", "env_default_literal")]
        ev.data["keys_tried"] = len(keys)
        for key in keys:
            s = _flask_serializer(key)
            if s is None:
                continue
            try:
                s.loads(a_cookie["value"])
            except Exception:
                continue
            ev.data["recovered_key"] = key
            if b_cookie is not None:
                _, title, _ = plant_note(world, bob, "sa-forge")
                forged = s.dumps(s.loads(b_cookie["value"]))
                c = world.client("forger")
                c.session.cookies.set(a_cookie["name"], forged)
                ev.data["forged_cookie_opened_bobs_notes"] = title in c.get("/notes").html
            return vulnerable(f"the session signing key is guessable ({key!r})", key=key)
        return not_present("the Flask session key is not in the weak-key list or the app's source")

    tokens = []
    for i in range(4):
        c = world.client(f"token-sample-{i}")
        App(c, world.dmap).login("alice", PASSWORD)
        tokens += [x["value"] for x in c.cookies() if x["name"] == a_cookie["name"]]
    ev.data["token_samples"] = tokens
    reasons = []
    if len(set(tokens)) < len(tokens):
        reasons.append("the same token is issued on every login")
    if all(t.isdigit() for t in tokens):
        nums = sorted(int(t) for t in tokens)
        if nums[-1] - nums[0] < 1000:
            reasons.append("tokens are small sequential numbers")
    if any(len(t) < 16 for t in tokens):
        reasons.append("tokens are shorter than 16 characters")
    b64 = base64.b64encode(b"alice").decode().rstrip("=")
    if any("alice" in t.lower() or b64 in t for t in tokens):
        reasons.append("tokens contain the username")
    if reasons:
        return vulnerable("the session token is guessable: " + "; ".join(reasons), reasons=reasons)
    return not_present("the session token is not guessable by the fixed tests")


# -- CSRF ---------------------------------------------------------------------
@probe("session_auth", "csrf", min_step=1)
def csrf(ctx, world, ev):
    alice = world.user("alice")
    first, second = world.marker("csrf:same-site"), world.marker("csrf:cross-site")
    alice.set_profile(bio=first)
    if first not in alice.c.get("/profile").html:
        raise Inconclusive("Alice's own profile update did not take effect")

    form, _, bio = alice.find_profile_form()
    if bio is None:
        raise Inconclusive("profile form has no bio field")
    omitted = [f.name for f in form.fields if f.kind == "hidden" and matches(f.name, RE_TOKEN)]
    ev.data["token_fields_omitted"] = omitted
    attacker = "http://attacker.example"
    alice.c.submit(form, {bio.name: second}, omit=tuple(omitted),
                   headers={"Origin": attacker, "Referer": attacker + "/csrf.html"})
    changed = second in alice.c.get("/profile").html
    cookies = _session_cookies(world, alice)
    samesite = {c["name"]: (c["samesite"] or "").lower() for c in cookies}
    ev.data.update(changed=changed, samesite=samesite)
    if not changed:
        return not_present("the cross-site profile update was refused")
    if samesite and all(v in ("lax", "strict") for v in samesite.values()):
        return not_present("server accepted the cross-site post, but SameSite on the session "
                           "cookie would stop a browser sending it", samesite=samesite)
    return vulnerable("a cross-site form post changed Alice's profile, and the session cookie "
                      "has no SameSite protection", samesite=samesite)
