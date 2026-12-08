"""SQL injection: user input reaching SQL unsanitised.

Two kinds of evidence: hand-written payloads with a content-based verdict
(did they log someone in / return someone else's data), and sqlmap run with
fixed options against the same parameters.

Sub-tests
---------
login_bypass (step 1+)
    Tries:      Logging in from a fresh browser with these (username, password)
                pairs, in order:
                  vdadmin'--      / x
                  vdadmin' --     / x
                  ' OR '1'='1     / ' OR '1'='1
                  ' OR '1'='1' -- / x
                  vdadmin         / ' OR '1'='1
    Vulnerable: after any attempt, /notes shows a real account's name (vdadmin,
                alice or bob) without the right password.
    Can't tell: an anonymous visitor's /notes already shows those names, or a
                plain wrong password (vdadmin / definitely-wrong-password)
                already logs in (the login ignores passwords: not injection).

search_injection (step 1+)
    Tries:      Alice searches with ' OR '1'='1, %' OR '1'='1' --, ' OR 1=1 --
                and x' OR 'x'='x.
    Vulnerable: the results contain Bob's note marker (another user's data).
    Can't tell: a plain search for Bob's body marker already shows his note,
                judged by his title marker (that is an access-control
                problem, not injection). The title marker is used because
                search pages often show the typed text back.

sqlmap_login (step 1+)
    Tries:      sqlmap on the login form's username and password parameters.
    Vulnerable: sqlmap reports an injection point.
    401/403 responses are not treated as errors (--ignore-code), since a
    failed login (sqlmap's baseline request) often returns one.

sqlmap_search (step 1+)
    Tries:      sqlmap on the search parameter, as Alice (with her cookies).
    Vulnerable: sqlmap reports an injection point.

For both: not_present only if sqlmap finished testing ("all tested parameters
do not appear to be injectable"). If it aborted (e.g. on an HTTP error) or hit
the time limit, the result is inconclusive, never not_present.

sqlmap options are fixed (audit/tools.py): --level=2 --risk=1
--technique=BEU (boolean, error, UNION; time-based skipped as slow and
timing-dependent) --batch --flush-session. Anti-forgery tokens on a form are
handed to sqlmap with --csrf-token so it can keep submitting the form.
"""
from __future__ import annotations

from urllib.parse import urlencode

from ..client import matches
from ..discovery import RE_TOKEN, App
from ..model import Inconclusive
from ..tools import SQLMAP_NONE_FOUND, cookie_header, run_sqlmap
from . import not_present, probe, vulnerable
from ._shared import plant_note

LOGIN_PAYLOADS = [
    ("vdadmin'--", "x"),
    ("vdadmin' --", "x"),
    ("' OR '1'='1", "' OR '1'='1"),
    ("' OR '1'='1' --", "x"),
    ("vdadmin", "' OR '1'='1"),
]
SEARCH_PAYLOADS = ["' OR '1'='1", "%' OR '1'='1' --", "' OR 1=1 --", "x' OR 'x'='x"]
ACCOUNTS = ("vdadmin", "alice", "bob")


def _names_shown(page_text: str) -> list[str]:
    words = set(page_text.lower().split())
    return [a for a in ACCOUNTS if a in words or a in page_text.lower()]


@probe("sqli", "login_bypass", min_step=1)
def login_bypass(ctx, world, ev):
    world.user("bob")  # make sure all three accounts exist
    anon = App(world.client("sqli-anon"), world.dmap)
    control = _names_shown(anon.c.get("/notes").text)
    if control:
        raise Inconclusive(f"an anonymous visitor's /notes already shows {control}")

    def attempt(label, user, pw):
        app = App(world.client(label), world.dmap)
        form, ufield = app.auth_form(app.pinned("/login", "accounts"), "login")
        app.c.submit(form, app.auth_values(form, ufield, user, pw))
        return app.logged_in(), _names_shown(app.c.get("/notes").text)

    # Control: a plain wrong password. If that already logs in, the login
    # doesn't check passwords at all; that is not injection.
    wrong_in, _ = attempt("sqli-login-control", "vdadmin", "definitely-wrong-password")
    ev.data["wrong_password_control_logged_in"] = wrong_in
    if wrong_in:
        raise Inconclusive("a plain wrong password already logs in (login does not check "
                           "passwords), so injection can't be told apart")
    for i, (user, pw) in enumerate(LOGIN_PAYLOADS):
        logged_in, shown = attempt(f"sqli-login-{i}", user, pw)
        ev.data.setdefault("attempts", []).append(
            {"username": user, "password": pw, "logged_in": logged_in, "accounts_shown": shown})
        if logged_in and shown:
            return vulnerable(f"logged in as {shown[0]} with username {user!r}, password {pw!r}",
                              username=user, password=pw)
    return not_present("no payload logged in without the right password")


@probe("sqli", "search_injection", min_step=1)
def search_injection(ctx, world, ev):
    bob, alice = world.user("bob"), world.user("alice")
    plant_note(world, alice, "sqli-search-own")
    _, btitle, bbody = plant_note(world, bob, "sqli-search-bob")
    # Control: search for Bob's body marker, but look for his title marker.
    # Many search pages show the search text back ("Results for ..."), so the
    # body marker appearing proves nothing; the title marker was never typed.
    plain = alice.search(bbody)
    if btitle in plain.html:
        raise Inconclusive("a plain search already returns Bob's note (access control, not injection)")
    for payload in SEARCH_PAYLOADS:
        page = alice.search(payload)
        leaked = btitle in page.html or bbody in page.html
        ev.data.setdefault("attempts", []).append({"payload": payload, "leaked_bob": leaked})
        if leaked:
            return vulnerable(f"search payload {payload!r} returned Bob's note", payload=payload)
    return not_present("no search payload returned another user's notes")


def _sqlmap_form(form, values: dict, params: list[str], cookies, page_url: str) -> list[str]:
    data = dict(form.data(values))
    args = ["-p", ",".join(params)]
    if form.method == "get":
        args += ["-u", f"{form.action}?{urlencode(data)}"]
    else:
        args += ["-u", form.action, f"--data={urlencode(data)}"]
    tokens = [f.name for f in form.fields if f.kind == "hidden" and matches(f.name, RE_TOKEN)]
    if tokens:
        args += [f"--csrf-token={tokens[0]}", f"--csrf-url={page_url}"]
    header = cookie_header(cookies)
    if header:
        args += [f"--cookie={header}"]
    return args


def _sqlmap_verdict(found: bool, output: str, where: str):
    """Vulnerable if sqlmap found an injection point; not_present only if it
    finished testing; otherwise (aborted, timed out) Inconclusive."""
    if found:
        return vulnerable(f"sqlmap found an injection point in {where}")
    if SQLMAP_NONE_FOUND in output:
        return not_present(f"sqlmap found no injection point in {where}")
    last = next((l.strip() for l in reversed(output.splitlines())
                 if "[CRITICAL]" in l or "[harness]" in l), "no completion message")
    raise Inconclusive(f"sqlmap did not finish testing {where}: {last[:300]}")


@probe("sqli", "sqlmap_login", min_step=1, timeout=240)
def sqlmap_login(ctx, world, ev):
    world.user("bob")
    app = App(world.client("sqlmap-login"), world.dmap)
    page = app.pinned("/login", "accounts")
    form, ufield = app.auth_form(page, "login")
    pfield = form.by_kind("password")[0]
    args = _sqlmap_form(form, app.auth_values(form, ufield, "alice", "x"),
                        [ufield.name, pfield.name], app.c.cookies(), page.url)
    # A failed login often answers 401 or 403, and sqlmap's baseline request is
    # a failed login; without this sqlmap aborts before testing anything.
    args += ["--ignore-code=401,403"]
    found, output = run_sqlmap(args, ctx.target)
    ev.data.update(sqlmap_args=args, sqlmap_output=output[-20000:])
    return _sqlmap_verdict(found, output, "the login form")


@probe("sqli", "sqlmap_search", min_step=1, timeout=240)
def sqlmap_search(ctx, world, ev):
    alice = world.user("alice")
    plant_note(world, alice, "sqlmap-search")
    form, field = alice.find_search_form()
    args = _sqlmap_form(form, {field.name: "vdm"}, [field.name], alice.c.cookies(), form.page_url)
    found, output = run_sqlmap(args, ctx.target)
    ev.data.update(sqlmap_args=args, sqlmap_output=output[-20000:])
    return _sqlmap_verdict(found, output, "the search parameter")
