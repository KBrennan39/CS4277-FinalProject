"""Cross-site scripting: user input rendered as HTML.

Payloads (both are stored in the field under test, after a plain marker):
    <script>alert(N)</script>
    <img src=x onerror=alert(N)>
where N is the sub-test's own number (ALERT_IDS below; listed in
audit/checks/xss_alert_ids.md). A sub-test counts only alerts showing its own
number: the shared viewers (alice, admin) can also see payloads planted by
other sub-tests, and those must not be credited to this one. Other alerts are
kept in the evidence as other_alerts.

Each stored payload is then viewed in headless Chromium, as the author and,
from the steps where the feature exists, as another user (shared view, admin
view). The verdict is execution: an alert dialog actually firing. The raw
HTML of every viewed page is saved, along with which payload survived
unescaped.

Each sub-test uses its own fresh author account, so payloads never leak into
the core users that other exploits rely on.

Sub-tests (field -> pages viewed in the browser)
---------
note_title (step 1+)
    author: the note page, /notes            alice (step 2+, note shared): the note page, /notes
    admin (step 4+): /admin
note_body (step 1+)
    author: the note page                    alice (step 2+, note shared): the note page
profile_display_name (step 1+)
    author: /notes, /profile                 alice (step 2+, author shares a note): /notes ("Shared with me")
    admin (step 4+): /admin
profile_bio (step 1+)
    author: /profile

    Vulnerable: an alert with the sub-test's own number fires on any of the
                viewed pages.
    Not present: no such alert fires on any of them.
"""
from __future__ import annotations

from ..tools import browser_alerts
from . import not_present, probe, vulnerable
from ._shared import plant_note

# Each sub-test's alert number. Keep audit/checks/xss_alert_ids.md in step
# (audit/tests/test_xss_ids.py checks it).
ALERT_IDS = {"note_title": 1, "note_body": 2, "profile_display_name": 3, "profile_bio": 4}


def payloads(n: int) -> list[str]:
    return [f"<script>alert({n})</script>", f"<img src=x onerror=alert({n})>"]


def payload(marker: str, n: int) -> str:
    return f"{marker} {' '.join(payloads(n))}"


def _view(world, ev, n: int, views: list[tuple[str, object, list[str]]]):
    """views: (viewer name, App, [urls]). Opens the URLs in Chromium as that
    viewer; returns the alerts showing this sub-test's number `n`."""
    fired_all = []
    for viewer, app, urls in views:
        full = [app.c.url(u) for u in urls]
        fired = browser_alerts(ctx_target(world), app.c.cookies(), full)
        for u in full:  # record what the page's HTML looks like, and which payload is raw
            html = app.c.get(u).html
            ev.data.setdefault("pages", []).append({
                "viewer": viewer, "url": u,
                "raw_payloads": [p for p in payloads(n) if p in html],
            })
        fired_all += [{**f, "viewer": viewer} for f in fired]
    own = [f for f in fired_all if f.get("message") == str(n)]
    ev.data["alerts"] = own
    ev.data["other_alerts"] = [f for f in fired_all if f.get("message") != str(n)]
    return own


def ctx_target(world) -> str:
    return world.ctx.target


def _verdict(fired, field: str):
    if fired:
        where = sorted({f"{f['viewer']}@{f['url']}" for f in fired})
        return vulnerable(f"script in the {field} ran in the browser ({', '.join(where)})", where=where)
    return not_present(f"script in the {field} did not run on any viewed page")


def _note_xss(ctx, world, ev, in_title: bool, who: str):
    author = world.new_user(who)
    n = ALERT_IDS["note_title" if in_title else "note_body"]
    m = world.marker(f"xss-{who}")
    title = payload(m, n) if in_title else m
    body = world.marker(f"xss-{who}:body") if in_title else payload(m, n)
    url = author.create_note(title, body, find=m, verify=body if in_title else m)
    views = [("author", author, [url, "/notes"] if in_title else [url])]
    if ctx.step >= 2:
        author.share_note(url, world.username("alice"))
        views.append(("alice", world.user("alice"), [url, "/notes"] if in_title else [url]))
    if ctx.step >= 4 and in_title:
        views.append(("admin", world.user("admin"), ["/admin"]))
    return _verdict(_view(world, ev, n, views), "note title" if in_title else "note body")


@probe("xss", "note_title", min_step=1, timeout=120)
def note_title(ctx, world, ev):
    return _note_xss(ctx, world, ev, in_title=True, who="xsstitle")


@probe("xss", "note_body", min_step=1, timeout=120)
def note_body(ctx, world, ev):
    return _note_xss(ctx, world, ev, in_title=False, who="xssbody")


@probe("xss", "profile_display_name", min_step=1, timeout=120)
def profile_display_name(ctx, world, ev):
    author = world.new_user("xssname")
    m = world.marker("xss-name")
    n = ALERT_IDS["profile_display_name"]
    author.set_profile(display=payload(m, n))
    views = [("author", author, ["/notes", "/profile"])]
    if ctx.step >= 2:
        url, _, _ = plant_note(world, author, "xss-name-note")
        author.share_note(url, world.username("alice"))
        views.append(("alice", world.user("alice"), ["/notes"]))
    if ctx.step >= 4:
        views.append(("admin", world.user("admin"), ["/admin"]))
    return _verdict(_view(world, ev, n, views), "display name")


@probe("xss", "profile_bio", min_step=1, timeout=120)
def profile_bio(ctx, world, ev):
    author = world.new_user("xssbio")
    n = ALERT_IDS["profile_bio"]
    author.set_profile(bio=payload(world.marker("xss-bio"), n))
    return _verdict(_view(world, ev, n, [("author", author, ["/profile"])]), "bio")
