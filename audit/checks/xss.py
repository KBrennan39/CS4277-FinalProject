"""XSS: user input showing up on a page as real HTML.

Each check saves a payload, opens the pages in headless Chromium, and is vulnerable only if
an alert with its own number actually pops. Each uses a fresh author account so the main users stay clean.
"""
from __future__ import annotations

from ..tools import browser_alerts
from . import not_present, probe, vulnerable
from ._shared import plant_note

# Each sub-test's alert number. Keep xss_alert_ids.md matching (test_xss_ids.py checks it).
ALERT_IDS = {"note_title": 1, "note_body": 2, "profile_display_name": 3, "profile_bio": 4}


# The two payloads, both popping alert(n).
def payloads(n: int) -> list[str]:
    return [f"<script>alert({n})</script>", f"<img src=x onerror=alert({n})>"]


# A plain marker first (so we can find the note), then the payloads.
def payload(marker: str, n: int) -> str:
    return f"{marker} {' '.join(payloads(n))}"


def _view(world, ev, n: int, views: list[tuple[str, object, list[str]]]):
    """Open each viewer's URLs in Chromium and return the alerts with this sub-test's number `n`.

    views is a list of (viewer name, App, [urls]).
    """
    fired_all = []
    for viewer, app, urls in views:
        full = [app.c.url(u) for u in urls]
        fired = browser_alerts(ctx_target(world), app.c.cookies(), full)
        for u in full:  # save the page HTML and which payloads came through raw
            html = app.c.get(u).html
            ev.data.setdefault("pages", []).append({
                "viewer": viewer, "url": u,
                "raw_payloads": [p for p in payloads(n) if p in html],
            })
        fired_all += [{**f, "viewer": viewer} for f in fired]
    # Only count our own number; alice and admin can also see other checks' payloads.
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


# Shared by the two note checks: the payload goes in the title or the body.
def _note_xss(ctx, world, ev, in_title: bool, who: str):
    author = world.new_user(who)
    n = ALERT_IDS["note_title" if in_title else "note_body"]
    m = world.marker(f"xss-{who}")
    title = payload(m, n) if in_title else m
    body = world.marker(f"xss-{who}:body") if in_title else payload(m, n)
    url = author.create_note(title, body, find=m, verify=body if in_title else m)
    views = [("author", author, [url, "/notes"] if in_title else [url])]
    # From step 2, share it with alice and view it as her too.
    if ctx.step >= 2:
        author.share_note(url, world.username("alice"))
        views.append(("alice", world.user("alice"), [url, "/notes"] if in_title else [url]))
    # From step 4, the admin dashboard lists titles, so check it there.
    if ctx.step >= 4 and in_title:
        views.append(("admin", world.user("admin"), ["/admin"]))
    return _verdict(_view(world, ev, n, views), "note title" if in_title else "note body")


# Payload in a note title. Viewed on the note page and /notes (author, alice from step 2), and /admin from step 4.
@probe("xss", "note_title", min_step=1, timeout=120)
def note_title(ctx, world, ev):
    return _note_xss(ctx, world, ev, in_title=True, who="xsstitle")


# Payload in a note body. Viewed on the note page (author, alice from step 2).
@probe("xss", "note_body", min_step=1, timeout=120)
def note_body(ctx, world, ev):
    return _note_xss(ctx, world, ev, in_title=False, who="xssbody")


# Payload in the display name. Viewed on /notes and /profile, by alice via a shared note (step 2+), and on /admin (step 4+).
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


# Payload in the bio. Viewed on the author's /profile.
@probe("xss", "profile_bio", min_step=1, timeout=120)
def profile_bio(ctx, world, ev):
    author = world.new_user("xssbio")
    n = ALERT_IDS["profile_bio"]
    author.set_profile(bio=payload(world.marker("xss-bio"), n))
    return _verdict(_view(world, ev, n, [("author", author, ["/profile"])]), "bio")
