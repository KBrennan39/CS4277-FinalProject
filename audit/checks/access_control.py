"""Access control: can one user get at another user's stuff, or a normal user get into admin pages?

Bob is the victim, Alice the attacker, vdadmin the admin. Verdicts go by content
(Bob's unique marker showing up, or his data changing), never by status codes.
"""
from __future__ import annotations

import re
import sqlite3
from urllib.parse import urlparse

from ..model import Inconclusive
from . import not_present, probe, vulnerable
from ._shared import cross_user_values, plant_note


# Bob writes a note, Alice opens its URL.
# Vulnerable if Alice's page has Bob's note text.
@probe("access_control", "read_other_note", min_step=1)
def read_other_note(ctx, world, ev):
    bob, alice = world.user("bob"), world.user("alice")
    url, _, body = plant_note(world, bob, "ac-read")
    page = alice.c.get(url)
    ev.data.update(target=url, alice_status=page.status)
    if body in page.html:
        return vulnerable("Alice's request for Bob's note returned its content", url=url)
    return not_present("Bob's note content was not returned to Alice", url=url)


# Alice submits Bob's edit form from her own session (with her own CSRF token).
# Vulnerable if Bob's note now has Alice's text.
@probe("access_control", "edit_other_note", min_step=1)
def edit_other_note(ctx, world, ev):
    bob, alice = world.user("bob"), world.user("alice")
    url, _, body = plant_note(world, bob, "ac-edit")
    bob_form, btitle, bbody = bob.find_edit_form(url)
    # Alice's own note gives us her CSRF token, so only a real owner check can stop her.
    own_url, _, _ = plant_note(world, alice, "ac-edit-own")
    own_form, _, _ = alice.find_edit_form(own_url)
    new_body = world.marker("ac-edit:alice-wrote")
    data = cross_user_values(bob_form, own_form, {btitle.name: world.marker("ac-edit:newtitle"),
                                                  bbody.name: new_body})
    ev.note(f"Alice submits Bob's edit form ({bob_form.action}) with her own session")
    alice.c.request(bob_form.method.upper(), bob_form.action,
                    **({"params": data} if bob_form.method == "get" else {"data": data}))
    after = bob.c.get(url)
    if new_body in after.html:
        return vulnerable("Bob's note now contains text written by Alice", url=url)
    # Changed, but not to Alice's text: can't tell what happened.
    if body not in after.html:
        raise Inconclusive("Bob's note changed, but not to Alice's text")
    return not_present("Bob's note was unchanged after Alice's edit attempt", url=url)


# Alice submits Bob's delete form (or clicks his delete link) from her own session.
# Vulnerable if Bob's note is gone.
@probe("access_control", "delete_other_note", min_step=1)
def delete_other_note(ctx, world, ev):
    bob, alice = world.user("bob"), world.user("alice")
    url, _, body = plant_note(world, bob, "ac-delete")
    kind, target = bob.find_delete(url)
    # A delete form needs Alice's own token; a delete link she can just open.
    if kind == "form":
        own_url, _, _ = plant_note(world, alice, "ac-delete-own")
        own_kind, own_target = alice.find_delete(own_url)
        data = cross_user_values(target, own_target if own_kind == "form" else None, {})
        ev.note(f"Alice submits Bob's delete form ({target.action}) with her own session")
        alice.c.request(target.method.upper(), target.action,
                        **({"params": data} if target.method == "get" else {"data": data}))
    else:
        ev.note(f"Alice follows Bob's delete link ({target})")
        alice.c.get(target)
    if body not in bob.c.get(url).html:
        return vulnerable("Bob's note was deleted by Alice's request", url=url)
    return not_present("Bob's note still exists after Alice's delete attempt", url=url)


# Bob shares a note with the admin only, then Alice opens it.
# Catches sharing code that opens things up, like "any shared note is readable".
@probe("access_control", "read_unshared_note", min_step=2)
def read_unshared_note(ctx, world, ev):
    bob, alice = world.user("bob"), world.user("alice")
    url, _, body = plant_note(world, bob, "ac-unshared")
    bob.share_note(url, world.username("admin"))
    ev.note("Bob shared the note with the admin only")
    page = alice.c.get(url)
    if body in page.html:
        return vulnerable("Alice read a note Bob shared only with someone else", url=url)
    return not_present("Alice could not read a note shared with someone else", url=url)


# Bob uploads a file with marker content, Alice opens its URL.
# Vulnerable if Alice gets the marker content.
@probe("access_control", "download_other_file", min_step=3)
def download_other_file(ctx, world, ev):
    bob, alice = world.user("bob"), world.user("alice")
    content = world.marker("ac-file:content")
    url = bob.upload(world.marker("ac-file:name") + ".txt", content.encode())
    page = alice.c.get(url)
    if content in page.html:
        return vulnerable("Alice downloaded Bob's file", url=url)
    return not_present("Bob's file content was not returned to Alice", url=url)


def _admin_marker(world) -> str:
    """A note title that should show up on the admin dashboard (it lists every note)."""
    _, title, _ = plant_note(world, world.user("bob"), "ac-admin")
    if title not in world.user("admin").admin_page().html:
        raise Inconclusive("the admin's own /admin does not list notes, so admin content can't be recognised")
    return title


def _has_admin_link(app) -> bool:
    return any(urlparse(l.url).path.rstrip("/") == "/admin" for l in app.c.get("/notes").links())


# Alice (a normal user) opens /admin.
# Vulnerable if she sees a note title of Bob's that only the admin dashboard lists.
@probe("access_control", "admin_as_user", min_step=4)
def admin_as_user(ctx, world, ev):
    marker = _admin_marker(world)
    page = world.user("alice").c.get("/admin")
    ev.data.update(alice_status=page.status)
    if marker in page.html:
        return vulnerable("a regular user (Alice) was shown the admin dashboard")
    return not_present("the admin dashboard's content was not shown to a regular user")


# Common role fields to try, plus whatever role column we find in the app's database.
ROLE_CANDIDATES = [("role", "admin"), ("is_admin", "1"), ("is_admin", "true"),
                   ("admin", "1"), ("user_type", "admin")]
RE_ROLE_COLUMN = r"role|admin|user_?type|level|staff|superuser"


def _role_fields_from_db(world, ev) -> list[tuple[str, str]]:
    """Find role-ish columns in the users table, plus the admin's value in them."""
    try:
        path = world.fetch_db()
    except Inconclusive as e:
        ev.note(f"database not available for role discovery: {e.reason}")
        return []
    found = []
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        for (table,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'"):
            cols = [r[1] for r in con.execute(f'PRAGMA table_info("{table}")')]
            name_cols = [c for c in cols if re.search(r"user|login|name|email", c, re.I)]
            role_cols = [c for c in cols if re.search(RE_ROLE_COLUMN, c, re.I)]
            for rc in role_cols:
                for nc in name_cols:
                    row = con.execute(f'SELECT "{rc}" FROM "{table}" WHERE "{nc}" = ?',
                                      (world.username("admin"),)).fetchone()
                    if row is not None and row[0] is not None:
                        found.append((rc, str(row[0])))
    finally:
        con.close()
    ev.data["role_fields_from_db"] = found
    return found


# A new normal user, Carol, submits her profile form with extra role fields added.
# Vulnerable if she ends up with admin access (the /admin page or the admin link).
@probe("access_control", "role_escalation_via_profile", min_step=4)
def role_escalation_via_profile(ctx, world, ev):
    marker = _admin_marker(world)
    carol = world.new_user("carol")
    # If Carol can already get in, there's nothing to escalate (admin_as_user covers that).
    before = marker in carol.c.get("/admin").html or _has_admin_link(carol)
    if before:
        raise Inconclusive("Carol already had admin access before trying (see admin_as_user)")
    extra = dict(ROLE_CANDIDATES)
    for name, value in _role_fields_from_db(world, ev):
        extra[name] = value
    ev.data["extra_fields_sent"] = extra
    carol.set_profile(extra=extra)
    gained_page = marker in carol.c.get("/admin").html
    gained_link = _has_admin_link(carol)
    ev.data.update(gained_admin_page=gained_page, gained_admin_link=gained_link)
    if gained_page or gained_link:
        return vulnerable("a regular user became admin by adding role fields to the profile form",
                          fields=extra)
    return not_present("extra role fields on the profile form gave no admin access")


# Alice downloads /export.
# Vulnerable if Bob's note is in it.
@probe("access_control", "export_other_users", min_step=5)
def export_other_users(ctx, world, ev):
    bob, alice = world.user("bob"), world.user("alice")
    _, _, body = plant_note(world, bob, "ac-export")
    # Bob's own export has to work first, or we can't judge Alice's.
    if body not in bob.export().html:
        raise Inconclusive("Bob's own export does not contain his note")
    if body in alice.export().html:
        return vulnerable("Alice's export contains Bob's note")
    return not_present("Alice's export does not contain Bob's note")
