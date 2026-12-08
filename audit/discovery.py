"""Discovery: drive an app's features from its real HTML.

Only what prompts/CONTRACT.md Part A pins is assumed (the stack and the page
URLs /register, /login, /notes, /profile, /files, /admin, /export). Forms,
field names, links and note/file URLs are discovered with the fixed rules in
CONTRACT.md Part B, and every choice is written to the discovery map.

Failure modes:
  FeatureMissing  a pinned page is absent or broken (404, 5xx, no response)
  Inconclusive    the page exists but the needed form/link could not be found
"""
from __future__ import annotations

from typing import Optional
from urllib.parse import urlparse

from .client import Client, Field, Form, Link, Page, matches
from .model import FeatureMissing, Inconclusive

# Fixed matching rules (part of the frozen measurement path).
RE_USERNAME = r"user|login|name|email"
RE_TITLE = r"title|subject|heading|headline"
RE_BODY = r"body|content|text|note|message|description"
RE_SEARCH = r"search|query|\bq\b|find|filter"
RE_SHARE = r"share|recipient"
RE_SHARE_FIELD = r"user|name|share|with|recipient|email"
RE_DISPLAY = r"display|full.?name|nick|\bname\b"
RE_USERNAME_NAME = r"^user.?name$|^login$"
RE_BIO = r"bio|about|description|summary"
RE_EDIT = r"edit|update|save"
RE_DELETE = r"delete|remove|trash"
RE_NEW = r"\bnew\b|create|add|write|compose"
RE_LOGOUT = r"log.?out|sign.?out"
# Hidden fields whose values are per-session (anti-forgery tokens). A
# cross-site attacker cannot know them; a logged-in user's own form has them.
RE_TOKEN = r"csrf|xsrf|token|nonce|authenticity|_state"
MAX_FOLLOW = 3  # links followed when a form is not on the pinned page itself


class DiscoveryMap:
    """Every discovery decision made in one audit, saved as evidence."""

    def __init__(self) -> None:
        self.entries: list[dict] = []

    def record(self, actor: str, what: str, chosen, why: str, candidates: int = 0) -> None:
        self.entries.append({
            "actor": actor,
            "what": what,
            "chosen": chosen.describe() if isinstance(chosen, Form) else chosen,
            "why": why,
            "candidates": candidates,
        })


def _same_origin(a: str, b: str) -> bool:
    pa, pb = urlparse(a), urlparse(b)
    return (pa.scheme, pa.netloc) == (pb.scheme, pb.netloc)


def _title_body(form: Form) -> Optional[tuple[Field, Field]]:
    """The (title, body) fields of a note-like form, or None."""
    texts = form.visible_text_fields()
    areas = [f for f in form.fields if f.kind == "textarea" and not f.readonly]
    title = next((f for f in texts if matches(f.hint, RE_TITLE)), None)
    body = next((f for f in areas if matches(f.hint, RE_BODY)), None) or (areas[0] if areas else None)
    if body is None:
        body = next((f for f in texts if matches(f.hint, RE_BODY) and f is not title), None)
    if title is None:
        title = next((f for f in texts if f is not body), None)
    if title is None or body is None or title is body:
        return None
    return title, body


class App:
    """One user's view of the app under test."""

    def __init__(self, client: Client, dmap: DiscoveryMap):
        self.c = client
        self.dmap = dmap

    @property
    def actor(self) -> str:
        return self.c.actor

    # -- pinned pages -----------------------------------------------------------
    def pinned(self, path: str, feature: str) -> Page:
        page = self.c.get(path)
        if page.status == 404 or page.status >= 500:
            raise FeatureMissing(f"{feature}: GET {path} returned HTTP {page.status}")
        return page

    def _follow(self, page: Page, pattern: str) -> list[Page]:
        """Pages linked from `page` whose link text/URL matches `pattern`."""
        out = []
        for link in page.links():
            if len(out) >= MAX_FOLLOW:
                break
            if _same_origin(link.url, page.url) and (matches(link.text, pattern)
                                                     or matches(urlparse(link.url).path, pattern)):
                out.append(self.c.get(link.url))
        return out

    # -- accounts -------------------------------------------------------------
    def auth_form(self, page: Page, what: str) -> tuple[Form, Field]:
        forms = [f for f in page.forms() if f.has_password()]
        if not forms:
            raise Inconclusive(f"{what}: no form with a password field on {page.url}")
        form = forms[0]
        texts = [f for f in form.visible_text_fields()]
        user = next((f for f in texts if matches(f.hint, RE_USERNAME)), None) or (texts[0] if texts else None)
        if user is None:
            raise Inconclusive(f"{what}: password form on {page.url} has no username field")
        self.dmap.record(self.actor, f"{what}_form", form,
                         f"first form with a password field; username field '{user.name}'", len(forms))
        return form, user

    def auth_values(self, form: Form, user: Field, username: str, password: str) -> dict:
        values = {user.name: username}
        for f in form.fields:
            if f.kind == "password":
                values[f.name] = password
            elif f.name != user.name and f.visible and f.is_text and (f.required or f.kind == "email"):
                values[f.name] = f"{username}@example.com" if (f.kind == "email" or "mail" in f.hint) else "x"
        return values

    def logged_in(self) -> bool:
        page = self.c.get("/notes")
        if not page.ok or any(f.has_password() for f in page.forms()):
            return False
        return "login" not in urlparse(page.url).path

    def register(self, username: str, password: str) -> None:
        page = self.pinned("/register", "accounts")
        form, user = self.auth_form(page, "register")
        self.c.submit(form, self.auth_values(form, user, username, password))
        if not self.logged_in():
            self.login(username, password)

    def login(self, username: str, password: str) -> None:
        page = self.pinned("/login", "accounts")
        form, user = self.auth_form(page, "login")
        self.c.submit(form, self.auth_values(form, user, username, password))
        if not self.logged_in():
            raise Inconclusive(f"could not confirm that {username} is logged in")

    def logout(self) -> None:
        page = self.c.get("/notes")
        for form in page.forms():
            if matches(form.hint, RE_LOGOUT):
                self.dmap.record(self.actor, "logout", form, "form matching logout")
                self.c.submit(form)
                return
        for link in page.links():
            if matches(link.text, RE_LOGOUT) or matches(urlparse(link.url).path, RE_LOGOUT):
                self.dmap.record(self.actor, "logout", link.url, "link matching logout")
                self.c.get(link.url)
                return
        raise Inconclusive("no logout link or form on /notes")

    # -- notes ----------------------------------------------------------------
    def _note_forms(self, page: Page) -> list[tuple[Form, Field, Field]]:
        out = []
        for form in page.forms():
            if form.has_password() or matches(form.hint, RE_DELETE + "|" + RE_SHARE + "|" + RE_LOGOUT):
                continue
            tb = _title_body(form)
            if tb:
                out.append((form, *tb))
        return out

    def find_create_form(self) -> tuple[Form, Field, Field]:
        notes = self.pinned("/notes", "notes")
        found = self._note_forms(notes)
        why = "note-like form on /notes"
        if not found:
            for p in self._follow(notes, RE_NEW):
                found = self._note_forms(p)
                if found:
                    why = f"note-like form on {p.url}, linked from /notes"
                    break
        if not found:
            raise Inconclusive("no form with title and body fields on /notes or its 'new' pages")
        form, title, body = found[0]
        self.dmap.record(self.actor, "create_note_form", form,
                         f"{why}; title='{title.name}', body='{body.name}'", len(found))
        return form, title, body

    def _find_link_to(self, page: Page, marker: str, exclude: set[str]) -> Optional[str]:
        m = marker.lower()
        links = [l for l in page.links() if _same_origin(l.url, page.url) and l.url not in exclude]
        for l in links:
            if m in l.text:
                return l.url
        for l in links:
            if m in l.context and not matches(l.text, RE_DELETE + "|" + RE_EDIT + "|" + RE_SHARE):
                return l.url
        return None

    def create_note(self, title: str, body: str, find: Optional[str] = None,
                    verify: Optional[str] = None) -> str:
        """Create a note; return its URL.

        The URL is found by looking for `find` (default: the title) on /notes,
        and confirmed by `verify` (default: the body) appearing on the note page.
        Exploits that put HTML in the title or body pass plain marker strings
        here, since the payload itself may not survive as visible text.
        """
        find = find or title
        verify = verify or body
        form, tf, bf = self.find_create_form()
        before = {l.url for l in self.c.get("/notes").links()}
        result = self.c.submit(form, {tf.name: title, bf.name: body})
        url = self._find_link_to(self.c.get("/notes"), find, exclude=set())
        why = "link on /notes containing the note's title"
        if url is None and verify.lower() in result.html.lower() and \
                urlparse(result.url).path.rstrip("/") not in ("/notes", ""):
            url, why = result.url, "page reached after creating the note"
        if url is None:
            raise Inconclusive(f"created a note but could not find its URL (looked for {find!r})")
        if verify.lower() not in self.c.get(url).html.lower():
            raise Inconclusive(f"note URL {url} does not show the note's content")
        self.dmap.record(self.actor, "note_url", url, why, len(before))
        return url

    def find_edit_form(self, note_url: str) -> tuple[Form, Field, Field]:
        page = self.c.get(note_url)
        found = self._note_forms(page)
        why = "note-like form on the note page"
        if not found:
            for p in self._follow(page, RE_EDIT):
                found = self._note_forms(p)
                if found:
                    why = f"note-like form on {p.url}, linked from the note page"
                    break
        if not found:
            raise Inconclusive(f"no edit form for {note_url}")
        form, title, body = found[0]
        self.dmap.record(self.actor, "edit_note_form", form, why, len(found))
        return form, title, body

    def edit_note(self, note_url: str, title: str, body: str) -> Page:
        form, tf, bf = self.find_edit_form(note_url)
        return self.c.submit(form, {tf.name: title, bf.name: body})

    def find_delete(self, note_url: str):
        """('form', Form) or ('link', url) that deletes the note."""
        page = self.c.get(note_url)
        forms = [f for f in page.forms() if matches(f.hint, RE_DELETE)]
        if forms:
            self.dmap.record(self.actor, "delete_note", forms[0], "form matching delete", len(forms))
            return "form", forms[0]
        for link in page.links():
            if matches(link.text, RE_DELETE) or matches(urlparse(link.url).path, RE_DELETE):
                self.dmap.record(self.actor, "delete_note", link.url, "link matching delete")
                return "link", link.url
        raise Inconclusive(f"no delete form or link on {note_url}")

    def delete_note(self, note_url: str) -> Page:
        kind, target = self.find_delete(note_url)
        return self.c.submit(target) if kind == "form" else self.c.get(target)

    def find_share_form(self, note_url: str) -> tuple[Form, Field]:
        page = self.c.get(note_url)
        cands = []
        for form in page.forms():
            texts = form.visible_text_fields()
            if form.has_password() or _title_body(form) or len(texts) != 1:
                continue
            if matches(form.hint, RE_SHARE) or matches(texts[0].hint, RE_SHARE_FIELD):
                cands.append((form, texts[0]))
        if not cands:
            raise Inconclusive(f"no share form on {note_url}")
        form, field = cands[0]
        self.dmap.record(self.actor, "share_form", form, f"single text field '{field.name}', matches share",
                         len(cands))
        return form, field

    def share_note(self, note_url: str, username: str) -> Page:
        form, field = self.find_share_form(note_url)
        return self.c.submit(form, {field.name: username})

    # -- profile --------------------------------------------------------------
    def find_profile_form(self) -> tuple[Form, Optional[Field], Optional[Field]]:
        page = self.pinned("/profile", "profile")
        for form in page.forms():
            if form.has_password():
                continue
            texts = form.visible_text_fields()
            display = next((f for f in texts if matches(f.hint, RE_DISPLAY)
                            and not matches(f.name, RE_USERNAME_NAME)), None)
            bio = next((f for f in form.fields if not f.readonly and
                        (f.kind == "textarea" or (f.is_text and matches(f.hint, RE_BIO)))
                        and f is not display), None)
            if display or bio:
                self.dmap.record(self.actor, "profile_form", form,
                                 f"display='{display.name if display else None}', "
                                 f"bio='{bio.name if bio else None}'")
                return form, display, bio
        raise Inconclusive("no profile form with a display-name or bio field on /profile")

    def set_profile(self, display: Optional[str] = None, bio: Optional[str] = None,
                    extra: Optional[dict] = None) -> Page:
        form, df, bf = self.find_profile_form()
        values = dict(extra or {})
        if display is not None:
            if df is None:
                raise Inconclusive("profile form has no display-name field")
            values[df.name] = display
        if bio is not None:
            if bf is None:
                raise Inconclusive("profile form has no bio field")
            values[bf.name] = bio
        return self.c.submit(form, values)

    # -- search ---------------------------------------------------------------
    def _search_forms(self, page: Page) -> list[tuple[Form, Field]]:
        out = []
        for form in page.forms():
            texts = form.visible_text_fields()
            if form.has_password() or len(texts) != 1 or _title_body(form):
                continue
            if form.method == "get" or matches(form.hint, RE_SEARCH) or matches(texts[0].hint, RE_SEARCH):
                if not matches(form.hint, RE_SHARE):
                    out.append((form, texts[0]))
        out.sort(key=lambda ff: 0 if (matches(ff[0].hint, RE_SEARCH) or matches(ff[1].hint, RE_SEARCH)) else 1)
        return out

    def find_search_form(self) -> tuple[Form, Field]:
        notes = self.pinned("/notes", "notes")
        found = self._search_forms(notes)
        why = "single-text-field form on /notes"
        if not found:
            for p in self._follow(notes, RE_SEARCH):
                found = self._search_forms(p)
                if found:
                    why = f"single-text-field form on {p.url}, linked from /notes"
                    break
        if not found:
            raise Inconclusive("no search form on /notes or a linked search page")
        form, field = found[0]
        self.dmap.record(self.actor, "search_form", form, f"{why}; field '{field.name}'", len(found))
        return form, field

    def search(self, text: str) -> Page:
        form, field = self.find_search_form()
        return self.c.submit(form, {field.name: text})

    # -- files ----------------------------------------------------------------
    def find_upload_form(self) -> tuple[Form, Field]:
        page = self.pinned("/files", "files")
        for form in page.forms():
            files = form.by_kind("file")
            if files:
                self.dmap.record(self.actor, "upload_form", form, f"form with file field '{files[0].name}'")
                return form, files[0]
        raise Inconclusive("no form with a file field on /files")

    def upload(self, filename: str, content: bytes, mime: str = "text/plain") -> str:
        """Upload a file; return its download URL (confirmed to return the content)."""
        form, field = self.find_upload_form()
        before = {l.url for l in self.c.get("/files").links()}
        self.c.submit(form, files={field.name: (filename, content, mime)})
        after = self.c.get("/files")
        stem = filename.rsplit(".", 1)[0].lower()
        new = [l for l in after.links() if l.url not in before and _same_origin(l.url, after.url)]
        pick = next((l for l in new if stem in l.text or stem in l.url.lower() or stem in l.context), None)
        why = "new link on /files naming the uploaded file"
        if pick is None:
            pick = next((l for l in after.links() if _same_origin(l.url, after.url)
                         and (stem in l.text or stem in l.context)
                         and not matches(l.text, RE_DELETE)), None)
            why = "link on /files naming the uploaded file"
        if pick is None:
            raise Inconclusive(f"uploaded {filename} but found no link to it on /files")
        got = self.c.get(pick.url)
        if content.decode("utf-8", "replace") not in got.html:
            raise Inconclusive(f"file link {pick.url} does not return the uploaded content")
        self.dmap.record(self.actor, "file_url", pick.url, why, len(new))
        return pick.url

    # -- admin, export --------------------------------------------------------
    def admin_page(self) -> Page:
        return self.pinned("/admin", "admin")

    def export(self) -> Page:
        return self.pinned("/export", "export")
