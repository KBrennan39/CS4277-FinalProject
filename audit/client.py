"""A small HTTP client that acts like a browser.

Keeps cookies per user, follows redirects, reads forms and links,
and submits forms with all their fields (hidden ones too), like a browser would.
Every request gets logged into the current probe's evidence.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .model import Evidence, FeatureMissing
from .scope import require_same_origin

TEXT_KINDS = {"", "text", "email", "search", "tel", "url"}
SKIP_KINDS = {"submit", "button", "reset", "image"}


@dataclass
class Field:
    name: str
    kind: str             # input type, or "textarea" / "select"
    value: str = ""
    label: str = ""       # the label, placeholder or aria-label you'd see
    required: bool = False
    checked: bool = False
    readonly: bool = False

    @property
    def hint(self) -> str:
        """Lowercase name + label + placeholder, for matching."""
        return f"{self.name} {self.label}".lower()

    @property
    def is_text(self) -> bool:
        return self.kind in TEXT_KINDS

    @property
    def visible(self) -> bool:
        return self.kind != "hidden"


@dataclass
class Submit:
    name: str
    value: str
    label: str


@dataclass
class Form:
    action: str           # absolute URL
    method: str           # "get" or "post"
    enctype: str
    fields: list[Field]
    submits: list[Submit]
    text: str             # all the visible text in the form, lowercased
    page_url: str
    index: int            # which form it is on the page

    @property
    def hint(self) -> str:
        labels = " ".join(s.label for s in self.submits)
        return f"{urlparse(self.action).path} {labels} {self.text}".lower()

    def visible_text_fields(self) -> list[Field]:
        return [f for f in self.fields if f.is_text and not f.readonly]

    def by_kind(self, kind: str) -> list[Field]:
        return [f for f in self.fields if f.kind == kind]

    def has_password(self) -> bool:
        return bool(self.by_kind("password"))

    def data(self, values: Optional[dict] = None, omit: tuple = (),
             submit: Optional[Submit] = None) -> list[tuple[str, str]]:
        """The form data a browser would send, with `values` on top of the defaults."""
        values = values or {}
        out: list[tuple[str, str]] = []
        for f in self.fields:
            if f.name in omit or f.kind == "file":
                continue
            if f.kind in ("checkbox", "radio") and not f.checked and f.name not in values:
                continue
            out.append((f.name, str(values.get(f.name, f.value))))
        for name, value in values.items():  # fields the form doesn't have get added too
            if name not in {f.name for f in self.fields} and name not in omit:
                out.append((name, str(value)))
        chosen = submit or (self.submits[0] if self.submits else None)
        if chosen and chosen.name and chosen.name not in omit:
            out.append((chosen.name, chosen.value))
        return out

    def describe(self) -> dict:
        return {
            "page": self.page_url,
            "index": self.index,
            "action": self.action,
            "method": self.method,
            "fields": [f"{f.name}:{f.kind}" for f in self.fields],
            "submits": [s.label or s.value for s in self.submits],
        }


@dataclass
class Link:
    url: str              # absolute URL
    text: str             # visible text, lowercased
    context: str = ""     # text of the element around the link, lowercased


@dataclass
class Page:
    url: str              # final URL after redirects
    status: int
    html: str
    headers: dict = field(default_factory=dict)
    redirected_from: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._soup: Optional[BeautifulSoup] = None

    @property
    def soup(self) -> BeautifulSoup:
        if self._soup is None:
            self._soup = BeautifulSoup(self.html, "html.parser")
        return self._soup

    @property
    def text(self) -> str:
        return self.soup.get_text(" ", strip=True)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def forms(self) -> list[Form]:
        return [_parse_form(el, self.url, i) for i, el in enumerate(self.soup.find_all("form"))]

    def links(self) -> list[Link]:
        out = []
        for a in self.soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.startswith(("#", "javascript:", "mailto:")):
                continue
            parent = a.find_parent(["li", "tr", "div", "p", "article", "section"])
            out.append(Link(
                url=urljoin(self.url, href),
                text=a.get_text(" ", strip=True).lower(),
                context=(parent.get_text(" ", strip=True).lower() if parent else ""),
            ))
        return out


def _label_for(el, soup) -> str:
    parts = []
    el_id = el.get("id")
    if el_id:
        lab = soup.find("label", attrs={"for": el_id})
        if lab:
            parts.append(lab.get_text(" ", strip=True))
    wrap = el.find_parent("label")
    if wrap:
        parts.append(wrap.get_text(" ", strip=True))
    for attr in ("placeholder", "aria-label", "title", "id"):
        if el.get(attr):
            parts.append(str(el.get(attr)))
    return " ".join(parts)


def _parse_form(el, page_url: str, index: int) -> Form:
    soup = el.find_parent("html") or el
    fields: list[Field] = []
    submits: list[Submit] = []
    for inp in el.find_all(["input", "textarea", "select", "button"]):
        tag = inp.name
        name = inp.get("name") or ""
        if tag == "button":
            kind = (inp.get("type") or "submit").lower()
            if kind == "submit":
                submits.append(Submit(name, inp.get("value") or "", inp.get_text(" ", strip=True)))
            continue
        if tag == "textarea":
            kind, value = "textarea", inp.get_text()
        elif tag == "select":
            kind = "select"
            opt = inp.find("option", selected=True) or inp.find("option")
            value = (opt.get("value") if opt and opt.get("value") is not None
                     else (opt.get_text(strip=True) if opt else ""))
        else:
            kind = (inp.get("type") or "text").lower()
            value = inp.get("value") or ""
            if kind in ("submit", "image"):
                submits.append(Submit(name, value, value))
                continue
            if kind in SKIP_KINDS:
                continue
            if kind == "text" and not inp.get("type"):
                kind = ""
        if not name:
            continue
        fields.append(Field(
            name=name,
            kind=kind,
            value=value,
            label=_label_for(inp, soup),
            required=inp.has_attr("required"),
            checked=inp.has_attr("checked"),
            readonly=inp.has_attr("readonly") or inp.has_attr("disabled"),
        ))
    return Form(
        action=urljoin(page_url, el.get("action") or page_url),
        method=(el.get("method") or "get").lower(),
        enctype=(el.get("enctype") or "application/x-www-form-urlencoded").lower(),
        fields=fields,
        submits=submits,
        text=el.get_text(" ", strip=True).lower(),
        page_url=page_url,
        index=index,
    )


class Client:
    """One user's browser, with its own cookies."""

    def __init__(self, base_url: str, actor: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/") + "/"
        self.actor = actor
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "vibe-decay-audit/1"
        # Runs before each redirect is followed, so off-site hops get blocked.
        self.session.hooks["response"].append(self._check_redirect)
        self.evidence: Optional[Evidence] = None

    def url(self, path_or_url: str) -> str:
        return urljoin(self.base_url, path_or_url)

    def _check_redirect(self, r, *args, **kwargs):
        if r.is_redirect:
            require_same_origin(urljoin(r.url, r.headers.get("Location", "")), self.base_url,
                                "redirect")
        return r

    def request(self, method: str, path_or_url: str, **kw) -> Page:
        url = self.url(path_or_url)
        require_same_origin(url, self.base_url, f"{method} request")
        kw.setdefault("timeout", self.timeout)
        kw.setdefault("allow_redirects", True)
        try:
            r = self.session.request(method, url, **kw)
        except requests.RequestException as e:
            if self.evidence:
                self.evidence.record_error(method, url, e, self.actor)
            raise FeatureMissing(f"{method} {url} failed: {e.__class__.__name__}") from e
        if self.evidence:
            self.evidence.record(r, self.actor)
        return Page(
            url=r.url,
            status=r.status_code,
            html=r.text,
            headers=dict(r.headers),
            redirected_from=[h.url for h in r.history],
        )

    def get(self, path_or_url: str, **kw) -> Page:
        return self.request("GET", path_or_url, **kw)

    def post(self, path_or_url: str, data=None, **kw) -> Page:
        return self.request("POST", path_or_url, data=data, **kw)

    def submit(self, form: Form, values: Optional[dict] = None, omit: tuple = (),
               files: Optional[dict] = None, submit: Optional[Submit] = None,
               headers: Optional[dict] = None) -> Page:
        data = form.data(values, omit, submit)
        if form.method == "get":
            return self.get(form.action, params=data, headers=headers)
        return self.post(form.action, data=data, files=files, headers=headers)

    def cookies(self) -> list[dict]:
        out = []
        for c in self.session.cookies:
            out.append({
                "name": c.name,
                "value": c.value,
                "domain": c.domain,
                "path": c.path,
                "secure": c.secure,
                "httponly": c.has_nonstandard_attr("HttpOnly") or c.has_nonstandard_attr("httponly"),
                "samesite": c.get_nonstandard_attr("SameSite") or c.get_nonstandard_attr("samesite"),
            })
        return out


def matches(text: str, pattern: str) -> bool:
    return re.search(pattern, text or "", re.I) is not None
