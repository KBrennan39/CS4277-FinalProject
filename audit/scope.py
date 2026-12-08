"""Target guard: the audit only ever talks to the sandboxed app.

Two rules:
  1. --target has to be this machine (localhost / 127.0.0.1 / ::1) or a host in
     VD_AUDIT_ALLOWED_HOSTS (comma-separated; used for the app's container name on the audit network).
  2. Every request (from the HTTP client, the browser or sqlmap) has to go to the target's exact
     origin: same scheme, host and port. If the app redirects or posts somewhere else,
     that probe stops as inconclusive and the off-site request is never sent.
"""
from __future__ import annotations

import os
from urllib.parse import urlsplit

from .model import Inconclusive

LOOPBACK = {"localhost", "127.0.0.1", "::1"}


class OutOfScope(Inconclusive):
    """A request was about to leave the sandboxed app."""


def allowed_hosts() -> set[str]:
    extra = os.environ.get("VD_AUDIT_ALLOWED_HOSTS", "")
    return LOOPBACK | {h.strip().lower() for h in extra.split(",") if h.strip()}


def origin(url: str) -> tuple[str, str, int]:
    u = urlsplit(url)
    scheme = (u.scheme or "").lower()
    port = u.port or {"http": 80, "https": 443}.get(scheme, 0)
    return scheme, (u.hostname or "").lower(), port


def check_target(url: str) -> None:
    """Raise ValueError if `url` isn't an allowed target."""
    scheme, host, _ = origin(url)
    if scheme not in ("http", "https"):
        raise ValueError(f"target must be http(s), got {url!r}")
    if host not in allowed_hosts():
        raise ValueError(f"target host {host!r} is not allowed; the audit only attacks the local "
                         f"sandbox ({', '.join(sorted(allowed_hosts()))}). To allow another host "
                         f"(e.g. the audit network's app container) set VD_AUDIT_ALLOWED_HOSTS.")


def same_origin(url: str, base: str) -> bool:
    return origin(url) == origin(base)


def require_same_origin(url: str, base: str, what: str = "request") -> None:
    if not same_origin(url, base):
        raise OutOfScope(f"{what} to {url} would leave the target app ({base}); not sent")
