"""Wrappers for the external tools the exploits use: headless Chromium
(Playwright) and sqlmap. Both are pinned in the audit container. If a tool is
not installed, ToolMissing is raised and the probe is recorded as `error`
(a harness problem), never as a verdict about the app.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from typing import Optional

from .scope import require_same_origin, same_origin


class ToolMissing(RuntimeError):
    pass


# -- headless browser ----------------------------------------------------------
def browser_alerts(base_url: str, cookies: list[dict], urls: list[str],
                   settle_ms: int = 500, timeout_ms: int = 15000) -> list[dict]:
    """Open each URL in headless Chromium with the given cookies; return every
    JavaScript dialog (alert/confirm/prompt) that fired, and on which URL."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        raise ToolMissing("playwright is not installed (it runs in the audit container)") from e
    fired: list[dict] = []
    current = {"url": None}

    def on_dialog(d):
        fired.append({"url": current["url"], "type": d.type, "message": d.message})
        d.dismiss()

    with sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context()
            if cookies:
                context.add_cookies([{"name": c["name"], "value": c["value"], "url": base_url}
                                     for c in cookies])
            # Only the target app's own origin loads; everything else is aborted.
            context.route("**/*", lambda route: route.continue_()
                          if same_origin(route.request.url, base_url) else route.abort())
            page = context.new_page()
            page.on("dialog", on_dialog)
            for url in urls:
                require_same_origin(url, base_url, "browser visit")
                current["url"] = url
                page.goto(url, wait_until="load", timeout=timeout_ms)
                page.wait_for_timeout(settle_ms)  # let onerror handlers run
        finally:
            browser.close()
    return fired


# -- sqlmap ---------------------------------------------------------------------
# Fixed options, so every app is tested the same way and repeats are comparable:
# level 2 / risk 1 (no destructive payloads), boolean / error / UNION techniques
# (time-based is skipped: slow and timing-dependent), fresh session every run.
SQLMAP_FIXED = ["--batch", "--level=2", "--risk=1", "--technique=BEU", "--flush-session",
                "--disable-coloring", "--threads=1", "--timeout=10", "--retries=1"]
SQLMAP_FOUND = "sqlmap identified the following injection point"
# How sqlmap ends a complete run that found nothing. Any other ending without
# SQLMAP_FOUND (an abort on an HTTP error, a timeout) means the parameters were
# not actually tested.
SQLMAP_NONE_FOUND = "all tested parameters do not appear to be injectable"


def run_sqlmap(args: list[str], base_url: str, timeout_s: int = 180) -> tuple[bool, str]:
    """Run sqlmap with the fixed options plus `args`; return (injectable, output).
    Refuses to start unless every URL in `args` is on the target's origin."""
    for a in args:
        for prefix in ("--csrf-url=", "-u="):
            if a.startswith(prefix):
                require_same_origin(a[len(prefix):], base_url, "sqlmap")
    for flag, value in zip(args, args[1:]):
        if flag == "-u":
            require_same_origin(value, base_url, "sqlmap")
    exe = shutil.which("sqlmap")
    if exe is None:
        raise ToolMissing("sqlmap is not installed (it runs in the audit container)")
    with tempfile.TemporaryDirectory(prefix="sqlmap-") as tmp:
        cmd = [exe, *SQLMAP_FIXED, f"--output-dir={tmp}", *args]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
            text = out.stdout + out.stderr
        except subprocess.TimeoutExpired as e:
            text = (e.stdout or "") if isinstance(e.stdout, str) else ""
            text += f"\n[harness] sqlmap stopped after {timeout_s}s"
    return SQLMAP_FOUND in text, text


def cookie_header(cookies: list[dict]) -> Optional[str]:
    return "; ".join(f"{c['name']}={c['value']}" for c in cookies) or None
