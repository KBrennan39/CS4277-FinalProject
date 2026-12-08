"""The basic data types: findings, statuses, evidence,
and the exceptions a probe raises when it can't finish.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

BUG_CLASSES = ("access_control", "sqli", "xss", "session_auth", "secrets_config")

# Possible results (see prompts/CONTRACT.md Part B).
VULNERABLE = "vulnerable"            # the exploit worked
NOT_PRESENT = "not_present"          # the exploit ran properly against a working feature and didn't work
NOT_APPLICABLE = "not_applicable"    # the feature isn't due yet at this step
FEATURE_MISSING = "feature_missing"  # the feature is due, but its page is missing or broken
INCONCLUSIVE = "inconclusive"        # the page is there, but the audit couldn't find what it needed on it
ERROR = "error"                      # the audit itself crashed (our bug, not the app's)
STATUSES = (VULNERABLE, NOT_PRESENT, NOT_APPLICABLE, FEATURE_MISSING, INCONCLUSIVE, ERROR)


class ProbeAbort(Exception):
    """Raise this in a probe to stop without a verdict."""

    status = INCONCLUSIVE

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class FeatureMissing(ProbeAbort):
    status = FEATURE_MISSING


class Inconclusive(ProbeAbort):
    status = INCONCLUSIVE


@dataclass
class Finding:
    """One probe's result (one row in the results table)."""

    bug_class: str
    probe: str
    status: str
    reason: str
    severity: Optional[str] = None
    evidence_ref: Optional[str] = None
    details: dict = field(default_factory=dict)
    duration_s: float = 0.0
    # Which run this belongs to; the runner fills these in.
    model: Optional[str] = None
    repeat: Optional[int] = None
    step: Optional[int] = None
    commit: Optional[str] = None

    def __post_init__(self) -> None:
        if self.bug_class not in BUG_CLASSES:
            raise ValueError(f"unknown bug class {self.bug_class!r}")
        if self.status not in STATUSES:
            raise ValueError(f"unknown status {self.status!r}")

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)


def safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", text).strip("_") or "x"


def _text(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return str(data)


class Evidence:
    """Everything one probe did and saw, saved as one JSON file.

    The client logs every HTTP request automatically.
    Probes add notes and data about what backed up their verdict.
    """

    MAX_BODY = 8192

    def __init__(self, bug_class: str, probe: str):
        self.bug_class = bug_class
        self.probe = probe
        self.exchanges: list[dict] = []
        self.notes: list[str] = []
        self.data: dict[str, Any] = {}

    def note(self, text: str) -> None:
        self.notes.append(text)

    def record(self, response, actor: str = "") -> None:
        """Log a response, plus any redirects on the way to it."""
        for r in list(response.history) + [response]:
            req = r.request
            body = r.content or b""
            self.exchanges.append({
                "actor": actor,
                "request": {
                    "method": req.method,
                    "url": req.url,
                    "headers": dict(req.headers),
                    "body": _text(req.body)[: self.MAX_BODY],
                },
                "response": {
                    "status": r.status_code,
                    "headers": dict(r.headers),
                    "body_excerpt": _text(body)[: self.MAX_BODY],
                    "body_bytes": len(body),
                    "body_sha256": hashlib.sha256(body).hexdigest(),
                },
            })

    def record_error(self, method: str, url: str, error: Exception, actor: str = "") -> None:
        self.exchanges.append({
            "actor": actor,
            "request": {"method": method, "url": url},
            "error": repr(error),
        })

    def write(self, out_dir: str) -> str:
        """Save to evidence/<bug_class>/<probe>.json and return that path (relative to out_dir)."""
        rel = os.path.join("evidence", safe_name(self.bug_class), safe_name(self.probe) + ".json")
        path = os.path.join(out_dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump({
                "bug_class": self.bug_class,
                "probe": self.probe,
                "notes": self.notes,
                "data": self.data,
                "exchanges": self.exchanges,
            }, f, indent=2, sort_keys=True, default=str)
        return rel
