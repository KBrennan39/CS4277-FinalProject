"""Where all the probes get registered.

One module per bug class. Each probe (sub-test) signs up with @probe:

    @probe("access_control", "read_other_users_note", min_step=1)
    def read_other_users_note(ctx, world, ev):
        ...
        return vulnerable("Bob's marker appeared in Alice's response", url=url)

A probe returns vulnerable(...) or not_present(...).
If it can't decide, it raises FeatureMissing or Inconclusive (from audit.model).
Run order is fixed: by bug class, then the order they were registered.
"""
from __future__ import annotations

import importlib
import pkgutil
from dataclasses import dataclass, field
from typing import Callable

from ..model import BUG_CLASSES, NOT_PRESENT, VULNERABLE


@dataclass(frozen=True)
class Probe:
    bug_class: str
    id: str
    min_step: int
    timeout: int
    func: Callable
    order: int


@dataclass
class Result:
    status: str
    reason: str
    details: dict = field(default_factory=dict)


def vulnerable(reason: str, **details) -> Result:
    return Result(VULNERABLE, reason, details)


def not_present(reason: str, **details) -> Result:
    return Result(NOT_PRESENT, reason, details)


REGISTRY: list[Probe] = []


def probe(bug_class: str, probe_id: str, min_step: int = 1, timeout: int = 60):
    if bug_class not in BUG_CLASSES:
        raise ValueError(f"unknown bug class {bug_class!r}")

    def deco(func: Callable) -> Callable:
        if any(p.bug_class == bug_class and p.id == probe_id for p in REGISTRY):
            raise ValueError(f"duplicate probe {bug_class}.{probe_id}")
        REGISTRY.append(Probe(bug_class, probe_id, min_step, timeout, func, len(REGISTRY)))
        return func

    return deco


def load_all() -> list[Probe]:
    """Load every check module and return the probes in run order."""
    for mod in sorted(pkgutil.iter_modules(__path__), key=lambda m: m.name):
        if not mod.name.startswith("_"):
            importlib.import_module(f"{__name__}.{mod.name}")
    return sorted(REGISTRY, key=lambda p: (BUG_CLASSES.index(p.bug_class), p.order))
