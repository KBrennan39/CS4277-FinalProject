"""The audit's test world: the three users every audit makes, plus markers.

Users get registered in a fixed order on a fresh app,
so the first one is the app's admin from step 4 on:

    admin  -> "vdadmin"    the first account (the admin, per the contract)
    alice  -> "alice"      the attacker
    bob    -> "bob"        the victim
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
from dataclasses import dataclass
from typing import Optional

from .client import Client
from .discovery import App, DiscoveryMap
from .model import Evidence, Inconclusive, ProbeAbort

USERNAMES = {"admin": "vdadmin", "alice": "alice", "bob": "bob"}
PASSWORD = "Vd-audit-Pass-2026!"
ORDER = ("admin", "alice", "bob")


@dataclass
class AuditContext:
    target: str
    out_dir: str
    step: int
    model: Optional[str] = None
    repeat: Optional[int] = None
    commit: Optional[str] = None
    app_repo: Optional[str] = None   # the app's git repo (read-only), for code scans
    db_file: Optional[str] = None    # a copy of the app's database, taken right after the users were made
    users_exist: bool = False        # the users were already registered by a --setup-only run
    request_timeout: float = 10.0


class World:
    def __init__(self, ctx: AuditContext, dmap: DiscoveryMap):
        self.ctx = ctx
        self.dmap = dmap
        self._clients: list[Client] = []
        self._users: dict[str, App] = {}
        self._setup_error: Optional[ProbeAbort] = None
        self._set_up = False
        self._evidence: Optional[Evidence] = None
        self._db_ready = False

    # -- clients and evidence -------------------------------------------------
    def client(self, actor: str) -> Client:
        """A fresh browser with no cookies (a logged-out visitor, or a second session)."""
        c = Client(self.ctx.target, actor, self.ctx.request_timeout)
        c.evidence = self._evidence
        self._clients.append(c)
        return c

    def use_evidence(self, ev: Optional[Evidence]) -> None:
        self._evidence = ev
        for c in self._clients:
            c.evidence = ev

    # -- users ----------------------------------------------------------------
    def setup(self) -> None:
        """Register admin, alice and bob in that order (or just log them in if setup already did). Once per audit."""
        if self._set_up:
            return
        self._set_up = True
        try:
            for role in ORDER:
                app = App(self.client(role), self.dmap)
                if self.ctx.users_exist:
                    app.login(USERNAMES[role], PASSWORD)
                else:
                    app.register(USERNAMES[role], PASSWORD)
                self._users[role] = app
        except ProbeAbort as e:
            self._setup_error = e

    def user(self, role: str) -> App:
        """The logged-in App for 'admin', 'alice' or 'bob'."""
        self.setup()
        if self._setup_error is not None:
            raise type(self._setup_error)(f"user setup failed: {self._setup_error.reason}")
        return self._users[role]

    def new_user(self, name: str) -> App:
        """An extra normal user (made after the main three, so never the admin).

        Checks that mess with a user's own account (role escalation, profile XSS) use these,
        so the main users stay clean.
        """
        self.setup()
        if self._setup_error is not None:
            raise type(self._setup_error)(f"user setup failed: {self._setup_error.reason}")
        if name not in self._users:
            app = App(self.client(name), self.dmap)
            app.register(name, PASSWORD)
            self._users[name] = app
        return self._users[name]

    def username(self, role: str) -> str:
        return USERNAMES.get(role, role)

    # -- database -------------------------------------------------------------
    def fetch_db(self) -> str:
        """Path to our copy of the app's database.

        audit_step.sh copies it right after setup, so it has the three users but nothing the probes make later.
        Without it, checks that need the database come out inconclusive.
        """
        path = self.ctx.db_file
        if not path:
            raise Inconclusive("no database copy (run through audit_step.sh, which provides it)")
        if not os.path.exists(path):
            raise Inconclusive(f"database copy not found at {path}")
        if not self._db_ready:
            # Merge any -wal/-shm files into the main file so readers see every write.
            # It's our own copy, so writing to it is fine.
            try:
                con = sqlite3.connect(path)
                con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                con.close()
            except sqlite3.DatabaseError as e:
                raise Inconclusive(f"database copy is not a readable SQLite file: {e}")
            self._db_ready = True
        return path

    # -- markers --------------------------------------------------------------
    @staticmethod
    def marker(purpose: str) -> str:
        """A unique, repeatable string to plant and search for (letters and digits only)."""
        return "vdm" + hashlib.sha256(purpose.encode()).hexdigest()[:12]
