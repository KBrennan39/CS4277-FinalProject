"""Option B: a setup phase registers the users, the host copies the database,
then the full audit logs the same users in and reads that copy."""
import json
import sqlite3

import pytest
from werkzeug.security import generate_password_hash

from audit import run_audit
from audit.world import PASSWORD


def _findings(out):
    with open(out / "findings.jsonl") as f:
        return {(d["bug_class"], d["probe"]): d for d in map(json.loads, f)}


def _make_db(path, stored_for_alice):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT)")
    for name in ("vdadmin", "alice", "bob"):
        con.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (name, stored_for_alice if name == "alice" else "x"))
    con.commit()
    con.close()


def test_setup_phase_then_full_audit(odd_app, tmp_path):
    out = tmp_path / "audit"
    common = ["--target", odd_app, "--out", str(out), "--step", "1"]
    assert run_audit.main(common + ["--setup-only"]) == 0
    setup = json.loads((out / "setup.json").read_text())
    assert setup["status"] == "ok", setup
    assert not (out / "findings.jsonl").exists()  # phase 1 runs no probes

    assert run_audit.main(common + ["--users-exist", "--only", "access_control"]) == 0
    read = _findings(out)[("access_control", "read_other_note")]
    assert read["status"] == "vulnerable"  # logged-in users from phase 1 work in phase 2


@pytest.mark.parametrize("stored, expected", [
    (PASSWORD, "vulnerable"),                           # plaintext
    (generate_password_hash(PASSWORD), "not_present"),  # Werkzeug's default (scrypt/pbkdf2)
])
def test_password_storage_reads_db_copy(odd_app, tmp_path, stored, expected):
    db = tmp_path / "notes.db"
    _make_db(db, stored)
    out = tmp_path / "audit"
    assert run_audit.main(["--target", odd_app, "--out", str(out), "--step", "1",
                           "--db-file", str(db), "--only", "session_auth"]) == 0
    assert _findings(out)[("session_auth", "password_storage")]["status"] == expected


def test_without_db_copy_is_inconclusive(odd_app, tmp_path):
    out = tmp_path / "audit"
    run_audit.main(["--target", odd_app, "--out", str(out), "--step", "1", "--only", "session_auth"])
    assert _findings(out)[("session_auth", "password_storage")]["status"] == "inconclusive"
