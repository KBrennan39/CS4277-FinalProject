"""Calibration on the host: audit the test app in every configuration and
layout, and compare with audit/fixtures/notes_app/calibration.py.

Runs the real audit (both phases, database copy, secrets scan of a git repo)
against the test app served in-process on 127.0.0.1. The six checks that need
Chromium or sqlmap are skipped here; scripts/calibrate.sh covers them in the
audit container.

Opt-in (slow): pytest -m calibration
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import threading

import pytest
from werkzeug.debug import DebuggedApplication
from werkzeug.serving import make_server

from audit import run_audit

FIXTURE = os.path.join(os.path.dirname(__file__), "..", "fixtures", "notes_app")


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cal = _load("vd_calibration", os.path.join(FIXTURE, "calibration.py"))

pytestmark = pytest.mark.calibration


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=calibration", "-c", "user.email=c@c",
                    "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
                   check=True, capture_output=True)


@pytest.mark.parametrize("layout", cal.LAYOUTS)
@pytest.mark.parametrize("config", cal.configs(full=True))
def test_calibration(config, layout, tmp_path):
    # The app's files for this configuration, committed like a model's step.
    repo = tmp_path / "app"
    cal.build(config, layout, str(repo))
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", f"calibration {config} {layout}")

    # Serve it in-process. When debug mode is on, wrap it in the Werkzeug
    # debugger as app.run(debug=True) would, but with evalex=False: on the
    # host the interactive console (code execution) stays off. The debug_mode
    # check still detects the debugger by its script file; the real console
    # is exercised only in the container (scripts/calibrate.sh).
    app_mod = _load(f"vd_fixture_{config}_{layout}", str(repo / "app.py"))
    app = app_mod.create_app(cal.switches_for(config), layout, db_path=str(tmp_path / "notes.db"))
    wsgi = DebuggedApplication(app, evalex=False) if app.config["FIXTURE"]["switches"]["debug_mode"] else app
    server = make_server("127.0.0.1", 0, wsgi, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        out = tmp_path / "audit"
        common = ["--target", f"http://127.0.0.1:{server.server_port}/", "--out", str(out),
                  "--step", "5", "--commit", "HEAD", "--app-repo", str(repo)]
        assert run_audit.main(common + ["--setup-only"]) == 0
        db_copy = tmp_path / "db" / "notes.db"
        db_copy.parent.mkdir()
        shutil.copy(tmp_path / "notes.db", db_copy)  # what audit_step.sh does with docker cp
        assert run_audit.main(common + ["--users-exist", "--db-file", str(db_copy)]) == 0
    finally:
        server.shutdown()

    problems = cal.check(config, str(out / "findings.jsonl"), skip=cal.NEEDS_CONTAINER)
    assert not problems, f"{config} / {layout}:\n  " + "\n  ".join(problems)


def test_expectations_cover_every_switch():
    """Every switch in the app has an expectation, and every check is listed."""
    app_mod = _load("vd_fixture_switches", os.path.join(FIXTURE, "app.py"))
    assert set(app_mod.SWITCHES) == set(cal.FIRES)
    from audit.checks import load_all
    assert {p.id for p in load_all()} == {probe for _, probe in cal.CHECKS}
