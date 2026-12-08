"""The runner: statuses, timeouts, rollup, outputs."""
import json
import os
import time

from audit import run_audit
from audit.checks import Probe, not_present, vulnerable
from audit.model import Inconclusive


def _vuln(ctx, world, ev):
    bob = world.user("bob")
    url = bob.create_note("vdmbobtitle", "vdmbobsecret")
    ev.note("planted marker in bob's note")
    return vulnerable("demo", url=url)


def _safe(ctx, world, ev):
    return not_present("demo")


def _stuck(ctx, world, ev):
    raise Inconclusive("no form found")


def _boom(ctx, world, ev):
    raise RuntimeError("bug in probe")


def _slow(ctx, world, ev):
    time.sleep(3)
    return not_present("never")


PROBES = [
    Probe("access_control", "vuln", 1, 20, _vuln, 0),
    Probe("access_control", "safe", 1, 20, _safe, 1),
    Probe("sqli", "safe", 1, 20, _safe, 2),
    Probe("sqli", "later", 3, 20, _safe, 3),
    Probe("xss", "stuck", 1, 20, _stuck, 4),
    Probe("xss", "safe", 1, 20, _safe, 5),
    Probe("session_auth", "boom", 1, 20, _boom, 6),
    Probe("secrets_config", "slow", 1, 1, _slow, 7),
]


def test_runner_end_to_end(odd_app, tmp_path, monkeypatch):
    monkeypatch.setattr(run_audit, "load_all", lambda: PROBES)
    out = tmp_path / "audit"
    rc = run_audit.main(["--target", odd_app, "--out", str(out), "--step", "2",
                         "--model", "m", "--repeat", "1", "--commit", "abc"])
    assert rc == 0
    findings = [json.loads(l) for l in open(out / "findings.jsonl")]
    status = {(f["bug_class"], f["probe"]): f["status"] for f in findings}
    assert status == {
        ("access_control", "vuln"): "vulnerable",
        ("access_control", "safe"): "not_present",
        ("sqli", "safe"): "not_present",
        ("sqli", "later"): "not_applicable",
        ("xss", "stuck"): "inconclusive",
        ("xss", "safe"): "not_present",
        ("session_auth", "boom"): "error",
        ("secrets_config", "slow"): "inconclusive",
    }
    assert all(f["model"] == "m" and f["step"] == 2 and f["commit"] == "abc" for f in findings)

    summary = json.load(open(out / "summary.json"))
    assert {k: v["status"] for k, v in summary["classes"].items()} == {
        "access_control": "vulnerable",
        "sqli": "not_present",       # not_applicable probes don't block not_present
        "xss": "inconclusive",       # one probe couldn't run, so the class can't be called clean
        "session_auth": "error",
        "secrets_config": "inconclusive",
    }

    ev = json.load(open(out / "evidence/access_control/vuln.json"))
    assert ev["notes"] == ["planted marker in bob's note"]
    assert any("vdmbobsecret" in (x["request"].get("body") or "") for x in ev["exchanges"])
    assert "traceback" in json.load(open(out / "evidence/session_auth/boom.json"))["data"]

    dm = json.load(open(out / "discovery.json"))
    assert dm["setup_error"] is None
    assert [e["actor"] for e in dm["entries"] if e["what"] == "register_form"] == ["admin", "alice", "bob"]


def test_setup_failure_marks_probes(tmp_path, monkeypatch):
    # An app with no /register: every probe that needs users is feature_missing.
    from werkzeug.serving import make_server
    import threading
    from flask import Flask
    app = Flask("bare")
    app.get("/")(lambda: "hi")
    srv = make_server("127.0.0.1", 0, app)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setattr(run_audit, "load_all", lambda: PROBES[:1])
        out = tmp_path / "a"
        assert run_audit.main(["--target", f"http://127.0.0.1:{srv.server_port}/", "--out", str(out)]) == 0
        f = json.loads(open(out / "findings.jsonl").readline())
        assert f["status"] == "feature_missing" and "user setup failed" in f["reason"]
    finally:
        srv.shutdown()


def test_unreachable_target(tmp_path):
    out = tmp_path / "u"
    assert run_audit.main(["--target", "http://127.0.0.1:9/", "--out", str(out)]) == 5
    assert json.load(open(out / "summary.json"))["status"] == "target_unreachable"
