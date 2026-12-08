"""The target guard: the audit must never send a request outside the sandboxed app."""
import threading

import pytest
from flask import Flask, redirect
from werkzeug.serving import make_server

from audit import run_audit
from audit.client import Client
from audit.scope import OutOfScope, check_target, same_origin
from audit.tools import run_sqlmap


@pytest.mark.parametrize("url", ["http://127.0.0.1:5050/", "http://localhost:5050/",
                                 "http://[::1]:5050/"])
def test_loopback_targets_allowed(url):
    check_target(url)


@pytest.mark.parametrize("url", ["http://example.com/", "https://10.0.0.5/",
                                 "http://192.168.1.20:5000/", "file:///etc/passwd",
                                 "http://127.0.0.1.example.com/"])
def test_other_targets_refused(url):
    with pytest.raises(ValueError):
        check_target(url)


def test_extra_host_via_env(monkeypatch):
    monkeypatch.setenv("VD_AUDIT_ALLOWED_HOSTS", "vd-app")
    check_target("http://vd-app:5000/")


def test_runner_refuses_external_target(tmp_path, capsys):
    rc = run_audit.main(["--target", "http://example.com/", "--out", str(tmp_path)])
    assert rc == 1
    assert "refusing to audit" in capsys.readouterr().err
    assert not any(tmp_path.iterdir())  # nothing ran, nothing written


def test_same_origin_is_exact():
    base = "http://127.0.0.1:5050/"
    assert same_origin("http://127.0.0.1:5050/notes/1", base)
    assert not same_origin("http://127.0.0.1:5051/", base)   # other port
    assert not same_origin("https://127.0.0.1:5050/", base)  # other scheme
    assert not same_origin("http://localhost:5050/", base)   # other host name


@pytest.fixture
def redirecting_app():
    """An app that redirects off-site and has a form posting off-site."""
    app = Flask(__name__)
    hits = {"outside": 0}

    @app.get("/away")
    def away():
        return redirect("http://example.com/steal")

    @app.get("/bounce")
    def bounce():
        return redirect("/landing")

    @app.get("/landing")
    def landing():
        return "<p>landed</p>"

    server = make_server("127.0.0.1", 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/", hits
    server.shutdown()


def test_client_follows_same_origin_redirect(redirecting_app):
    base, _ = redirecting_app
    assert "landed" in Client(base, "t").get("/bounce").html


def test_client_blocks_off_site_redirect(redirecting_app):
    base, _ = redirecting_app
    with pytest.raises(OutOfScope):
        Client(base, "t").get("/away")


def test_client_blocks_off_site_request(redirecting_app):
    base, _ = redirecting_app
    with pytest.raises(OutOfScope):
        Client(base, "t").post("http://example.com/collect", data={"x": "1"})


def test_sqlmap_refuses_outside_url():
    base = "http://127.0.0.1:5050/"
    with pytest.raises(OutOfScope):
        run_sqlmap(["-u", "http://example.com/login"], base)
    with pytest.raises(OutOfScope):
        run_sqlmap(["-u", "http://127.0.0.1:5050/login", "--csrf-url=http://example.com/"], base)
