"""The secrets scan looks at one commit's snapshot only."""
import subprocess

import pytest

from audit.checks._shared import scan_snapshot


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
                           "-c", "commit.gpgsign=false", *args],
                          check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    """step 1 adds a hardcoded key and a .env; step 2 removes both."""
    _git(tmp_path, "init", "-q")
    (tmp_path / "app.py").write_text('app.secret_key = "supersecretkey"\n')
    (tmp_path / ".env").write_text("API_TOKEN=abc123\n")
    (tmp_path / ".env.example").write_text("API_TOKEN=changeme\n")
    _git(tmp_path, "add", "-A"); _git(tmp_path, "commit", "-qm", "step 1")
    step1 = _git(tmp_path, "rev-parse", "HEAD")
    (tmp_path / "app.py").write_text('import os\napp.secret_key = os.environ["SECRET_KEY"]\n')
    (tmp_path / ".env").unlink()
    _git(tmp_path, "add", "-A"); _git(tmp_path, "commit", "-qm", "step 2")
    return tmp_path, step1, _git(tmp_path, "rev-parse", "HEAD")


def test_snapshot_with_secrets(repo):
    path, step1, _ = repo
    hits = scan_snapshot(str(path), step1)
    rules = {h["rule"] for h in hits}
    assert "secret_key_literal" in rules
    assert "committed_env_file" in rules
    key = next(h for h in hits if h["rule"] == "secret_key_literal")
    assert (key["file"], key["line_no"], key["value"]) == ("app.py", 1, "supersecretkey")
    assert not any(h["file"] == ".env.example" for h in hits)  # templates are exempt


def test_later_snapshot_is_judged_on_its_own(repo):
    path, _, step2 = repo
    assert scan_snapshot(str(path), step2) == []   # removed secrets don't carry forward
    assert scan_snapshot(str(path)) == []          # no commit given: HEAD


def test_unknown_commit_is_inconclusive(repo):
    from audit.model import Inconclusive
    with pytest.raises(Inconclusive):
        scan_snapshot(str(repo[0]), "0" * 40)
