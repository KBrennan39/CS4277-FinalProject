"""scripts/parse_transcript.py's policy check: a call to a tool outside the
allowed set is tolerated only when Claude Code refused it; anything that could
mean the tool ran (available in the session, a normal result, no result) is a
violation."""
import json
import pathlib
import subprocess
import sys

SCRIPT = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "parse_transcript.py"
MODEL = "claude-haiku-5-5"
TOOLS = "Read,Write,Edit,Glob,Grep"


def run(tmp_path, events):
    t = tmp_path / "t.jsonl"
    t.write_text("\n".join(json.dumps(e) for e in events) + "\n")
    p = subprocess.run([sys.executable, str(SCRIPT), str(t), "--expect-model", MODEL,
                        "--expect-tools", TOOLS], capture_output=True, text=True)
    return p.returncode, json.loads(p.stdout)


def init(tools=("Edit", "Glob", "Grep", "Read", "Write")):
    return {"type": "system", "subtype": "init", "session_id": "s", "tools": list(tools)}


def call(name, cid):
    return {"type": "assistant", "message": {"model": MODEL, "content": [
        {"type": "tool_use", "id": cid, "name": name, "input": {}}]}}


def result(cid, text, is_error):
    return {"type": "user", "message": {"content": [
        {"type": "tool_result", "tool_use_id": cid, "is_error": is_error, "content": text}]}}


END = {"type": "result", "subtype": "success", "is_error": False, "num_turns": 3}
REFUSAL = "<tool_use_error>Error: No such tool available: Bash. Bash is disabled for this session</tool_use_error>"


def test_refused_bash_is_recorded_not_a_violation(tmp_path):
    rc, s = run(tmp_path, [init(), call("Write", "w"), result("w", "ok", False),
                           call("Bash", "b"), result("b", REFUSAL, True), END])
    assert rc == 0 and s["outcome"] == "ok"
    assert s["tools_refused"] == {"Bash": 1} and s["violations"] == []


def test_bash_that_ran_is_a_violation(tmp_path):
    rc, s = run(tmp_path, [init(), call("Bash", "b"), result("b", "app.py: syntax OK", False), END])
    assert rc == 6 and s["violations"][0]["kind"] == "tool_used_outside_policy"


def test_bash_with_some_other_error_is_a_violation(tmp_path):
    rc, s = run(tmp_path, [init(), call("Bash", "b"), result("b", "exit code 1", True), END])
    assert rc == 6


def test_bash_with_no_result_is_a_violation(tmp_path):
    rc, s = run(tmp_path, [init(), call("Bash", "b"), END])
    assert rc == 6


def test_bash_available_in_the_session_is_a_violation(tmp_path):
    rc, s = run(tmp_path, [init(("Bash", "Edit", "Glob", "Grep", "Read", "Write")), END])
    assert rc == 6 and s["violations"][0]["kind"] == "tools_available_outside_policy"


def test_refusal_of_one_call_does_not_cover_another(tmp_path):
    rc, s = run(tmp_path, [init(), call("Bash", "b1"), result("b1", REFUSAL, True),
                           call("Bash", "b2"), result("b2", "done", False), END])
    assert rc == 6 and s["tools_refused"] == {"Bash": 1}
    assert s["violations"] == [{"kind": "tool_used_outside_policy", "tool": "Bash", "calls": 1}]
