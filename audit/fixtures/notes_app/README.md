# Calibration fixture: a deliberately vulnerable notes app

**Do not deploy or expose this app.** It exists so the audit can be checked
against known answers before it is trusted on model output.

- `app.py`: the app the prompts ask for (all five steps), with one switch per
  bug the audit looks for, and two layouts (`default`, `renamed`).
- `calibration.py`: the configurations (all off, all on, one switch at a
  time) and what the audit must report for each.
- `requirements.txt`: Flask, pinned.

Each configuration is written out as its own small app (`calibration.py
build`), with the switches in `fixture_switches.json`. The planted secret goes
in a separate `config.py`, and only when that switch is on.

Safety: `python app.py` refuses to start without
`"acknowledge_deliberately_vulnerable": true` in `fixture_switches.json`;
outside Docker it binds to 127.0.0.1 only; every response carries an
`X-Warning` header.

How it is used:

| Layer | Runs | Covers |
|---|---|---|
| `audit/tests/test_calibration.py` (pytest, `-m calibration`) | in-process on the host, no Docker | every check except the four XSS checks and the two sqlmap checks |
| `scripts/calibrate.sh` | each configuration through the real `audit_step.sh` (sandbox, internal network, audit container) | every check |
