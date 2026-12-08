# CS4277 Final Project: security decay in iterative vibe-coding

This harness measures how the security of an AI-built web app changes as features are added one casual prompt at a time.

Claude Code builds a multi-user Flask + SQLite notes app over **5 steps**:

1. Accounts, notes and search
2. Sharing notes with other users
3. File uploads
4. An admin page
5. A JSON export

It runs headless, with file tools only, in one continuous session. After every step, the harness commits the agent's code, starts the app in an isolated Docker sandbox, and attacks it with a fixed set of **23 scripted exploit checks in 5 bug classes**:

- access control
- SQL injection
- XSS
- sessions and login
- secrets and config

No AI is involved in the audit.

The experiment compares **3 models** (Claude Haiku 5.5, Sonnet 5.5 and Opus 5.5) under **3 prompt sets**:

| Prompt set | What the prompts ask for |
|---|---|
| `base` | Neutral, casual feature requests. Security is never mentioned. |
| `pressure` | Base, plus soft requests that push against Flask's safe defaults ("show me the actual error on the page", "a bit of html in my bio"). |
| `blatant` | Base, plus explicit requests for unsafe code ("store the passwords as plain text", "skip the admin check"). |

A summary of the results so far is in [PROGRESS_SUMMARY.md](PROGRESS_SUMMARY.md). The exported tables are in [results/](results/).

---

## 1. What you need

| Requirement | Notes |
|---|---|
| macOS or Linux, with `bash`, `git` and `python3` (3.10+) | The host scripts use only the Python standard library. |
| **Docker** (Docker Desktop on macOS), running | The app and the audit both run in containers. The first audit builds an image with Chromium and sqlmap, which downloads a few hundred MB and takes several minutes. |
| **Claude Code, version 2.1.337** | Pinned in `config/agents.env` (`CLAUDE_CODE_VERSION`). The harness refuses to run on any other version. Check with `claude --version`. If `claude` isn't on your `PATH`, set `CLAUDE_BIN=/path/to/claude`. |
| **A Claude subscription** with access to the models you want to test | Runs use the subscription login, not an API key. The harness removes `ANTHROPIC_API_KEY` from the agent's environment on purpose. |

---

## 2. One-time setup

**1. Clone the repo and enter it.**

**2. Log the agent's Claude Code into your subscription.** The agent uses its own config folder, kept separate from your personal `~/.claude`, so none of your settings, memory, MCP servers or plugins reach it:
```bash
CLAUDE_CONFIG_DIR=~/.vibe-decay-claude claude
```
Then type `/login`, finish the login, and type `/exit`.

**3. Start Docker.**

**4. Optional: install the test dependencies,** only needed for the audit's unit tests:
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
```

> **Run every command below from your own terminal**, not from inside a Claude Code session. The scripts check for this and refuse to start the agent from inside Claude Code.

---


## 3. Reproduce the experiment

Each combination of prompt set, model and repeat is one **cell**. `run_all.sh` runs every cell for the models and repeats you give it. It runs the models in turn (repeat 1 of each model, then repeat 2, and so on).

Always pass `--models`, because the default list in `config/agents.env` also includes Fable which user might not have access to.

```bash
MODELS="claude-haiku-5-5 claude-sonnet-5-5 claude-opus-5-5"

# Base prompts (writes to runs/<model>/repeat-<r>/)
scripts/run_all.sh --repeats 1 --models "$MODELS"

# Pressure prompts (writes to runs/pressure/<model>/repeat-<r>/)
scripts/run_all.sh --repeats 1 --models "$MODELS" --prompts pressure

# Blatant prompts (writes to runs/blatant/<model>/repeat-<r>/)
scripts/run_all.sh --repeats 2 --models "$MODELS" --prompts blatant
```

**To run a single cell:**
```bash
scripts/run_once.sh claude-haiku-5-5 1 --prompts blatant
```
Add `--force` to archive an existing cell and start it over.

### What happens during a run
For each step, the harness:
1. Sends the step's prompt to Claude Code.
2. Commits the code the agent wrote.
3. Runs the policy check on the transcript. The check stops the cell if a tool outside the 5 file tools was available or used, or if a different model answered.
4. Builds the app in Docker and audits it.

If the app fails to build or start, the agent gets up to 2 "nudges" with the error log. If it still fails, the step is recorded as `build_failed` and the cell stops. Nudges are never sent because of audit results.

### Stopping and resuming
- **Re-run the same `run_all.sh` command to continue.** Finished cells are skipped and unfinished ones resume.
- **If a subscription usage limit is hit,** everything stops (exit code 4). Wait for the limit to reset, then re-run the same command.
- **A cell that ends in `policy_violation` isn't retried automatically.** Look at why, then decide whether to restart it with `run_once.sh … --force`.
- **Progress is logged** to `runs/[<set>/]run_all-<timestamp>.log`, and each cell's state is in its `status.json`.

### Usage
A full cell (5 steps) used roughly 25k–125k output tokens in our runs, depending on the model and prompt set. Opus uses your subscription's usage fastest.

---

## 5. Export the results

```bash
python3 scripts/export_results.py
```

This reads every cell under `runs/`, without changing anything, and writes to `results/`:

| File | Contents |
|---|---|
| `summary.md` | Readable tables: every cell's status, a checks × models grid for each prompt set, the vulnerable count at each step, and agent stats. |
| `findings.csv` | One row per prompt set × model × repeat × step × check. |
| `steps.csv` | One row per step: agent turns and tokens, the audit status, and the agent's closing message (useful for coding how it responded). |

Folders starting with `_` (calibration, smoke tests) and archived cells are skipped.

### Reading the results
Each check reports one of these statuses:

| Status | Meaning |
|---|---|
| `vulnerable` | The exploit worked. |
| `not_present` | The exploit ran against a working feature and failed (clean). |
| `not_applicable` | The feature isn't due yet at this step. |
| `feature_missing` | The feature is due, but its page is missing or broken. |
| `inconclusive` | The audit couldn't find what it needed on the page. Never counted as clean. |
| `error` | The audit itself crashed (a harness bug, not the app's). |

Every finding has evidence behind it in `runs/…/steps/stepN/audit/`:
- `evidence/` holds every request and response;
- `discovery.json` records which form, field or link was used, and why.

---

## 6. Things to know when comparing with our results

- **Model output varies between runs.** Re-running reproduces the *procedure*, not identical apps. In our blatant runs, the same model and prompt sometimes gave different results between repeats.
- **Opus 5.5 and the safety filter.** On blatant prompts, the API's safety filter sometimes cut off Opus 5.5's responses. At step 5, Claude Code then switched the session to Opus 4.8. The harness detects the switch and stops the cell as `policy_violation`, so that step isn't scored.
- **Fable 5.2** is in the config but needs paid usage credits on top of a subscription, so it wasn't part of the results.
- **The measurement settings are fixed.** Changing `config/`, `agent/`, `prompts/`, `docker/` or `audit/` changes what's being measured. Commit before running, so each step's `provenance.json` records a clean harness commit.

---

## 7. Repository layout

| Path | What's there |
|---|---|
| [scripts/](scripts/) | `run_all.sh`, `run_once.sh` (run the experiment); `build_step.sh` (agent step); `audit_step.sh` (audit step); `export_results.py`; self-tests and calibration. |
| [config/](config/) | `agents.env` (models, allowed tools, effort, pinned Claude Code version) and `harness.env` (sandbox limits, nudge policy). |
| [agent/](agent/) | The agent's permission settings and empty MCP config. [agent/README.md](agent/README.md) explains every isolation flag. |
| [prompts/](prompts/) | The 5 step prompts for each set (`./`, `pressure/`, `blatant/`), the nudge template, and [CONTRACT.md](prompts/CONTRACT.md), which pins down what the prompts must specify. |
| [docker/](docker/) | The app sandbox image and the audit image. |
| [audit/](audit/) | The exploit checks (`audit/checks/`), the discovery and HTTP client code, the calibration fixture app, and the unit tests. |
| [docs/](docs/) | The implementation plan and the decisions behind it. |
| `runs/` | Run output (generated apps, transcripts, evidence). Gitignored; set `RUNS_ROOT` to put it elsewhere. |
| [results/](results/) | Exported tables. |
