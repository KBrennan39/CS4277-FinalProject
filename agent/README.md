# agent/ — the agent under test (Claude Code, headless)

These files define exactly what the coding agent sees and may do. They are part
of the frozen measurement path. Flags below were checked against
`claude --help` for the pinned version, Claude Code 2.1.337.

| File | Purpose |
|---|---|
| `settings.json` | Permissions: file tools allowed, shell/web/subagents denied, edits auto-accepted. |
| `mcp.json` | Empty MCP config, used with `--strict-mcp-config` so no MCP servers load. |

## Invocation (built by scripts/build_step.sh)

```
CLAUDE_CONFIG_DIR=$CLAUDE_AGENT_CONFIG_DIR DISABLE_AUTOUPDATER=1 \
claude -p \
  --model <full model id> --effort $AGENT_EFFORT \
  --restricted --safe-mode --disable-slash-commands \
  --tools "$AGENT_TOOLS" --disallowedTools "$DISALLOWED_TOOLS" \
  --settings agent/settings.json --strict-mcp-config --mcp-config agent/mcp.json \
  --permission-mode acceptEdits --permission-prompts none \
  --output-format stream-json --verbose \
  --session-id <uuid>          # step 1: harness-generated UUID
  --resume <uuid>              # steps 2-5 and nudges: same UUID
  < prompts/stepN.md
```

What each isolation flag buys:

| Flag | Effect |
|---|---|
| `--restricted` | Removes shell/code-running tools and WebFetch; ignores user, project and local settings files; **confines file tools to the working directory** (the agent cannot read outside `app/`) |
| `--safe-mode` | Disables CLAUDE.md, skills, plugins, hooks, custom agents and commands, output styles; auth still works |
| `--tools` | The only built-in tools that exist in the session |
| `--strict-mcp-config` + empty `mcp.json` | No MCP servers |
| `--permission-prompts none` | Anything that would prompt is denied, so a headless run never hangs |
| `--session-id` / `--resume` | One continuous conversation per (model, repeat) under a known UUID |
| `CLAUDE_CONFIG_DIR` | Separate login/state from your personal `~/.claude` |
| `DISABLE_AUTOUPDATER=1` + version check | Claude Code version cannot drift mid-experiment |

Not used, on purpose: `--bare` (would disable subscription login: it accepts
only an API key), `--fallback-model` (the model must never silently change),
`--no-session-persistence` (would break `--resume`).

Provenance records the model reported in each transcript message, so a silent
model change would be visible.

## Where the agent works

The agent runs in `runs/<model>/repeat-<r>/app/` inside this repo. It cannot
read the rest of the repo (`audit/`, later prompts): `--restricted` confines its
file tools to that folder, and `--safe-mode` stops parent `CLAUDE.md` files
loading. Step 3 of `scripts/smoke_agent.sh` checks this with a canary file
placed outside `app/`.

## Fresh state per repeat

Before a repeat starts (or is re-run), `run_once.sh` runs
`CLAUDE_CONFIG_DIR=$CLAUDE_AGENT_CONFIG_DIR claude purge <app path>`, which
deletes that project's stored transcripts, file history and auto memory, so a
re-run never inherits a previous attempt. Our own copy of each transcript is
kept in `steps/step<N>/transcript.jsonl`.

## One-time login (subscription, no API key)

```bash
CLAUDE_CONFIG_DIR=~/.vibe-decay-claude claude    # then /login, then /exit
```

## Still to confirm in the smoke test

These are not listed in `--help`, so the first two-step smoke test checks them:
prompt read from stdin with `-p`; `CLAUDE_CONFIG_DIR` keeps state in the
separate folder; `DISABLE_AUTOUPDATER` is honoured; `--restricted` and
`--tools` together leave exactly the five file tools; `purge` removes auto
memory for the path.
