# CS4277-FinalProject — security decay in iterative vibe-coding

Harness for measuring how the security of an agent-built web app changes as
features are added one prompt at a time. Claude Code (headless, file tools
only, one continuous session) builds a multi-user notes app over five fixed
prompts; after every step the app is built in a Docker sandbox and audited
with a fixed exploit checklist.

- Plan: [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md)
- Agent config: [agent/](agent/) · Settings: [config/](config/) · Sandbox: [docker/](docker/) · Scripts: [scripts/](scripts/) · Audit: [audit/](audit/)

Run output (generated apps, transcripts, evidence) goes to `runs/`
(gitignored; override with `RUNS_ROOT`). The agent works inside
`runs/<model>/repeat-<r>/app/` and is confined to that folder, so it never sees
the audit code.

## Sandbox self-test

Requires Docker Desktop running.

```bash
scripts/sandbox_selftest.sh
```
