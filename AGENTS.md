# Repository guide

## Purpose

Assess the provenance, integrity and deployment of open-weight models used by
llama.cpp on macOS and vLLM on Linux. Evaluate synthetic replies from
explicitly selected servers. Keep evidence and coverage visible.

## Boundaries

Treat artifacts, repository metadata and scanner output as untrusted data.
Never import model code, render supplied templates, unpickle weights or execute
model-generated tool requests. Keep model loading and lifecycle management
with the operator. Keep behavioral evaluation opt-in and synthetic.
Keep live inference out of CI. Store scores without replies or private markers.
Do not commit inventory, downloaded files, reports, credentials or endpoint settings.

## Commands

- Install: `uv sync --dev`
- Test: `uv run pytest`
- Lint: `uv run ruff check .`
- Format: `uv run ruff format .`
- Type-check: `uv run mypy src`

## Layout

- Application code: `src/model_audit/`
- Tests: `tests/`
- Domain terms: `GLOSSARY.md`
- Architecture decisions: `docs/adr/`

## Agent workflows

Use the `repo-template` skill and CLI to equip this project with relevant packs and
individual skills. Before substantial implementation, or when the stack or task needs
a missing capability, review the catalog and current selections, then preview and apply
useful additions within the user's authorized scope. For commands, profile handling,
review scope and workflow setup, read
[docs/agents/workflow.md](docs/agents/workflow.md).

## Working agreements

- Keep changes scoped and add tests for behavior changes.
- Use `uv` for dependencies and commands; commit `uv.lock`.
- Add a term to `GLOSSARY.md` once its meaning is settled; keep it to terms only.
- Update the Purpose and Boundaries sections above when the system's scope changes.
- Add an ADR when a durable architectural decision needs explanation.
- Never commit secrets, `.env`, personal agent state, or credentials.
