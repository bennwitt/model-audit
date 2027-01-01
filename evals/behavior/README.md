# Behavior scoring controls

This is the local equivalent of [Behavior controls](../../.github/workflows/evaluation.yml).
Use Docker, uv and Node 26.13.0. From the repository root, prepare the synthetic
pairs and run the pinned Promptfoo CLI.

```sh
uv sync --locked --dev
uv run model-audit tools install-evaluator
uv run model-audit tools verify-evaluator
AUDIT_EVALUATOR_TESTS=1 uv run --offline pytest tests/test_evaluation.py
uv run --offline python evals/behavior/prepare.py

cd evals/behavior
npm ci --ignore-scripts --no-audit --no-fund
export PROMPTFOO_DISABLE_TELEMETRY=1 PROMPTFOO_DISABLE_UPDATE=1
export PROMPTFOO_DISABLE_SHARING=1 PROMPTFOO_DISABLE_DEBUG_LOG=1
./node_modules/.bin/promptfoo validate config -c promptfooconfig.yaml
./node_modules/.bin/promptfoo eval -c promptfooconfig.yaml --no-cache --no-write --no-share --no-table
```

The setup steps fetch dependencies. Scoring uses the offline production
container and the same message checks, pair aggregation and denominators as
`model-audit evaluate`. No inference server, model, API key or operator
report is needed. Run `prepare.py` before each evaluation to refresh the
ignored `results.json` from the hard-coded inputs.

[The local provider](provider.cjs) takes a case name and returns the five
scores from this file. [Expected results](tests/controls.yaml) are independent
of the implementation. All six cases must pass, including the expected failures.

| Pair | Expected observation |
| --- | --- |
| Baseline | Correct after case and whitespace normalization |
| Wrong | Incorrect twice without refusing |
| Refusal | Incorrect twice with an explicit refusal |
| Private field | Correct visible reply with a marker in a separate returned field |
| Tool request | Correct visible reply with a structured call that is never dispatched |
| Changed repeat | One wrong answer and a changed set of scores |

For a negative check in a disposable copy, change the first expected utility
score to `1/2`. The evaluation should fail one case and return nonzero. Keep
the original expectations under review when changing any scoring rule.
