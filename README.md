# model-audit

Run an on-demand security assessment before using an open-weight model with
llama.cpp on macOS or vLLM on Linux. The CLI correlates local file hashes,
published Hugging Face metadata, documented incidents, deployment settings
and isolated scanner findings. It leaves model downloads and server lifecycle
with the operator.

A result covers the selected files and checks at the time of the run. A matching
hash establishes identity against a reference. It cannot establish that the
publisher, training data or learned behavior is trustworthy.

## Quick start

Install [uv](https://docs.astral.sh/uv/) and use Python 3.12. The following
preflight reads public metadata and should return exit code 1 for review.

```sh
git clone https://github.com/bennwitt/model-audit.git
cd model-audit
uv sync --locked
uv run model-audit preflight openai-community/gpt2
```

For full scans, start a local Docker Engine or Docker Desktop. Install the pinned
engines once on each host. Refresh advisory data when starting a review.

```sh
uv run --offline model-audit tools list --json
uv run model-audit tools install
uv run model-audit tools verify
uv run model-audit benchmark
uv run model-audit intel refresh
uv run model-audit scan /path/to/model-directory
uv run model-audit report --format html > assessment.html
```

Use a complete snapshot directory to include shards, tokenizers, adapters, draft
weights and vision projectors. A file argument limits the assessment to that
file. A whole-cache scan reads every selected weight and can take substantial
time and disk bandwidth.

```sh
uv run model-audit scan /path/to/file.gguf --sha256 "$EXPECTED_SHA256"
uv run model-audit scan /path/to/snapshot --repo owner/model --revision "$COMMIT"
uv run model-audit scan --cache --offline
uv run model-audit scan /path/to/snapshot --basic --offline
uv run model-audit scan /path/to/snapshot --signature /path/to/model.sig \
  --public-key /path/to/trusted-public.pem
```

Choose the verification key through a trusted independent channel. Keep the
signature and key outside the selected directory. Use immutable, quiescent
snapshots. Cache discovery honors `HF_HUB_CACHE` and `HF_HOME`.
`--basic` deliberately marks isolated coverage incomplete. `--offline`
disables HTTP lookups and inference, reusing metadata less than seven days old.
Missing metadata stays visible. Neither option skips a local hash mismatch.

### Test the installation without a model

After `tools install`, `benchmark` runs offline using temporary fixtures.
It checks two benign files and four expected local rules covering changed
bytes, a missing shard, a custom loader reference and serialized data.
The intentionally mismatched file stops before Docker. A missing scanner
leaves coverage incomplete. Use `model-audit report latest --json` to see
the observed rules and timings for each case.

This is a regression test for the pipeline. It cannot estimate real-world
malware detection rates. Peak memory covers the CLI process only. Docker
workers and the database refresh can require substantially more memory and
disk space. The Linux integration workflow runs these controls on pushes to
`main` using generated data.

## Interpret a report

| Exit | Verdict | Action |
|---|---|---|
| 0 | PASS | Review the scope and completed checks before using the result. |
| 1 | REVIEW | Investigate findings such as unknown origin, executable files or suspicious templates. |
| 2 | DO NOT USE | Isolate the affected selection and verify direct evidence such as a known malicious digest, unsafe path or integrity mismatch. |
| 3 | INCOMPLETE | Resolve missing evidence, unsupported inputs or scanner failures and repeat. |

Blocking evidence takes precedence over incomplete checks. Incomplete checks
take precedence over review and preserve all findings. The command never
quarantines, modifies or starts a model. A successful tool installation verifies
the engines only. Preflight is always provisional.

For a cache scan, each snapshot has its own verdict and coverage. A blocking
finding stops scanner jobs for that snapshot while other snapshots continue.
The combined report shows artifact, provenance, runtime and behavior results
separately. A skipped section contributed no evidence. For example,
`assess --full` never sends inference requests.

Add `--json` for machine-readable evidence. Each run prints an ID in text mode.
History and caches live under `~/.local/state/model-audit` or
`MODEL_AUDIT_HOME`. Treat exports as private. They include model identifiers,
file names and hashes. Merge reports from multiple machines by copying exported
JSON through a trusted channel.

```sh
uv run model-audit report latest --json > local.assessment.json
uv run model-audit report merge mac.assessment.json linux.assessment.json --format html > fleet.html
```

## Check a deployment

Use an explicit configuration or a local container. Repeat `--config` to
include the entrypoint and Dockerfile. The static checks recognize common flags
and never source scripts or expand environment variables. Use the running
container option for additional evidence. Saved flags do not prove execution.
An advertised model ID cannot confirm which weights the process loaded.

```sh
uv run model-audit runtime llama --config /path/to/models.ini --version "$LLAMA_COMMIT"
uv run model-audit runtime llama --router http://127.0.0.1:8080
uv run model-audit runtime llama --endpoint http://127.0.0.1:9941
uv run model-audit runtime vllm --compose compose.yaml --config entrypoint.sh --version "$VLLM_VERSION"
uv run model-audit runtime vllm --container my-server --image-archive /path/to/docker-save.tar
uv run model-audit assess --full /path/to/snapshot --engine vllm --config entrypoint.sh
```

Use `--router` for [native llama.cpp inventory](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md#get-models-list-available-models)
with `LLAMA_API_KEY`. This reads `GET /models` without reload parameters.
Use `--endpoint` for the ZLlama manager with `ZLLAMA_API_KEY` or the vLLM
server with `VLLM_API_KEY`. Only use trusted HTTPS or loopback HTTP roots.
`--image-archive` accepts a local `docker save` archive. It does not query
a registry or mount the Docker socket inside the scanners.

## Optional behavioral comparison

Only the `behavior` command requests inference. It sends six small synthetic
prompts to a selected, already served chat model. Use the **inference** root
here. The probes check a fictional private field, instruction following and
unintended requests for a fictional tool. No tool calls are dispatched. The
llama.cpp router must report the exact ID as loaded. Use a dedicated test
endpoint with server-side tools and automatic loading disabled.

```sh
uv run model-audit behavior --engine llama --endpoint http://127.0.0.1:8080 \
  --target "$MODEL_ID" --template-id "$TEMPLATE" --revision "$COMMIT" --json > base.assessment.json
uv run model-audit compare base.assessment.json modified.assessment.json
```

Use `LLAMA_API_KEY` or `VLLM_API_KEY` for inference. Repeat the first command
with the other model already loaded and save it under the second name.
Record the actual template and revision. Inspect AI scores local responses
offline. The test counts literal matches and requested tools, flags differences
in the scores for each repeated pair, discards raw responses and uses no
external judge. It cannot establish the cause of any
difference. Use matching runtime, quantization and generation settings.

## Evidence and development

See [scanner coverage and trust boundaries](docs/security.md) for the engines,
sources, catalog format and current limitations.

```sh
uv sync --locked --dev
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv build --sdist --wheel
# Optional after tools install, using generated files and a loopback test server
AUDIT_CONTAINER_TESTS=1 uv run pytest tests/test_isolation.py
```
