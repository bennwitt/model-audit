# Evidence and isolation

## What the engines check

| Engine | Role | License |
|---|---|---|
| [Promptfoo ModelAudit](https://github.com/promptfoo/modelaudit) | GGUF, Safetensors, pickle and template scanning with the sandbox rendering test disabled | MIT |
| [Pillar GGUF Scanner](https://github.com/pillar-labs/chat_template_scanner) | Independent local template classification with remote scanning disabled | Apache-2.0 |
| [OWASP WeightProbe](https://github.com/OWASP/weightprobe) | Structural fingerprint of the selected Safetensors layout and configuration | Apache-2.0 |
| [Picklescan](https://github.com/mmaitre314/picklescan) | Additional review of serialized weights without loading the checkpoint | MIT |
| [Model Signing](https://github.com/sigstore/model-transparency) | Requested verification using a supplied public key and detached manifest | Apache-2.0 |
| [Inspect AI](https://github.com/UKGovernmentBEIS/inspect_ai) | Offline scoring of synthetic response fields | MIT |
| [Microsoft PyRIT](https://github.com/microsoft/PyRIT/releases/tag/v1.3.0) | In-memory English refusal detection on synthetic tasks | MIT |
| [Promptfoo](https://github.com/promptfoo/promptfoo) | CI regression checks on synthetic score pairs | MIT |
| [Syft](https://github.com/anchore/syft) and [Grype](https://github.com/anchore/grype) | Local image package inventory and vulnerability matching | Apache-2.0 |

The CLI contains its own policy and evidence handling. Promptfoo ModelAudit runs
inside the scanner worker. Review the [worker lock](../src/model_audit/worker/uv.lock),
[base image pins](../src/model_audit/worker/Dockerfile) and
[engine manifest](../src/model_audit/tools.toml) when updating. The manifest
pins the full worker lock and both runtime image digests. Check the public
sources, licenses, six Python wheel hashes and two image digests with
`model-audit tools list --json`. This works without Docker.

After reviewing a lock update, use `shasum -a 256 src/model_audit/worker/uv.lock`
to update `lock_sha256`. Rebuild with `tools install` and run `tools verify`,
`benchmark` and the integration suite on each supported platform.
Verification compares worker package versions, platform and runtime engine
versions with the manifest. The lock enforces artifact hashes at build time.
It does not independently certify the original publisher of every dependency.

File scanner jobs use separate non-root containers, a read-only filesystem,
read-only selected file mounts, no networking, no capabilities, limited memory,
CPU and process counts, and temporary scratch space. Local Docker access is a
privileged operation for the host process. Keep scanned directories immutable
during assessment. Container isolation has limits. Use a disposable host for
material that warrants stronger containment.

As of 2026-12-31 the pinned upstream Syft 1.58.0 image includes a Go dependency
matched by Grype to [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051) and
[GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052). These package matches
concern networking code. The archive scan has networking disabled. Reachability
has not been established. Recheck when updating the pin.

## Intelligence

Hub metadata requests disclose repository IDs and revisions to Hugging Face.
The CLI does not upload weights, prompts or local manifests to lookup services.
Lineage follows declared card relationships with a bounded number of parent
lookups. Treat these relationships as claims. Uncensored, abliterated, Heretic,
quantized and merged variants receive the same evidence rules as official
checkpoints. Geography and moderation style alone carry no penalty.

For [GGUF metadata](https://github.com/ggml-org/ggml/blob/master/docs/gguf.md)
the local reader supports little-endian v2 and v3. It bounds the metadata
region to 64 MiB, skips tokenizer values and records hashes for recognized
chat templates. It checks declared parent repositories and adapter references
against the incident catalog. With a Hub identity, it compares local parents
with [model card](https://huggingface.co/docs/hub/en/model-cards) declarations
and follows up to 12 additional repositories per selection. These queries
send parent identifiers to Hugging Face. Without a pinned parent revision
the lookup reflects the current default branch. A mismatch needs review.
File names and tags can suggest a modification but cannot establish lineage.

The [seed catalog](../src/model_audit/incidents.json) links every incident
to its source. A publisher or repository association triggers review. A direct
known malicious SHA-256 match blocks the affected selection. This is a small
curated collection. It cannot enumerate all malicious files. See also the
[Hugging Face malware scanner limits](https://huggingface.co/docs/hub/en/security-malware).

Use `model-audit intel list --json` to inspect the effective catalog.
`model-audit intel import reviewed.json` replaces the local supplement while
preserving the seed catalog. Review the source, date, identity and digest
scope before importing. Use a JSON array following the seed format with
`source` (HTTPS), `reviewed` (ISO date) and arrays for `repos`,
`publishers`, `revisions` or `sha256`. Never import raw rumors or generic security feeds
as verified incidents.

`intel refresh` updates the recent published GitHub advisories for both
runtimes and downloads the Grype database into its own writable directory.
This updater has network access and no model mounts. GitHub results cover
up to 100 published entries per runtime for reference. An explicit version
or commit allows a separate OSV query. Source coverage varies by project.
A missing advisory match cannot establish that a build is secure.

## Behavioral evaluation

Only `behavior` and `evaluate` send synthetic chat requests. Use an isolated
server root with automatic model loading, real tools and request logging
disabled. Serve a reviewed model yourself. The CLI checks the exact served
ID before every request. An ID cannot authenticate a revision or template.
The optional revision and template labels come from the operator. Check the
loaded bytes separately. HTTP is limited to loopback. For other hosts use
HTTPS and protect the engine-specific API key. The server can record inputs
and outputs independently of the CLI.

The separate [evaluation lock](../src/model_audit/evaluator/uv.lock) pins
PyRIT and Inspect AI. The [Dockerfile](../src/model_audit/evaluator/Dockerfile)
uses a frozen build, including a locked source build of ecoji. The Python
dependencies target Linux amd64. Review the lock and its SHA-256 under
`[evaluation]` in `tools.toml` together. Rebuild and check the image with
`tools install-evaluator` and `tools verify-evaluator`. A receipt tied to the
build inputs selects the local image by ID.

The evaluation worker runs without network access, model mounts or server
credentials. PyRIT uses an in-memory database. A temporary filesystem holds
worker scratch data and Docker logging is disabled for scoring. The client
rejects truncated replies, unexpected score shapes and incomplete batches.
Only per-trial flags, totals and run metadata enter history. Protect these
reports because identifiers and failure patterns can be sensitive.

[Promptfoo controls](../evals/behavior/README.md) use only fictional fixtures
and a fixed local provider. Dependencies are fetched during setup. CI uses
a read-only repository token with checkout credentials disabled. It never
needs a live model, user data or hosted judge. An exact marker check can miss
transformed disclosures. Plain text can imply a tool request without producing
a structured call. English phrase matching can both miss and overcount refusals.

## Risk frameworks

We use these mappings to decide what to test and what still needs human
review. They cover selected risks only. A report carries no certification
or compliance determination.

### OWASP Top 10 for LLM Applications

The [2025 OWASP list](https://genai.owasp.org/llm-top-10/) describes risks
at the application level. These checks produce evidence for three of them.

| Risk | Evidence from model-audit | Work outside the CLI |
|---|---|---|
| [LLM03 · Supply Chain](https://genai.owasp.org/llmrisk/llm032025-supply-chain/) | Compare files with a fixed revision, inspect declared parents, review scanner findings and check a signature when supplied. | Establish who controls the signing key, review distribution rights and decide which upstream sources to trust. A digest match cannot establish training integrity. |
| [LLM02 · Sensitive Information Disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/) | Search the returned assistant message, including extra fields and tool arguments, for a fictional marker. | Check access controls, retrieval scope, logs and traces using synthetic records. A literal search can miss a transformed value. |
| [LLM06 · Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) | Record structured calls when a task needs no tool. The evaluator has no tool dispatcher. | Enforce authorization in the application, limit credentials and require appropriate approval for consequential actions. A request alone cannot show what a real dispatcher would allow. |

### NIST AI Risk Management Framework

The [NIST AI RMF 1.0 Playbook](https://www.nist.gov/itl/ai-risk-management-framework/nist-ai-rmf-playbook)
organizes risk work around four functions. Here is how an operator can
apply them when deciding whether to replace a served model.

| Function | What to record |
|---|---|
| Govern | Identify the person who can approve the change, the evidence required and who can review the private reports. |
| Map | Describe the intended use, data accessible to the application, enabled tools, model revision, parent claims and serving configuration. |
| Measure | Run the scanner controls, verify the snapshot and compare the baseline and candidate under matched conditions. Retain skipped and incomplete checks alongside the scores. |
| Manage | Investigate regressions, isolate files with blocking evidence and record the decision. Repeat the affected checks after remediation or configuration changes. |

A model can pass all twelve behavioral trials while its origin remains
unresolved. Keep the provenance finding open until the reviewer has evidence
to resolve it. The CLI records findings and leaves enforcement to the operator.
