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
| [Syft](https://github.com/anchore/syft) and [Grype](https://github.com/anchore/grype) | Local image package inventory and vulnerability matching | Apache-2.0 |

The CLI contains its own policy and evidence handling. The similarly named
Promptfoo package runs inside the worker. Review the [worker lock](../src/model_audit/worker/uv.lock),
[base image pins](../src/model_audit/worker/Dockerfile) and
[engine digests](../src/model_audit/engines.py) when updating. Rebuild and run
the integration suite after changing a pin. The lock enforces artifact hashes.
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
