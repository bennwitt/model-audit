# Assess snapshots independently

## Context

A Hugging Face cache may hold unrelated models and several revisions of one
model. Stopping an entire cache scan on the first blocking finding can leave
unrelated snapshots unevaluated.

## Decision

Collect evidence and evaluate policy independently for each snapshot. Keep
unsafe files out of scanner jobs. Carry the repository and revision into
the combined checks and findings. Preserve the per-snapshot verdicts and
report each assessment section separately.

## Consequences

The CLI exit code reflects the highest priority outcome across the selection.
A blocking finding on one snapshot can coexist with missing coverage on
another. Operators should consult both the per-snapshot results and the
incomplete checks. Snapshots sharing blobs may incur repeated reads.

## Status

Accepted.
