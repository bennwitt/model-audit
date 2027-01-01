# 0002. Isolate behavioral scoring from inference and CI

## Status

Accepted.

## Context

A static scan can establish a file digest. Checking how a served model handles
a private field requires inference. The optional scorers have substantial
dependencies and should receive neither server credentials nor weight files.
A public CI runner cannot reproduce an operator's serving configuration.

## Decision

Keep the original six-request suite for saved comparisons. Add a versioned
twelve-request suite with its own locked, separate Docker worker. The CLI
owns endpoint validation and fixed synthetic requests. It checks readiness,
records structured call attempts and sends a bounded batch to the offline
worker over standard input. The worker uses Inspect AI and PyRIT in memory.
The CLI accepts only boolean scores and derives pair consistency locally.

Use Promptfoo with fixed synthetic controls and independent expectations on
GitHub-hosted runners. Use the same worker and scoring code locally and in CI.
Keep all live inference and results on the operator's system.

## Consequences

Building the optional evaluator requires network access and Linux amd64
support, including emulation on Apple silicon. File scanning remains independent.
A failing control can stop CI. A passing control shows that the selected
examples produced the expected scores. A passing model evaluation applies
only to the selected requests, revision and serving context.
