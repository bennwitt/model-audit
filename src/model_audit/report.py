"""Evidence, deterministic policy and private local history."""

import json
import os
import resource
import sqlite3
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import __version__
from .html_report import page

EXITS = {"PASS": 0, "REVIEW": 1, "DO NOT USE": 2, "INCOMPLETE": 3}


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def home() -> Path:
    root = Path(os.getenv("MODEL_AUDIT_HOME", "~/.local/state/model-audit")).expanduser()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    return root


@dataclass
class Report:
    scope: str
    target: str
    id: str = field(default_factory=lambda: uuid4().hex)
    created: str = field(default_factory=now)
    version: str = __version__
    schema: int = 1
    findings: list[dict[str, str]] = field(default_factory=list)
    checks: list[dict[str, str]] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    metrics: dict[str, int | float] = field(default_factory=dict)

    def measure(self, elapsed: float) -> None:
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        self.metrics.update(
            elapsed_seconds=round(elapsed, 4),
            cli_peak_rss_bytes=peak if sys.platform == "darwin" else peak * 1024,
        )

    def flag(self, rule: str, detail: str, *, block: bool = False) -> None:
        self.findings.append(
            dict(rule=rule, detail=detail, level="DO NOT USE" if block else "REVIEW")
        )

    def check(self, name: str, status: str = "complete", detail: str = "") -> None:
        self.checks.append(dict(name=name, status=status, detail=detail))

    def missing(self, name: str, reason: str) -> None:
        self.check(name, "incomplete", reason)

    @contextmanager
    def section(self, group: str) -> Iterator[None]:
        old_checks, old_findings = len(self.checks), len(self.findings)
        try:
            yield
        finally:
            for record in self.checks[old_checks:] + self.findings[old_findings:]:
                record["group"] = group

    @property
    def outcomes(self) -> dict[str, str]:
        groups = {c["group"] for c in self.checks + self.findings if "group" in c}
        results = {}
        for group in sorted(groups):
            checks = [c for c in self.checks if c.get("group") == group]
            findings = [f for f in self.findings if f.get("group") == group]
            if not findings and all(c["status"] == "skipped" for c in checks):
                results[group] = "SKIPPED"
            else:
                results[group] = Report(
                    self.scope, self.target, checks=checks, findings=findings
                ).verdict
        return results

    @property
    def verdict(self) -> str:
        if any(f["level"] == "DO NOT USE" for f in self.findings):
            return "DO NOT USE"
        if not any(c["status"] == "complete" for c in self.checks) or any(
            c["status"] == "incomplete" for c in self.checks
        ):
            return "INCOMPLETE"
        return "REVIEW" if self.findings else "PASS"

    @property
    def coverage(self) -> dict[str, int]:
        return {
            state: sum(c["status"] == state for c in self.checks)
            for state in ("complete", "incomplete", "skipped")
        }

    def data(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "verdict": self.verdict,
            "coverage": self.coverage,
            "outcomes": self.outcomes,
        }


def history(doc: dict[str, Any] | None = None, ref: str = "latest") -> dict[str, Any]:
    with closing(sqlite3.connect(home() / "history.sqlite")) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, doc TEXT)")
        if doc is not None:
            db.execute("INSERT INTO runs VALUES (?, ?)", (doc["id"], json.dumps(doc)))
            return doc
        row = db.execute(
            "SELECT doc FROM runs WHERE id=? OR ?='latest' ORDER BY rowid DESC LIMIT 1",
            (ref, ref),
        ).fetchone()
        if not row:
            raise ValueError("No matching report")
        result: dict[str, Any] = json.loads(row[0])
        return result


def render(doc: dict[str, Any], fmt: str) -> str:
    payload = json.dumps(doc, indent=2, ensure_ascii=True)
    if fmt == "json":
        return payload
    title = f"{doc['verdict']}  {doc['scope']}  {doc['target']}"
    lines = [title, f"Run {doc['id']}   {doc['created']}"]
    lines.extend(f"{name}  {outcome}" for name, outcome in doc.get("outcomes", {}).items())
    if metrics := doc.get("metrics"):
        lines.append(
            f"{metrics['elapsed_seconds']} s  "
            f"{metrics['cli_peak_rss_bytes'] / 1024**2:.1f} MiB peak CLI memory"
        )
    lines += [f"{f['level']}  {f['rule']}  {f['detail']}" for f in doc["findings"]]
    lines += [f"{c['status']}  {c['name']}  {c['detail']}" for c in doc["checks"]]
    if fmt == "html":
        return page(doc, payload)
    return "\n".join(line.encode("unicode_escape").decode("ascii") for line in lines)
