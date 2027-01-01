"""Evidence, deterministic policy and private local history."""

import html
import json
import os
import sqlite3
from contextlib import closing
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import __version__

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

    def flag(self, rule: str, detail: str, *, block: bool = False) -> None:
        self.findings.append(
            dict(rule=rule, detail=detail, level="DO NOT USE" if block else "REVIEW")
        )

    def check(self, name: str, status: str = "complete", detail: str = "") -> None:
        self.checks.append(dict(name=name, status=status, detail=detail))

    def missing(self, name: str, reason: str) -> None:
        self.check(name, "incomplete", reason)

    @property
    def verdict(self) -> str:
        if any(f["level"] == "DO NOT USE" for f in self.findings):
            return "DO NOT USE"
        if not any(c["status"] == "complete" for c in self.checks) or any(
            c["status"] == "incomplete" for c in self.checks
        ):
            return "INCOMPLETE"
        return "REVIEW" if self.findings else "PASS"

    def data(self) -> dict[str, Any]:
        return {**asdict(self), "verdict": self.verdict}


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
    lines += [f"{f['level']}  {f['rule']}  {f['detail']}" for f in doc["findings"]]
    lines += [f"{c['status']}  {c['name']}  {c['detail']}" for c in doc["checks"]]
    if fmt == "html":
        body = html.escape("\n".join(lines[1:]))
        return (
            '<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
            "style-src 'unsafe-inline'\"><title>Model audit</title>"
            "<style>body{font:16px/1.6 system-ui;color:#163044;max-width:70rem;margin:5% auto;"
            "padding:1rem}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eef4f5;"
            "padding:1.25rem}h1{overflow-wrap:anywhere}summary{cursor:pointer}</style>"
            f"<h1>{html.escape(title)}</h1><pre>{body}</pre><details><summary>Evidence</summary>"
            f"<pre>{html.escape(payload)}</pre></details>"
        )
    return "\n".join(line.encode("unicode_escape").decode("ascii") for line in lines)
