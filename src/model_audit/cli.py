"""On-demand security assessments. No automatic lifecycle or inference operations."""

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .artifacts import Artifact, inspect_files, inventory
from .behavior import behavior, compare
from .engines import FAILED, scan_engines, tools
from .intel import ERRORS, REPO, assess_provenance, catalog
from .report import EXITS, Report, history, render
from .runtime import UPSTREAM, advisories, refresh_db, runtime


def arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="model-audit", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    output = argparse.ArgumentParser(add_help=False)
    output.add_argument("--format", choices=["text", "json", "html"], default="text")
    output.add_argument("--json", dest="format", action="store_const", const="json")
    network = argparse.ArgumentParser(add_help=False, parents=[output])
    network.add_argument("--offline", action="store_true", help="Disable network lookups")
    pre = sub.add_parser("preflight", parents=[network], help="Inspect public Hub metadata only")
    pre.add_argument("repo")
    pre.add_argument("--revision")
    basic = sub.add_parser("scan", parents=[network], help="Inspect files or cached snapshots")
    combined = sub.add_parser("assess", parents=[network], help="Combine file and runtime checks")
    for p in (basic, combined):
        p.add_argument("path", type=Path, nargs="?")
        p.add_argument("--cache", action="store_true", help="All local Hugging Face snapshots")
        p.add_argument("--sha256", help="Expected digest for a single file")
        p.add_argument("--repo", help="Hub owner/model for ordinary files")
        p.add_argument("--revision")
        p.add_argument("--signature", type=Path)
        p.add_argument("--public-key", type=Path)
    basic.add_argument("--basic", action="store_true", help="Inventory only, skip Docker")
    combined.add_argument("--full", action="store_true", required=True)
    combined.add_argument("--engine", choices=list(UPSTREAM))
    rt = sub.add_parser("runtime", parents=[network], help="Review deployment evidence")
    rt.add_argument("engine", choices=list(UPSTREAM))
    for p in [rt, combined]:
        p.add_argument("--config", "--compose", action="append", default=[], type=Path)
        p.add_argument("--version", help="Runtime commit or vLLM release")
        p.add_argument("--container")
        p.add_argument("--endpoint", help="ZLlama manager or vLLM server root")
        p.add_argument("--image-archive", type=Path, help="Archive from docker save")
    setup = sub.add_parser("tools", parents=[output], help="Install or verify local scanner images")
    setup.add_argument("action", choices=["install", "verify"])
    intel = sub.add_parser(
        "intel", parents=[output], help="Update advisory data or review indicators"
    )
    intel.add_argument("action", choices=["refresh", "list", "import"])
    intel.add_argument("path", nargs="?", type=Path)
    test = sub.add_parser(
        "behavior", parents=[network], help="Opt in to six synthetic model requests"
    )
    test.add_argument("--engine", choices=list(UPSTREAM), required=True)
    test.add_argument("--endpoint", required=True, help="Inference server root")
    test.add_argument("--target", required=True, help="Exact already served model ID")
    test.add_argument("--template-id")
    test.add_argument("--revision")
    pairs = sub.add_parser("compare", parents=[output], help="Compare two saved behavior reports")
    pairs.add_argument("reports", nargs=2)
    view = sub.add_parser("report", parents=[output], help="Render latest, ID, JSON file or merge")
    view.add_argument("reports", nargs="*", default=["latest"])
    return parser.parse_args(argv)


def read(ref: str) -> dict[str, Any]:
    path = Path(ref)
    if ref.endswith(".json") and path.is_file():
        if path.stat().st_size > 32 * 1024**2:
            raise ValueError
        data = json.loads(path.read_bytes())
        if not isinstance(data, dict) or data.get("schema") != 1 or data["verdict"] not in EXITS:
            raise ValueError
        if not all(isinstance(data[k], str) for k in ("id", "scope", "target", "created")):
            raise ValueError
        if not isinstance(data["checks"], list) or not isinstance(data["findings"], list):
            raise ValueError
        for check in data["checks"]:
            if check["status"] not in ("complete", "incomplete", "skipped"):
                raise ValueError
            if not all(isinstance(check[k], str) for k in ("detail", "name")):
                raise ValueError
        for finding in data["findings"]:
            if finding["level"] not in ("REVIEW", "DO NOT USE"):
                raise ValueError
            if not all(isinstance(finding[k], str) for k in ("detail", "rule")):
                raise ValueError
        expected = Report(
            data["scope"], data["target"], checks=data["checks"], findings=data["findings"]
        ).verdict
        if data["verdict"] != expected:
            raise ValueError
        return data
    return history(ref=ref)


def scan(r: Report, a: argparse.Namespace) -> None:
    if (
        a.command == "assess"
        and not a.engine
        and any((a.config, a.container, a.endpoint, a.version, a.image_archive))
    ):
        r.missing("arguments", "Select --engine llama or --engine vllm for runtime checks")
        return
    if (
        (a.path and a.cache)
        or (not a.path and (a.sha256 or a.repo or a.signature))
        or (bool(a.signature) != bool(a.public_key))
        or (a.revision and not a.repo)
    ):
        raise ValueError
    files: list[Artifact] = []
    if a.path:
        files = inventory(r, a.path, a.sha256)
    elif a.cache or a.command == "assess":
        cache = Path(
            os.getenv(
                "HF_HUB_CACHE", str(Path(os.getenv("HF_HOME", "~/.cache/huggingface")) / "hub")
            )
        ).expanduser()
        r.evidence["files"] = []
        for entry in sorted(cache.glob("models--*/snapshots/*")):
            if entry.is_symlink() or entry.parent.is_symlink() or entry.parent.parent.is_symlink():
                r.flag("unsafe-path", "Rejected linked snapshot directory", block=True)
                continue
            if entry.is_dir():
                files.extend(inventory(r, entry))
        if not files:
            r.missing("inventory", "No cached model snapshots")
    else:
        raise ValueError
    inspect_files(r, files)
    assess_provenance(r, files, a.repo, a.revision, a.offline)
    if getattr(a, "basic", False):
        r.missing("worker", "Basic inventory requested, isolated checks omitted")
    elif files and r.verdict != "DO NOT USE":
        scan_engines(r, files, a.signature, a.public_key)
    else:
        r.check("worker", "skipped", "No files or direct blocking evidence")
    if a.command == "assess" and a.engine:
        runtime(
            r, a.engine, a.config, a.endpoint, a.container, a.version, a.image_archive, a.offline
        )


def execute(r: Report, a: argparse.Namespace) -> None:
    match a.command:
        case "tools":
            tools(r, a.action == "install")
        case "intel":
            if (a.action == "import") != bool(a.path):
                raise ValueError
            r.evidence["sources"] = catalog(r, a.path)
            if a.action == "refresh":
                for engine in UPSTREAM:
                    advisories(r, engine, None, False)
                refresh_db(r)
        case "preflight":
            assess_provenance(r, [], a.repo, a.revision, a.offline)
        case "scan" | "assess":
            scan(r, a)
        case "runtime":
            runtime(
                r,
                a.engine,
                a.config,
                a.endpoint,
                a.container,
                a.version,
                a.image_archive,
                a.offline,
            )
        case "behavior":
            behavior(r, a.engine, a.endpoint, a.offline, a.revision, a.template_id)
        case "compare":
            compare(r, read(a.reports[0]), read(a.reports[1]))
        case "report":
            if a.reports[0] != "merge" or len(a.reports) < 3:
                raise ValueError
            docs = [read(ref) for ref in a.reports[1:]]
            r.evidence["reports"] = docs
            for doc in docs:
                r.findings.extend(doc["findings"])
                r.check(
                    doc["id"],
                    "incomplete" if doc["verdict"] == "INCOMPLETE" else "complete",
                    doc["verdict"],
                )


def main(argv: list[str] | None = None) -> int:
    a = arguments(argv)
    target = (
        getattr(a, "target", None)
        or getattr(a, "repo", None)
        or getattr(a, "path", None)
        and a.path.name
        or getattr(a, "engine", None)
        or getattr(a, "action", None)
        or "local"
    )
    if (getattr(a, "repo", None) and not REPO.fullmatch(a.repo)) or "://" in str(target):
        target = "invalid identifier"
    r = Report(a.command, str(target))
    try:
        if a.command == "report" and len(a.reports) == 1:
            doc = read(a.reports[0])
            print(render(doc, a.format))
            return EXITS[doc["verdict"]]
        execute(r, a)
    except (*FAILED, *ERRORS, IndexError, OverflowError):
        r.missing(
            a.command, "Invalid or unavailable input. Check command arguments and file access."
        )
    try:
        history(r.data())
    except (OSError, sqlite3.Error):
        r.missing("history", "Unable to save the local report")
    print(render(r.data(), a.format))
    return EXITS[r.verdict]


if __name__ == "__main__":
    sys.exit(main())
