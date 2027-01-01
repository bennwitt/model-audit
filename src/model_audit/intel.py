"""Anonymous, bounded metadata lookups and reviewed incident records."""

import hashlib
import http.client
import json
import re
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from .artifacts import OID, PICKLES, SHA, WEIGHTS, Artifact
from .lineage import REPO, modifications
from .report import Report, home, now

ERRORS = (
    OSError,
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    RecursionError,
    http.client.HTTPException,
)


def server_root(url: str) -> str:
    """Append only fixed routes to user-selected deployment roots."""
    if any(char in url for char in ("?", "#", "\\")) or not urlsplit(url).hostname:
        raise ValueError
    return url.rstrip("/")


def request(url: str, payload: dict[str, Any] | None = None, token: str = "") -> Any:
    parsed = urlsplit(url)
    if parsed.username or parsed.password or parsed.fragment or not parsed.hostname:
        raise ValueError
    connection: http.client.HTTPConnection
    if parsed.scheme == "https":
        connection = http.client.HTTPSConnection(parsed.hostname, parsed.port, timeout=15)
    elif parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
        connection = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=15)
    else:
        raise ValueError
    headers = {"User-Agent": "model-audit/0.1", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        path = parsed.path + ("?" + parsed.query if parsed.query else "")
        connection.request(
            "GET" if payload is None else "POST",
            path,
            None if payload is None else json.dumps(payload),
            headers,
        )
        res = connection.getresponse()
        if res.status != 200:
            raise ValueError
        data = res.read(8_388_609)
        if len(data) > 8_388_608:
            raise ValueError
        return json.loads(data)
    finally:
        connection.close()


def records(path: Path) -> list[dict[str, Any]]:
    rows = json.loads(path.read_bytes())
    if not isinstance(rows, list) or not rows:
        raise ValueError
    for row in rows:
        if (
            not isinstance(row, dict)
            or not urlsplit(row["source"]).hostname
            or urlsplit(row["source"]).username is not None
            or urlsplit(row["source"]).query
            or not row["source"].startswith("https://")
            or set(row) - {"source", "reviewed", "repos", "publishers", "sha256", "revisions"}
            or not any(row.get(k) for k in ("repos", "publishers", "sha256", "revisions"))
        ):
            raise ValueError
        date.fromisoformat(row["reviewed"])
        for field, pattern in [
            ("repos", REPO),
            ("publishers", re.compile(r"[\w.-]+")),
            ("sha256", SHA),
            ("revisions", OID),
        ]:
            values = row.get(field, [])
            if not isinstance(values, list) or any(not pattern.fullmatch(v) for v in values):
                raise ValueError
        if "sha256" in row:
            row["sha256"] = [v.lower() for v in row["sha256"]]
    return rows


def catalog(report: Report, add: Path | None = None) -> list[dict[str, Any]]:
    local = home() / "reviewed.json"
    if add:
        rows = records(add)
        local.write_text(json.dumps(rows))
    rows = records(Path(__file__).with_name("incidents.json"))
    if local.exists():
        rows += records(local)
    report.evidence["catalog"] = {
        "incidents": len(rows),
        "last_review": max(r["reviewed"] for r in rows),
        "sha256": hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest(),
    }
    report.check("reviewed incidents", detail=f"{len(rows)} sources")
    return rows


def lookup(url: str, offline: bool, payload: dict[str, Any] | None = None) -> tuple[Any, str]:
    name = hashlib.sha256((url + json.dumps(payload, sort_keys=True)).encode()).hexdigest()
    file = home() / (name + ".json")
    if not offline:
        entry = {"time": now(), "data": request(url, payload)}
        file.write_text(json.dumps(entry))
    else:
        entry = json.loads(file.read_text())
        if (datetime.now(UTC) - datetime.fromisoformat(entry["time"])).days >= 7:
            raise ValueError("stale metadata")
    return entry["data"], entry["time"]


def assess_provenance(
    report: Report, files: list[Artifact], repo: str | None, revision: str | None, offline: bool
) -> None:
    rows = catalog(report)

    def association(name: str) -> None:
        for row in rows:
            if name in row.get("repos", []) or name.split("/")[0] in row.get("publishers", []):
                msg = f"{name} appears in {row['source']}. Check the exact revision."
                if not any(f["detail"] == msg for f in report.findings):
                    report.flag("incident-association", msg)

    def known(digest: str, name: str) -> None:
        for row in rows:
            if digest in row.get("sha256", []):
                report.flag(
                    "known-artifact", f"Isolate {name}. Match from {row['source']}", block=True
                )

    groups: dict[tuple[str, str], list[Artifact]] = {}
    if repo:
        groups[repo, revision or "main"] = files
    for f in files:
        known(f.meta["sha256"], f.name)
        for parent in f.meta.get("declared_parents", []):
            association(parent)
        if origin := f.meta.get("gguf", {}).get("source"):
            association(origin)
        if not repo and "repo" in f.meta:
            groups.setdefault((f.meta["repo"], f.meta["revision"]), []).append(f)
    if files and not repo and any("repo" not in f.meta for f in files):
        report.flag("local-origin", "Supply --repo and --revision to verify local provenance")
    report.evidence["repositories"] = []
    pending = list(groups)
    seen = set(pending)
    while pending:
        name, rev = pending.pop(0)
        local_files = groups.get((name, rev), [])
        if not REPO.fullmatch(name) or not re.fullmatch(r"[\w.-]{1,128}", rev) or ".." in rev:
            report.missing("identity", "Invalid Hugging Face repository or revision")
            continue
        association(name)
        url = f"https://huggingface.co/api/models/{name}/revision/{quote(rev)}"
        try:
            data, when = lookup(url + "?blobs=true&securityStatus=true", offline)
            commit = data["sha"]
            if not OID.fullmatch(commit) or (OID.fullmatch(rev) and rev != commit):
                raise ValueError
            for row in rows:
                if commit in row.get("revisions", []):
                    report.flag("incident-revision", f"Review {name}@{commit} per {row['source']}")
            security = data.get("securityRepoStatus") or {}
            siblings = {x["rfilename"]: x for x in data["siblings"]}
            card = data.get("cardData") or {}
            parents = card.get("base_model") or []
            if isinstance(parents, str):
                parents = [parents]
            if not isinstance(parents, list):
                raise ValueError
            declared = {p for f in local_files for p in f.meta.get("declared_parents", [])}
            if (
                declared
                and parents
                and declared.isdisjoint(p for p in parents if isinstance(p, str))
            ):
                report.flag("lineage-conflict", f"Compare local and published parents for {name}")
            tags = data.get("tags", [])
            if not isinstance(tags, list):
                tags = []
            item: dict[str, Any] = dict(
                repo=name,
                publisher=name.split("/")[0],
                declared_country=card.get("country")
                if isinstance(card.get("country"), str)
                else None,
                modifications=modifications(name, card.get("base_model_relation"), *tags[:100]),
                revision=commit,
                checked=when,
                parents=parents,
                relation=card.get("base_model_relation"),
                license=card.get("license"),
                files=len(siblings),
                source=f"https://huggingface.co/{name}/tree/{commit}",
            )
            report.evidence["repositories"].append(item)
            if not security.get("scansDone"):
                report.flag("hub-coverage", f"Hub scanning is unconfirmed for {name}")
            if security.get("filesWithIssues") or data.get("disabled"):
                report.flag("hub-warning", f"Review the security status of {name}@{commit}")
            if (name, rev) in groups:
                if not OID.fullmatch(rev) and files:
                    report.flag("mutable-revision", f"Pin {name} to {commit}")
                if not local_files:
                    item["artifacts"] = []
                    for filename, sibling in siblings.items():
                        digest = (sibling.get("lfs") or {}).get("sha256", "")
                        known(digest, filename)
                        if Path(filename).suffix.lower() in WEIGHTS:
                            item["artifacts"].append(
                                dict(name=filename, sha256=digest, size=sibling.get("size"))
                            )
                        if Path(filename).suffix.lower() in PICKLES | {".py", ".sh", ".so"}:
                            report.flag("remote-code", f"Review {filename} before selecting files")
                    if not item["artifacts"]:
                        report.flag("no-weights", "No supported weight files listed")
                    report.flag("preflight", "Verify the selected local files before loading")
                for f in local_files:
                    entry = siblings.get(f.name, {})
                    digest = (entry.get("lfs") or {}).get("sha256")
                    if digest and SHA.fullmatch(digest):
                        matches = digest.lower() == f.meta["sha256"]
                    elif not entry.get("lfs") and OID.fullmatch(entry.get("blobId", "")):
                        matches = f.git_blob(entry["blobId"]) == entry["blobId"]
                    else:
                        report.flag("unverified-file", f"No upstream digest confirmed for {f.name}")
                        continue
                    if not matches or entry.get("size", f.identity.st_size) != f.identity.st_size:
                        report.flag(
                            "hash-mismatch", f"{f.name} differs from {name}@{commit}", block=True
                        )
                    else:
                        f.meta["verified_revision"] = commit
            report.check("Hugging Face", detail=f"{name}@{commit} {when}")
            for parent in [*parents, *sorted(declared)]:
                if not isinstance(parent, str) or not REPO.fullmatch(parent):
                    report.flag("parent-reference", f"Check ancestry metadata of {name}")
                    continue
                association(parent)
                if (parent, "main") not in seen:
                    if len(seen) >= len(groups) + 12:
                        report.missing("lineage", "Parent lookup limit reached")
                        continue
                    seen.add((parent, "main"))
                    pending.append((parent, "main"))
        except ERRORS:
            report.missing("Hugging Face", f"Missing or stale metadata for {name}@{rev}")
