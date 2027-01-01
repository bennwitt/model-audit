"""Read selected runtime evidence without running launch scripts or model servers."""

import json
import os
import re
from pathlib import Path
from typing import Any

from .artifacts import OID
from .engines import FAILED, GRYPE, SYFT, docker, isolated, mount
from .intel import ERRORS, lookup, request, server_root
from .report import Report, home

UPSTREAM = {"llama": "ggml-org/llama.cpp", "vllm": "vllm-project/vllm"}


def advisories(r: Report, engine: str, version: str | None, offline: bool) -> None:
    repo = UPSTREAM[engine]
    try:
        items, when = lookup(
            f"https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100",
            offline,
        )
        r.evidence.setdefault("advisories", {})[repo] = dict(
            checked=when, recent=[item["ghsa_id"] for item in items]
        )
        r.check(f"GitHub {repo}", detail=f"{len(items)} recent advisories, for reference")
    except ERRORS:
        r.missing("GitHub", f"Advisories unavailable for {repo}")
    if version is None:
        return
    payload: dict[str, Any]
    if OID.fullmatch(version):
        payload = {"commit": version}
    elif engine == "vllm" and re.fullmatch(r"\d+\.\d+\.\d+[\w.+-]*", version):
        payload = {"package": {"name": "vllm", "ecosystem": "PyPI"}, "version": version}
    else:
        r.missing("OSV", "Specify a full source commit or vLLM package version")
        return
    try:
        result, when = lookup("https://api.osv.dev/v1/query", offline, payload)
        hits = [item["id"] for item in result.get("vulns", []) if not item.get("withdrawn")]
        r.evidence["osv"] = dict(target=payload, checked=when, advisories=hits)
        if result.get("next_page_token"):
            r.missing("OSV", "Additional matches available")
        if hits:
            r.flag("runtime-advisories", f"Review {len(hits)} OSV matches before deployment")
        r.check("OSV", detail=when)
    except ERRORS:
        r.missing("OSV", "No current vulnerability data")


def refresh_db(r: Report) -> None:
    db = home() / "grype"
    db.mkdir(exist_ok=True)
    if db.is_symlink() or "," in str(db):
        raise ValueError
    try:
        docker(
            [
                "run",
                "--rm",
                "--pull=never",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,mode=1777,size=1g",
                "--user",
                f"{os.getuid() or 65532}:{os.getgid() or 65532}",
                "--mount",
                f"type=bind,src={db.resolve()},dst=/db",
                "-e",
                "GRYPE_DB_CACHE_DIR=/db",
                "-e",
                "GRYPE_CHECK_FOR_APP_UPDATE=false",
                GRYPE,
                "db",
                "update",
            ],
            timeout=600,
        )
        r.check("Grype database")
    except FAILED:
        r.missing("Grype database", "Install runtime engines and retry intel refresh")


def packages(r: Report, archive: Path) -> None:
    if not archive.is_file():
        raise ValueError
    try:
        sbom = isolated(
            [
                *mount(archive.resolve(), "/image.tar"),
                "-e",
                "SYFT_CHECK_FOR_APP_UPDATE=false",
                SYFT,
                "scan",
                "docker-archive:/image.tar",
                "-o",
                "syft-json",
            ]
        )
        count = len(json.loads(sbom)["artifacts"])
        if not count:
            raise ValueError
        r.check("Syft", detail=f"{count} packages")
        r.evidence["syft"] = SYFT
    except FAILED:
        r.missing("Syft", "Could not inventory the local docker save archive")
        return
    try:
        raw = isolated(
            [
                *mount((home() / "grype").resolve(), "/db"),
                "-e",
                "GRYPE_DB_CACHE_DIR=/db",
                "-e",
                "GRYPE_DB_AUTO_UPDATE=false",
                "-e",
                "GRYPE_CHECK_FOR_APP_UPDATE=false",
                GRYPE,
                "-o",
                "json",
            ],
            sbom,
        )
        data = json.loads(raw)
        alerts = [
            dict(
                id=m["vulnerability"]["id"],
                severity=m["vulnerability"]["severity"],
                package=m["artifact"]["name"],
                version=m["artifact"]["version"],
            )
            for m in data["matches"]
        ]
        db_info = home() / "grype" / "6" / "import.json"
        db_digest = json.loads(db_info.read_bytes()).get("digest") if db_info.is_file() else None
        r.evidence["grype"] = dict(
            image=GRYPE,
            matches=alerts,
            database_digest=db_digest,
            database=data.get("descriptor", {}).get("db", {}).get("built"),
        )
        r.check("Grype", detail=f"{len(alerts)} matches")
        if alerts:
            r.flag("package-advisories", "Review affected packages in the image")
    except FAILED:
        r.missing("Grype", "Run intel refresh and check image inventory")


def runtime(
    r: Report,
    engine: str,
    configs: list[Path],
    endpoint: str | None,
    container: str | None,
    version: str | None,
    archive: Path | None,
    offline: bool,
    router: str | None = None,
) -> None:
    if router:
        if engine != "llama" or endpoint:
            raise ValueError
        endpoint = router
    sources = []
    for path in configs:
        if not path.is_file() or path.stat().st_size > 2**20:
            raise ValueError
        sources.append(path.read_text())
        r.check("declared configuration", detail=path.name)
    if container:
        if not re.fullmatch(r"[\w][\w.-]{0,127}", container):
            raise ValueError
        try:
            obj = json.loads(docker(["container", "inspect", container]))[0]
            sources.append(" ".join(obj["Args"] + (obj["Config"]["Env"] or [])))
            r.evidence["container"] = dict(image=obj["Image"], running=obj["State"]["Running"])
            r.check("container configuration")
        except (*FAILED, IndexError):
            r.missing("container", "Could not inspect the selected container")
    if sources:
        text = "\n".join(line.split("#", 1)[0] for s in sources for line in s.splitlines())
        auth = re.search(
            r"--api-key(?:-file)?\b|\b(?:LLAMA|VLLM|ZLLAMA)_API_KEY\s*[:=]", text, re.I
        )
        r.evidence["auth_setting_present"] = bool(auth)
        if not auth and re.search(r"0\.0\.0\.0|\[::\]", text):
            r.flag("authentication-unconfirmed", "Verify authentication for the exposed listener")
        for pattern, rule, action in [
            (
                r"--trust-remote-code\b|trust_remote_code[=: ]+\s*true",
                "remote-code-enabled",
                "Review and pin custom code before enabling it",
            ),
            (
                r"--allowed-local-media-path|--tools\b|--mcp-config",
                "host-access",
                "Check permitted files and server tools",
            ),
            (
                r"--load-format[= ]+(pt|pytorch)\b",
                "pickle-loading",
                "Prefer audited data-only files",
            ),
            (r"0\.0\.0\.0|\[::\]", "all-interfaces", "Verify network isolation and authentication"),
        ]:
            if re.search(pattern, text, re.I):
                r.flag(rule, action)
        if engine == "vllm" and not re.search(r"--revision[ =]+[0-9a-f]{40,64}\b", text):
            r.flag("revision-unconfirmed", "Verify the effective weight revision")
        r.check("settings", detail="Static indicators only, flags do not prove execution")
    if endpoint:
        if offline:
            r.missing("inventory", "Offline mode")
        else:
            try:
                if router:
                    suffix, key = "/models", "LLAMA_API_KEY"
                elif engine == "llama":
                    suffix, key = "/api/models", "ZLLAMA_API_KEY"
                else:
                    suffix, key = "/v1/models", "VLLM_API_KEY"
                data = request(server_root(endpoint) + suffix, token=os.environ.get(key, ""))
                r.evidence["inventory_route"] = suffix
                r.evidence["models"] = [
                    dict(
                        id=m["id"],
                        state=(m.get("status") or {}).get("value", "advertised"),
                        stale=m.get("stale", False),
                    )
                    for m in data["data"]
                ]
                if data.get("live") is False or any(m["stale"] for m in r.evidence["models"]):
                    r.missing("inventory", "Manager returned stale evidence")
                else:
                    r.check("inventory", detail="Advertised IDs cannot verify weight identity")
            except ERRORS:
                r.missing("inventory", "Check endpoint and credentials")
    if version:
        advisories(r, engine, version, offline)
    else:
        r.flag("unknown-build", "Supply --version for advisory matching")
    if archive:
        packages(r, archive)
    if not (sources or endpoint or archive):
        r.missing("runtime", "Supply --config, --endpoint, --container or --image-archive")
