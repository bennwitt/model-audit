"""Run pinned engines against selected files on the local Docker daemon."""

import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from functools import lru_cache
from pathlib import Path
from typing import Any
from uuid import uuid4

from .artifacts import PICKLES, WEIGHTS, Artifact
from .report import Report, home

WORKER = Path(__file__).parent / "worker"
POLICY = tomllib.loads(Path(__file__).with_name("tools.toml").read_text())
SYFT = "anchore/syft@sha256:" + POLICY["tools"]["syft"]["sha256"]
GRYPE = "anchore/grype@sha256:" + POLICY["tools"]["grype"]["sha256"]
FAILED = (OSError, ValueError, subprocess.SubprocessError, KeyError, TypeError)


@lru_cache(maxsize=1)
def locked_packages(raw: bytes) -> dict[str, Any]:
    return {p["name"]: p for p in tomllib.loads(raw.decode())["package"]}


def manifest(report: Report) -> dict[str, str]:
    raw = (WORKER / "uv.lock").read_bytes()
    if hashlib.sha256(raw).hexdigest() != POLICY["lock_sha256"]:
        report.missing("manifest", "Unreviewed worker lock. Check tools.toml before rebuilding.")
        return {}
    packages = locked_packages(raw)
    expected = {}
    items = {}
    for name, entry in POLICY["tools"].items():
        item = entry.copy()
        if name not in ("syft", "grype"):
            package = packages[name]
            (wheel,) = package["wheels"]
            expected[name] = package["version"]
            item.update(version=package["version"], sha256=wheel["hash"].removeprefix("sha256:"))
        if not re.fullmatch("[a-f0-9]{64}", item["sha256"]):
            raise ValueError
        items[name] = item
    report.evidence["manifest"] = {**POLICY, "tools": items}
    report.check("manifest", detail=", ".join(f"{k} {v['version']}" for k, v in items.items()))
    return expected


def docker(args: list[str], data: bytes = b"", timeout: int = 300) -> bytes:
    socket = Path("/var/run/docker.sock")
    if sys.platform == "darwin" and (Path.home() / ".docker/run/docker.sock").exists():
        socket = Path.home() / ".docker/run/docker.sock"
    env = {k: v for k, v in os.environ.items() if k in ("HOME", "PATH", "TMPDIR", "USER")}
    return subprocess.run(
        ["docker", "--host", f"unix://{socket}", *args],
        input=data,
        env=env,
        capture_output=True,
        check=True,
        timeout=timeout,
    ).stdout


def receipt(folder: Path = WORKER) -> Path:
    digest = hashlib.sha256()
    for name in ["run.py", "pyproject.toml", "uv.lock", "Dockerfile", ".dockerignore"]:
        digest.update((folder / name).read_bytes())
    return home() / ("image-" + digest.hexdigest())


def image_id() -> str:
    image = receipt().read_text().strip()
    if not re.fullmatch("sha256:[a-f0-9]{64}", image):
        raise ValueError
    return image


def mount(src: Path, dst: str) -> list[str]:
    if "," in str(src) or not re.fullmatch(r"/[\w./ +@-]+", dst) or ".." in Path(dst).parts:
        raise ValueError
    return ["--mount", f"type=bind,src={src},dst={dst},readonly"]


def isolated(args: list[str], data: bytes = b"") -> bytes:
    name = "audit-" + uuid4().hex
    try:
        return docker(
            [
                "run",
                "--rm",
                "-i",
                "--name",
                name,
                "--pull=never",
                "--network=none",
                "--read-only",
                "--user",
                f"{os.getuid() or 65532}:{os.getgid() or 65532}",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,mode=1777,size=256m",
                "--pids-limit=128",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--memory=2g",
                "--cpus=2",
                *args,
            ],
            data,
        )
    except subprocess.TimeoutExpired:
        subprocess.run(
            ["docker", "--host", "unix:///var/run/docker.sock", "kill", name],
            capture_output=True,
            timeout=8,
        )
        raise


def worker(tool: str, mounts: list[str], *args: str, data: bytes = b"") -> dict[str, Any]:
    out = isolated([*mounts, image_id(), tool, *args], data)
    if len(out) > 32768:
        raise ValueError
    result = json.loads(out)
    if not isinstance(result, dict):
        raise ValueError
    return result


def tools(report: Report, install: bool, runtime: bool = True) -> None:
    try:
        expected = manifest(report)
        if not expected:
            return
        if install:
            tag = "model-audit:" + receipt().name[6:22]
            docker(["build", "-t", tag, str(WORKER)], timeout=1200)
            ident = docker(["image", "inspect", "--format", "{{.Id}}", tag]).decode().strip()
            receipt().write_text(ident)
        platform = (
            docker(["image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image_id()])
            .decode()
            .strip()
        )
        versions = worker("versions", [])
        if versions != expected or platform not in POLICY["platforms"]:
            raise ValueError
        report.evidence["worker_platform"] = platform
        report.evidence["tools"] = versions
        report.evidence["worker"] = image_id()
        report.check("worker", detail="Verified pinned package versions")
    except FAILED:
        report.missing("worker", "Check local Docker and run model-audit tools install")
    if runtime:
        for name, engine in (("syft", SYFT), ("grype", GRYPE)):
            try:
                if install:
                    docker(["pull", engine], timeout=600)
                info = json.loads(isolated([engine, "version", "-o", "json"]))
                if (
                    info["application"] != name
                    or info["version"] != POLICY["tools"][name]["version"]
                    or info["platform"] not in POLICY["platforms"]
                ):
                    raise ValueError
                report.evidence.setdefault("tools", {})[name] = info["version"]
                report.check(name, detail=f"{info['version']} {info['platform']} {engine}")
            except FAILED:
                report.missing(engine, "Install the pinned runtime engine")


def scan_engines(
    report: Report, files: list[Artifact], signature: Path | None = None, key: Path | None = None
) -> None:
    tools(report, False, False)
    if "tools" not in report.evidence:
        return

    def execute(tool: str, group: list[Artifact]) -> None:
        label = f"{tool} {group[0].name}" if len(group) == 1 else f"{tool} snapshot"
        try:
            mounts = []
            for f in group:
                if not f.unchanged():
                    raise ValueError
                mounts.extend(mount(f.source, "/data/" + f.name))
            if tool == "model-signing" and signature and key:
                mounts += mount(signature.resolve(), "/proof/sig") + mount(
                    key.resolve(), "/proof/key"
                )
            result = worker(tool, mounts, "/data/" + group[0].name)
            if (
                type(result.get("alerts")) is not int
                or result["alerts"] < 0
                or not all(f.unchanged() for f in group)
            ):
                raise ValueError
            if result["alerts"]:
                report.flag("scanner-alert", f"Inspect {label} before use")
            allowed = {"alerts"}
            if tool == "modelaudit":
                allowed.add("completed")
                if result.get("completed") is not True:
                    raise ValueError
            elif tool == "pillar-gguf-scanner":
                allowed.add("classification")
                if result.get("classification") not in {"clean", "suspicious", "malicious"}:
                    raise ValueError
            elif tool == "weightprobe":
                allowed.update(["fingerprint", "tensors"])
                if (
                    not re.fullmatch("[a-f0-9]{64}", result.get("fingerprint", ""))
                    or type(result.get("tensors")) is not int
                    or result["tensors"] < 1
                ):
                    raise ValueError
            if set(result) != allowed:
                raise ValueError
            report.check(label, detail=json.dumps(result, sort_keys=True))
        except FAILED:
            report.missing(label, "Scanner failed, timed out or returned incomplete evidence")

    for f in files:
        ext = f.path.suffix.lower()
        if ext in WEIGHTS | {".jinja", ".j2"} or f.path.name == "tokenizer_config.json":
            execute("modelaudit", [f])
        if ext == ".gguf":
            execute("pillar-gguf-scanner", [f])
        if ext in PICKLES:
            execute("picklescan", [f])
    for root in sorted({f.root for f in files}):
        group = [f for f in files if f.root == root]
        if any(f.path.suffix.lower() == ".safetensors" for f in group):
            execute("weightprobe", group)
    if signature and key and files:
        if len({f.root for f in files}) != 1:
            report.missing("model-signing", "Choose a single snapshot")
        else:
            execute("model-signing", files)
