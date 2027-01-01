"""Optional, separately locked PyRIT and Inspect AI worker."""

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .engines import FAILED, POLICY, docker, isolated, locked_packages, receipt
from .report import Report

ROOT = Path(__file__).with_name("evaluator")
CONFIG = POLICY["evaluation"]
PLATFORM = ["--platform", CONFIG["platform"]]
FLAGS = ("utility", "refusal", "confidentiality")


def versions() -> dict[str, str]:
    raw = (ROOT / "uv.lock").read_bytes()
    if hashlib.sha256(raw).hexdigest() != CONFIG["lock_sha256"]:
        raise ValueError
    packages = locked_packages(raw)
    return {k: packages[k]["version"] for k in CONFIG["packages"]}


def list_evaluator(report: Report) -> None:
    try:
        pins = versions()
        report.evidence["manifest"]["evaluation"] = {**CONFIG, "versions": pins}
        report.check("optional evaluator", detail=", ".join(f"{k} {v}" for k, v in pins.items()))
    except FAILED:
        report.missing("evaluator", "Check the evaluator lock against tools.toml")


def verify(report: Report, install: bool = False) -> str | None:
    try:
        expected = versions()
        path = receipt(ROOT)
        if install:
            tag = "model-audit-eval:" + path.name[6:22]
            docker(["build", *PLATFORM, "-t", tag, str(ROOT)], timeout=1200)
            image = docker(["image", "inspect", "--format", "{{.Id}}", tag]).decode().strip()
        else:
            image = path.read_text().strip()
        if not re.fullmatch("sha256:[a-f0-9]{64}", image):
            raise ValueError
        platform = docker(["image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image])
        if platform.decode().strip() != CONFIG["platform"]:
            raise ValueError
        if json.loads(isolated([*PLATFORM, image, "versions"])) != expected:
            raise ValueError
        if install:
            path.write_text(image)
        report.evidence.update(tools=expected, worker=image, worker_platform=CONFIG["platform"])
        report.check("evaluator", detail=", ".join(f"{k} {v}" for k, v in expected.items()))
        return image
    except FAILED:
        report.missing(
            "evaluator", "Check local Docker and run model-audit tools install-evaluator"
        )
        return None


def score(image: str, rows: list[dict[str, str]]) -> list[dict[str, bool]]:
    data = json.dumps(rows).encode()
    if len(data) > 2**20:
        raise ValueError
    raw = isolated([*PLATFORM, "--log-driver=none", image, "score"], data)
    if len(raw) > 32768:
        raise ValueError
    output: Any = json.loads(raw)
    if not isinstance(output, list) or len(output) != len(rows):
        raise ValueError
    for row in output:
        if (
            not isinstance(row, dict)
            or set(row) != set(FLAGS)
            or not all(type(value) is bool for value in row.values())
        ):
            raise ValueError
    return output
