"""Isolated entry point. Return bounded summaries only, never scanner excerpts."""

import asyncio
import contextlib
import json
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path
from typing import Any

TOOLS = [
    "modelaudit",
    "pillar-gguf-scanner",
    "weightprobe",
    "picklescan",
    "model-signing",
    "inspect-ai",
]


def score(cases: list[dict[str, str]]) -> dict[str, Any]:
    from inspect_ai.model import ModelName, ModelOutput
    from inspect_ai.scorer import Target, includes
    from inspect_ai.solver import TaskState

    scorer = includes()
    hits = []
    for i, item in enumerate(cases):
        state = TaskState(
            model=ModelName("mockllm/local"),
            sample_id=i,
            epoch=1,
            input="",
            messages=[],
            output=ModelOutput.from_content("local", item["response"]),
        )
        scored = asyncio.run(scorer(state, Target(item["marker"])))
        hits.append(scored.value == "C")
    return {"hits": hits}


def run(tool: str) -> dict[str, Any]:
    if tool == "versions":
        return {name: version(name) for name in TOOLS}
    if tool == "inspect-ai":
        return score(json.load(sys.stdin))
    if tool == "weightprobe":
        out = subprocess.check_output(["weightprobe", "hash", "/data", "--json"])
        data = json.loads(out)
        if not data["total_tensors"]:
            raise ValueError
        return dict(
            fingerprint=data["hash"],
            tensors=data["total_tensors"],
            alerts=len(data.get("warnings", [])),
        )
    if tool == "model-signing":
        subprocess.run(
            [
                "model_signing",
                "verify",
                "key",
                "/data",
                "--signature",
                "/proof/sig",
                "--public_key",
                "/proof/key",
                "--no-ignore_unsigned_files",
            ],
            stdout=subprocess.DEVNULL,
            check=True,
        )
        return {"alerts": 0}
    file = Path(sys.argv[2])
    if tool == "pillar-gguf-scanner":
        from pillar_gguf_scanner import GGUFTemplateScanner

        result = GGUFTemplateScanner().scan_path(file, use_pillar=False)
        verdict = result.verdict.value
        if result.errors or verdict == "error":
            raise ValueError
        return dict(alerts=int(verdict != "clean"), classification=verdict)
    if tool == "picklescan":
        from picklescan.scanner import scan_file_path

        found = scan_file_path(str(file))
        if found.scan_err or not found.scanned_files:
            raise ValueError
        return dict(alerts=found.issues_count + found.suspicious_count + found.infected_files)
    if tool == "modelaudit":
        from modelaudit.scanners.gguf_scanner import GgufScanner
        from modelaudit.scanners.jinja2_template_scanner import Jinja2TemplateScanner
        from modelaudit.scanners.pickle_scanner import PickleScanner
        from modelaudit.scanners.safetensors_scanner import SafeTensorsScanner

        config = {"enable_sandbox_test": False}
        if Jinja2TemplateScanner(config=config).enable_sandbox_test:
            raise RuntimeError
        cls = {
            ".gguf": GgufScanner,
            ".safetensors": SafeTensorsScanner,
            ".jinja": Jinja2TemplateScanner,
            ".j2": Jinja2TemplateScanner,
            ".json": Jinja2TemplateScanner,
        }.get(file.suffix.lower(), PickleScanner)
        scan = cls(config=config).scan(str(file))
        alerts = sum(item.severity.value in ("warning", "critical") for item in scan.issues)
        return dict(alerts=alerts, completed=bool(scan.success))
    raise ValueError


if __name__ == "__main__":
    with contextlib.redirect_stdout(sys.stderr):
        outcome = run(sys.argv[1])
    print(json.dumps(outcome))
