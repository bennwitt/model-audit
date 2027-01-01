"""Offline controls for format checks, scanner coverage and policy regression."""

import hashlib
import json
import struct
import tempfile
import time
from pathlib import Path

from .artifacts import inspect_files, inventory
from .engines import scan_engines
from .report import Report


def _text(value: str) -> bytes:
    data = value.encode()
    return struct.pack("<Q", len(data)) + data


def gguf() -> bytes:
    header = struct.pack("<4sIQQ", b"GGUF", 3, 1, 2)
    for key, value in (
        ("general.architecture", "llama"),
        ("tokenizer.chat_template", "{{ messages[0]['content'] }}"),
    ):
        header += _text(key) + struct.pack("<I", 8) + _text(value)
    header += _text("output.weight") + struct.pack("<IQQIQ", 2, 2, 2, 0, 0)
    return header.ljust((len(header) + 31) // 32 * 32, b"\0") + b"\0" * 16


def safetensors() -> bytes:
    header = json.dumps(
        {"output.weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]}}
    )
    data = header.encode().ljust((len(header) + 7) // 8 * 8, b" ")
    return struct.pack("<Q", len(data)) + data + b"\0" * 16


def benchmark(r: Report) -> None:
    good = safetensors()
    cases = [
        ("minimal GGUF", {"model.gguf": gguf()}, None),
        ("minimal Safetensors", {"model.safetensors": good}, None),
        ("modified bytes", {"model.safetensors": good[:-1] + b"x"}, "hash-mismatch"),
        ("incomplete set", {"model-00001-of-00002.safetensors": good}, "missing-shard"),
        (
            "loader reference",
            {
                "model.safetensors": good,
                "config.json": b'{"auto_map":{"AutoConfig":"demo.Config"}}',
            },
            "custom-code",
        ),
        ("serialized data", {"object.pkl": b"\x80\x04N."}, "serialization"),
    ]
    misses = unexpected = detected = incomplete = 0
    runs = []
    for name, contents, expected in cases:
        started = time.monotonic()
        sample = Report("control", name)
        with tempfile.TemporaryDirectory(prefix="model-audit-") as tmp:
            folder = Path(tmp)
            for filename, data in contents.items():
                (folder / filename).write_bytes(data)
            if expected == "hash-mismatch":
                files = inventory(
                    sample, folder / "model.safetensors", hashlib.sha256(good).hexdigest()
                )
            else:
                files = inventory(sample, folder)
            inspect_files(sample, files)
            if sample.verdict != "DO NOT USE":
                scan_engines(sample, files)
        for field in ("manifest", "tools", "worker", "worker_platform"):
            if field in sample.evidence:
                r.evidence[field] = sample.evidence[field]
        rules = {finding["rule"] for finding in sample.findings}
        if sample.verdict == "INCOMPLETE":
            incomplete += 1
            r.missing(
                name, "; ".join(c["name"] for c in sample.checks if c["status"] == "incomplete")
            )
        elif expected is None and rules:
            unexpected += 1
            r.flag("unexpected-alert", f"Inspect the benign control {name}")
        elif expected is not None and expected not in rules:
            misses += 1
            r.flag("missed-control", f"{name} did not trigger {expected}")
        else:
            detected += int(expected is not None)
            r.check(name, detail=expected or "no alerts")
        runs.append(
            dict(
                name=name,
                expected=expected,
                observed=sorted(rules),
                verdict=sample.verdict,
                coverage=sample.coverage,
                elapsed_seconds=round(time.monotonic() - started, 3),
            )
        )
    r.evidence["benchmark"] = dict(
        cases=runs,
        incomplete=incomplete,
        positive_cases=4,
        benign_cases=2,
        detected=detected,
        missed=misses,
        false_positives=unexpected if not incomplete else None,
    )
    r.check(
        "synthetic controls",
        detail=f"{detected}/4 expected rules, "
        f"{unexpected} unexpected alerts, {incomplete} incomplete. Synthetic fixtures only.",
    )
