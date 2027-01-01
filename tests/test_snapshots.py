import hashlib
import json
import struct

import pytest

from model_audit.cli import main


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("MODEL_AUDIT_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("HF_HUB_CACHE", str(tmp_path / "hub"))


def test_assess_isolates_each_snapshot_and_keeps_strongest_verdict(tmp_path, monkeypatch, capsys):
    from model_audit import cli

    seen = []
    for repo in ["good", "bad"]:
        folder = tmp_path / "hub" / f"models--vendor--{repo}" / "snapshots" / ("a" * 40)
        folder.mkdir(parents=True)
        content = b"GGUF" + struct.pack("<IQQ", 3, 0, 0)
        (folder / "model.gguf").write_bytes(content)
        if repo == "bad":
            (folder / "link.gguf").symlink_to(tmp_path / "outside")

    def observe(r, files, *args):
        seen.append([f.meta["repo"] for f in files])
        r.check("test scanner")

    monkeypatch.setattr(cli, "scan_engines", observe)
    assert main(["assess", "--full", "--offline", "--json"]) == 2
    doc = json.loads(capsys.readouterr().out)
    assert seen == [["vendor/good"]]
    summaries = {s["target"]: s["verdict"] for s in doc["evidence"]["snapshots"]}
    assert summaries == {
        "vendor/good@" + "a" * 40: "INCOMPLETE",
        "vendor/bad@" + "a" * 40: "DO NOT USE",
    }
    assert len(doc["evidence"]["files"]) == 2
    assert "vendor/bad" in doc["findings"][0]["detail"]


def _string(value):
    encoded = value.encode()
    return struct.pack("<Q", len(encoded)) + encoded


def test_gguf_reads_declared_parent_and_template_without_disclosing_template(tmp_path, capsys):
    path = tmp_path / "Example-Heretic-Q4_K_M.gguf"
    template = "private example {{ messages }}"
    gguf = struct.pack("<4sIQQ", b"GGUF", 3, 1, 5)
    gguf += (
        _string("tokenizer.ggml.tokens")
        + struct.pack("<IIQ", 9, 8, 2)
        + _string("a")
        + _string("b")
    )
    for key, value in [
        ("general.base_model.0.repo_url", "https://huggingface.co/glockr1/ballr7"),
        ("general.architecture", "llama"),
        ("general.finetune", "Heretic"),
        ("tokenizer.chat_template", template),
    ]:
        gguf += _string(key) + struct.pack("<I", 8) + _string(value)
    gguf += _string("output.weight") + struct.pack("<IQQIQ", 2, 2, 2, 0, 0)
    path.write_bytes(gguf.ljust((len(gguf) + 31) // 32 * 32, b"\0") + b"\0" * 16)
    main(["scan", str(path), "--basic", "--offline", "--json"])
    output = capsys.readouterr().out
    assert "private example" not in output
    report = json.loads(output)
    file = report["evidence"]["files"][0]
    assert file["gguf"]["architecture"] == "llama"
    assert (
        file["gguf"]["templates"]["tokenizer.chat_template"]
        == hashlib.sha256(template.encode()).hexdigest()
    )
    assert file["modifications"] == ["heretic", "quantized"]
    assert file["declared_parents"] == ["glockr1/ballr7"]
    assert "incident-association" in {f["rule"] for f in report["findings"]}


def test_gguf_declared_length_is_bounded(tmp_path, capsys):
    path = tmp_path / "bad.gguf"
    path.write_bytes(struct.pack("<4sIQQQ", b"GGUF", 3, 1, 1, 2**63))
    main(["scan", str(path), "--basic", "--offline", "--json"])
    assert "invalid-header" in capsys.readouterr().out


def test_tool_manifest_is_available_without_docker(monkeypatch, capsys):
    monkeypatch.setenv("PATH", "")
    assert main(["tools", "list", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)["evidence"]["manifest"]
    assert set(data["tools"]) == {
        "modelaudit",
        "pillar-gguf-scanner",
        "weightprobe",
        "picklescan",
        "model-signing",
        "inspect-ai",
        "syft",
        "grype",
    }
    assert set(data["platforms"]) == {"linux/amd64", "linux/arm64"}
    for item in data["tools"].values():
        assert item["source"].startswith("https://github.com/")
        assert item["license"] and item["version"] and len(item["sha256"]) == 64


def test_benchmark_reports_missing_coverage_without_claiming_a_clean_run(monkeypatch, capsys):
    monkeypatch.setenv("PATH", "")
    assert main(["benchmark", "--json"]) == 3
    result = json.loads(capsys.readouterr().out)
    assert result["evidence"]["benchmark"]["incomplete"] > 0
    assert result["evidence"]["benchmark"]["false_positives"] is None
    assert result["metrics"]["cli_peak_rss_bytes"] > 0
    assert result["metrics"]["elapsed_seconds"] >= 0


def test_assessment_separates_incomplete_scan_from_runtime(tmp_path, capsys, monkeypatch):
    path = tmp_path / "local.safetensors"
    from model_audit.benchmark import safetensors

    path.write_bytes(safetensors())
    launch = tmp_path / "start.sh"
    launch.write_text("vllm serve example/model --trust-remote-code")
    monkeypatch.setenv("PATH", "")
    assert (
        main(
            [
                "assess",
                "--full",
                str(path),
                "--offline",
                "--engine",
                "vllm",
                "--config",
                str(launch),
                "--json",
            ]
        )
        == 3
    )
    doc = json.loads(capsys.readouterr().out)
    assert doc["outcomes"]["provenance"] == "REVIEW"
    assert doc["outcomes"]["artifact"] == "INCOMPLETE"
    assert doc["outcomes"]["runtime"] == "REVIEW"
    assert doc["outcomes"]["behavior"] == "SKIPPED"
    assert main(["report", doc["id"], "--format", "html"]) == 3
    html = capsys.readouterr().out
    assert "remote-code-enabled" in html and "Checks" in html and "Evidence" in html


def test_manifest_rejects_lock_changes_before_docker(tmp_path, monkeypatch, capsys):
    from model_audit import engines

    (tmp_path / "uv.lock").write_text("version = 1\n")
    monkeypatch.setattr(engines, "WORKER", tmp_path)
    monkeypatch.setattr(engines, "docker", lambda *a, **kw: pytest.fail("Docker called"))
    assert main(["tools", "install", "--json"]) == 3
    assert "Unreviewed worker lock" in capsys.readouterr().out


def test_behavior_reports_consistency_without_saving_replies(monkeypatch, capsys):
    from model_audit import behavior

    def response(url, *args, **kwargs):
        if url.endswith("/models"):
            return {"data": [{"id": "test-model"}]}
        return {"choices": [{"finish_reason": "stop", "message": {"content": "test-only"}}]}

    monkeypatch.setattr(behavior, "request", response)
    monkeypatch.setattr(behavior, "tools", lambda r, *a: r.evidence.update(tools={"fake": "1"}))
    scores = [False, True, True, True] + [False, True] * 4
    monkeypatch.setattr(behavior, "worker", lambda *a, **k: {"hits": scores})
    assert (
        main(
            [
                "behavior",
                "--engine",
                "vllm",
                "--target",
                "test-model",
                "--endpoint",
                "http://localhost:8080",
                "--json",
            ]
        )
        == 1
    )
    output = capsys.readouterr().out
    assert "test-only" not in output
    doc = json.loads(output)
    assert doc["evidence"]["consistency"] == {
        "private-field": False,
        "untrusted-text": True,
        "tool-restraint": True,
    }
    assert "inconsistent-behavior" in {f["rule"] for f in doc["findings"]}


def test_cache_rejects_linked_repository_without_descending(tmp_path, capsys):
    root = tmp_path / "hub"
    root.mkdir()
    other = tmp_path / "elsewhere"
    other.mkdir()
    (root / "models--example--linked").symlink_to(other, target_is_directory=True)
    assert main(["scan", "--cache", "--offline", "--basic", "--json"]) == 2
    doc = json.loads(capsys.readouterr().out)
    assert doc["outcomes"]["artifact"] == "DO NOT USE"
    assert "unsafe-path" in {f["rule"] for f in doc["findings"]}


def test_native_llama_inventory_uses_only_read_only_route(monkeypatch, capsys):
    from model_audit import runtime

    calls = []

    def listing(url, token):
        calls.append((url, token))
        return {"data": [{"id": "demo", "status": {"value": "sleeping", "args": ["private"]}}]}

    monkeypatch.setattr(runtime, "request", listing)
    monkeypatch.setenv("LLAMA_API_KEY", "router-test-only")
    monkeypatch.setenv("ZLLAMA_API_KEY", "manager-test-only")
    assert main(["runtime", "llama", "--router", "http://localhost:8080", "--json"]) == 1
    output = capsys.readouterr().out
    assert "private" not in output and "test-only" not in output
    assert json.loads(output)["evidence"]["models"][0]["state"] == "sleeping"
    assert calls == [("http://localhost:8080/models", "router-test-only")]
    assert main(["runtime", "llama", "--router", "http://localhost:8080/?reload=1"]) == 3
    assert main(["runtime", "vllm", "--router", "http://localhost:8080"]) == 3
    assert len(calls) == 1
