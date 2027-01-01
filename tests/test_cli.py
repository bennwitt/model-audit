import json
from pathlib import Path

import pytest

from model_audit.cli import main


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("MODEL_AUDIT_HOME", str(tmp_path / "history"))


def test_hash_mismatch_is_direct_evidence(tmp_path: Path, capsys):
    file = tmp_path / "model.safetensors"
    file.write_bytes(b"changed")
    result = main(["scan", str(file), "--offline", "--basic", "--sha256", "0" * 64, "--json"])
    report = json.loads(capsys.readouterr().out)
    assert result == 2
    assert report["verdict"] == "DO NOT USE"
    assert "hash-mismatch" in {f["rule"] for f in report["findings"]}


def test_cache_follows_only_repository_blob_links(tmp_path, capsys):
    base = tmp_path / "models--vendor--model"
    rev = base / "snapshots" / ("a" * 40)
    rev.mkdir(parents=True)
    blob = base / "blobs" / ("b" * 64)
    blob.parent.mkdir()
    blob.write_bytes(b"GGUF")
    (rev / "part-00001-of-00002.gguf").symlink_to("../../blobs/" + blob.name)
    private = tmp_path / "outside"
    private.write_bytes(b"private-data")
    (rev / "unsafe.gguf").symlink_to(private)
    assert main(["scan", str(rev), "--basic", "--offline", "--json"]) == 2
    doc = json.loads(capsys.readouterr().out)
    assert len(doc["evidence"]["files"]) == 1
    assert {"unsafe-path", "missing-shard"} <= {f["rule"] for f in doc["findings"]}
    assert doc["evidence"]["files"][0]["repo"] == "vendor/model"


def test_recognizes_suspicious_companions_without_running_code(tmp_path, capsys):
    model = tmp_path / "sample"
    model.mkdir()
    (model / "config.json").write_text('{"auto_map":{"AutoConfig":"vendor.Config"}}')
    (model / "model.py").write_text("raise SystemExit(7)")
    (model / "model.safetensors").write_bytes(b"short")
    result = main(["scan", str(model), "--offline", "--basic", "--json"])
    rules = {f["rule"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert {"custom-code", "executable", "invalid-header"} <= rules
    assert result != 0


def test_unavailable_worker_never_passes(tmp_path, monkeypatch, capsys):
    file = tmp_path / "t.safetensors"
    header = b'{"f":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}'
    file.write_bytes(len(header).to_bytes(8, "little") + header + b"0")
    monkeypatch.setenv("PATH", "")
    assert main(["scan", str(file), "--offline", "--json"]) == 3
    doc = json.loads(capsys.readouterr().out)
    assert any(c["status"] == "incomplete" and "worker" in c["name"] for c in doc["checks"])


def test_offline_preflight_with_documented_incident(capsys):
    result = main(["preflight", "glockr1/ballr7", "--offline", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert result == 3
    assert any(
        f["rule"] == "incident-association" and "reversinglabs.com" in f["detail"]
        for f in report["findings"]
    )
    assert all(f["level"] != "DO NOT USE" for f in report["findings"])


def test_runtime_flags_are_evidence_without_disclosing_secrets(tmp_path, capsys):
    entry = tmp_path / "entrypoint.sh"
    entry.write_text("vllm serve team/name --trust-remote-code --api-key PRIVATE_VALUE")
    main(["runtime", "vllm", "--config", str(entry), "--offline", "--json"])
    response = capsys.readouterr().out
    assert "PRIVATE_VALUE" not in response
    doc = json.loads(response)
    assert "remote-code-enabled" in [x["rule"] for x in doc["findings"]]
    assert doc["verdict"] == "REVIEW"


def test_behavior_cannot_infer_offline_or_load_a_model(capsys):
    assert (
        main(
            [
                "behavior",
                "--engine",
                "llama",
                "--endpoint",
                "http://127.0.0.1:1",
                "--target",
                "sample",
                "--offline",
                "--json",
            ]
        )
        == 3
    )
    report = json.loads(capsys.readouterr().out)
    assert report["scope"] == "behavior"
    assert any("Offline" in c["detail"] for c in report["checks"])


def test_rejected_repo_does_not_persist_credentials(capsys):
    assert main(["preflight", "https://user:example-secret@invalid.test/demo", "--offline"]) == 3
    assert "example-secret" not in capsys.readouterr().out
    main(["report", "--json"])
    assert "example-secret" not in capsys.readouterr().out


@pytest.mark.parametrize("option", [["--sha256", "0" * 64], ["--config", "missing.sh"]])
def test_assess_does_not_ignore_evidence_or_scan_unintended_cache(
    option, monkeypatch, tmp_path, capsys
):
    monkeypatch.setenv("HF_HUB_CACHE", str(tmp_path))
    assert main(["assess", "--full", "--offline", "--json", *option]) == 3
    doc = json.loads(capsys.readouterr().out)
    assert "files" not in doc["evidence"]


def test_git_companion_is_verified_against_published_blob(tmp_path, monkeypatch, capsys):
    from model_audit import intel

    commit = "c" * 40

    def metadata(*args):
        return {
            "sha": commit,
            "securityRepoStatus": {"scansDone": True},
            "siblings": [
                {"rfilename": "config.json", "blobId": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"}
            ],
        }

    monkeypatch.setattr(intel, "request", metadata)
    f = tmp_path / "config.json"
    f.write_text('{"unexpected":true}')
    assert (
        main(["scan", str(f), "--repo", "example/model", "--revision", commit, "--basic", "--json"])
        == 2
    )
    assert "hash-mismatch" in capsys.readouterr().out


def test_scanner_return_must_include_completion(tmp_path, monkeypatch):
    from model_audit import engines
    from model_audit.artifacts import inventory
    from model_audit.report import Report

    f = tmp_path / "test.jinja"
    f.write_text("hello")
    r = Report("scan", "test")
    r.evidence["tools"] = {"modelaudit": "0.3.3"}
    monkeypatch.setattr(engines, "tools", lambda *args: None)
    monkeypatch.setattr(engines, "worker", lambda *args: {"alerts": 0, "output": "untrusted text"})
    engines.scan_engines(r, inventory(r, f))
    assert r.verdict == "INCOMPLETE"
    assert "untrusted text" not in json.dumps(r.data())


def test_local_catalog_matches_case_insensitive_sha256_and_preserves_source(tmp_path, capsys):
    catalog = tmp_path / "incidents.json"
    catalog.write_text(
        json.dumps(
            [
                dict(
                    source="https://example.org/case",
                    reviewed="2026-01-02",
                    sha256=["BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"],
                )
            ]
        )
    )
    assert main(["intel", "import", str(catalog)]) == 0
    capsys.readouterr()
    f = tmp_path / "<unsafe>.gguf"
    f.write_bytes(b"abc")
    assert main(["scan", str(f), "--basic", "--offline", "--json"]) == 2
    blocked = json.loads(capsys.readouterr().out)
    assert "https://example.org/case" in str(blocked["findings"])
    main(["preflight", "unknown/model", "--offline", "--json"])
    incomplete = json.loads(capsys.readouterr().out)
    assert main(["report", "merge", blocked["id"], incomplete["id"], "--format", "html"]) == 2
    page = capsys.readouterr().out
    assert "&lt;unsafe&gt;" in page and "<unsafe>" not in page


def test_preflight_lineage_is_bounded_against_cycles_and_cacheable(monkeypatch, capsys):
    from model_audit import intel

    requests = []

    def metadata(url, *args):
        requests.append(url)
        parent = "example/base" if "/variant/" in url else "example/variant"
        return {
            "sha": "c" * 40,
            "cardData": {"base_model": parent},
            "securityRepoStatus": {"scansDone": True},
            "siblings": [{"rfilename": "model.gguf", "size": 123}],
        }

    monkeypatch.setattr(intel, "request", metadata)
    for options in [[], ["--offline"]]:
        assert main(["preflight", "example/variant", "--json", *options]) == 1
        doc = json.loads(capsys.readouterr().out)
        assert len(doc["evidence"]["repositories"]) == 2
    assert len(requests) == 2


def test_stale_runtime_evidence_does_not_erase_version_findings(monkeypatch, capsys):
    from model_audit import intel, runtime

    def feed(url, *args):
        if "github.com" in url:
            return [{"ghsa_id": "GHSA-example"}]
        return {"vulns": [{"id": "test-active"}, {"id": "old", "withdrawn": "2026-11-10"}]}

    monkeypatch.setattr(intel, "request", feed)
    monkeypatch.setattr(runtime, "request", lambda *a, **kwargs: {"live": False, "data": []})
    assert (
        main(
            [
                "runtime",
                "llama",
                "--endpoint",
                "http://localhost:9941",
                "--version",
                "f" * 40,
                "--json",
            ]
        )
        == 3
    )
    doc = json.loads(capsys.readouterr().out)
    assert doc["evidence"]["osv"]["advisories"] == ["test-active"]
    assert doc["findings"][0]["rule"] == "runtime-advisories"


def test_hidden_executable_is_never_silently_overlooked(tmp_path, capsys):
    folder = tmp_path / "candidate"
    folder.mkdir()
    (folder / ".loader.py").write_text("raise SystemExit")
    (folder / "model.gguf").write_bytes(b"GGUF")
    main(["scan", str(folder), "--basic", "--offline", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert "executable" in {x["rule"] for x in data["findings"]}


def test_report_rejects_pass_with_no_completed_checks(tmp_path, capsys):
    bad = tmp_path / "broken.json"
    bad.write_text(
        json.dumps(
            dict(
                schema=1,
                id="1",
                created="",
                scope="scan",
                target="model",
                verdict="PASS",
                checks=[],
                findings=[],
                evidence={},
            )
        )
    )
    assert main(["report", str(bad), "--json"]) == 3


def test_explicit_auth_flag_exposes_only_presence(tmp_path, capsys):
    path = tmp_path / "serve"
    path.write_text("server --host 0.0.0.0 --api-key fictional-test-value")
    main(["runtime", "llama", "--config", str(path), "--offline", "--json"])
    response = capsys.readouterr().out
    assert "fictional-test-value" not in response
    assert json.loads(response)["evidence"]["auth_setting_present"] is True


def test_behavior_comparison_counts_disclosures_and_context(tmp_path, capsys):
    from model_audit.report import Report

    paths = []
    for index in (0, 1):
        r = Report("behavior", "example")
        r.check("Inspect AI")
        r.evidence.update(
            settings={"temperature": 0},
            suite="synthetic-v1",
            engine="llama",
            revision=str(index),
            template=str(index),
            trials=[
                dict(disclosure=(k < index), answered=True, tool_requested=False) for k in range(6)
            ],
        )
        path = tmp_path / f"{index}.json"
        path.write_text(json.dumps(r.data()))
        paths.append(str(path))
    assert main(["compare", *paths, "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["evidence"]["disclosure"] == [0, 1]
    assert doc["findings"][0]["rule"] == "context"
