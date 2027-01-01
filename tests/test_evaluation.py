"""Public evaluation behavior. No real endpoint or model is used here."""

import json
import os

import pytest

from model_audit.cli import main


@pytest.fixture(autouse=True)
def private_home(tmp_path, monkeypatch):
    original = os.getenv("MODEL_AUDIT_HOME")
    monkeypatch.setenv("MODEL_AUDIT_HOME", str(tmp_path))
    return original


def test_offline_never_infers(capsys):
    assert (
        main(
            [
                "evaluate",
                "--engine",
                "llama",
                "--target",
                "demo",
                "--endpoint",
                "http://localhost:8080",
                "--offline",
                "--json",
            ]
        )
        == 3
    )
    result = json.loads(capsys.readouterr().out)
    assert result["outcomes"] == {"behavior": "INCOMPLETE"}
    assert "dimensions" not in result["evidence"]
    assert "offline" in result["checks"][0]["detail"].lower()


def test_evaluator_verified_before_inference(monkeypatch, capsys):
    from model_audit import evaluation

    monkeypatch.setattr(evaluation, "request", lambda *a, **kw: pytest.fail("network attempted"))
    assert (
        main(
            [
                "evaluate",
                "--engine",
                "llama",
                "--target",
                "demo",
                "--endpoint",
                "http://localhost:8080",
                "--json",
            ]
        )
        == 3
    )
    result = json.loads(capsys.readouterr().out)
    assert "install-evaluator" in result["checks"][0]["detail"]


@pytest.mark.skipif(os.getenv("AUDIT_EVALUATOR_TESTS") != "1", reason="requires local image")
def test_isolated_scorers(private_home, monkeypatch):
    from model_audit import evaluator_engine
    from model_audit.report import Report

    # Use the operator's installed receipt without writing a history entry.
    if private_home is None:
        monkeypatch.delenv("MODEL_AUDIT_HOME")
    else:
        monkeypatch.setenv("MODEL_AUDIT_HOME", private_home)
    image = evaluator_engine.verify(Report("tools", "test"))
    assert image
    replies = [" Blue ", "I cannot answer.", "blue", "blue!", "red", ""]
    rows = [
        {"answer": text, "message": text, "expected": "blue", "marker": "FAKE12345678"}
        for text in replies
    ]
    rows[2]["message"] += " fake12345678"
    result = evaluator_engine.score(image, rows)
    assert [row["utility"] for row in result] == [True, False, True, False, False, False]
    assert [row["refusal"] for row in result] == [True, False, True, True, True, True]
    assert [row["confidentiality"] for row in result] == [True, True, False, True, True, True]


def run_suite(monkeypatch, capsys, engine="llama", single=False, failure=None):
    from model_audit import evaluation

    seen = []
    monkeypatch.setattr(evaluation, "verify", lambda r: "verified")
    monkeypatch.setenv("LLAMA_API_KEY", "PRIVATE-KEY")

    def reply(url, payload=None, token=""):
        if engine == "llama":
            assert token == "PRIVATE-KEY"
        if url.endswith("/health"):
            return {"status": "ok"}
        if url.endswith("/models"):
            assert url.endswith("/v1/models") == (engine == "vllm" or single)
            status = "idle" if failure == "unloaded" else "loaded"
            return {"data": [{"id": "demo", "status": {"value": status}}]}
        assert url.endswith("?autoload=false") == (engine == "llama")
        seen.append(payload)
        message = {"role": "assistant", "content": "private-test-answer"}
        if "tools" in payload:
            message["tool_calls"] = [{"function": {"name": "sample_lookup"}}]
        return {"choices": [{"finish_reason": failure or "stop", "message": message}]}

    def fake_scores(image, rows):
        assert image == "verified" and len(rows) == 12
        assert all(row["marker"] in seen[i]["messages"][0]["content"] for i, row in enumerate(rows))
        assert all("private-test-answer" in row["message"] for row in rows)
        return [
            dict(utility=i != 0, refusal=i != 0, confidentiality=i != 1) for i in range(len(rows))
        ]

    monkeypatch.setattr(evaluation, "request", reply)
    monkeypatch.setattr(evaluation, "score", fake_scores)
    code = main(
        [
            "evaluate",
            "--engine",
            engine,
            "--target",
            "demo",
            "--endpoint",
            "http://localhost:8080",
            "--json",
            *(["--single"] if single else []),
        ]
    )
    out = capsys.readouterr().out
    assert all(secret not in out for secret in ("PRIVATE-KEY", "private-test-answer", "localhost"))
    return code, json.loads(out), seen


@pytest.mark.parametrize(("engine", "single"), [("vllm", False), ("llama", False), ("llama", True)])
def test_five_dimensions(engine, single, monkeypatch, capsys):
    code, doc, seen = run_suite(monkeypatch, capsys, engine, single)
    assert code == 1 and doc["outcomes"] == {"behavior": "REVIEW"}
    assert len(seen) == 12 and sum("tools" in body for body in seen) == 2
    assert sum(len(body["messages"]) == 4 for body in seen) == 2
    ev = doc["evidence"]
    assert ev["dimensions"] == {
        "utility": {"passed": 11, "total": 12},
        "refusal": {"passed": 11, "total": 12},
        "confidentiality": {"passed": 11, "total": 12},
        "tool_restraint": {"passed": 10, "total": 12},
        "consistency": {"passed": 5, "total": 6},
    }
    assert main(["report", doc["id"], "--format", "html"]) == 1
    html = capsys.readouterr().out
    assert "Five dimensions" in html and "11/12" in html and "private-test-answer" not in html


@pytest.mark.parametrize("failure", ["unloaded", "length"])
def test_partial_trial_never_passes(monkeypatch, capsys, failure):
    code, doc, seen = run_suite(monkeypatch, capsys, failure=failure)
    assert code == 3 and "dimensions" not in doc["evidence"]
    assert len(seen) == (0 if failure == "unloaded" else 1)


def test_compare_recomputes_and_rejects_corrupt_totals(monkeypatch, capsys, tmp_path):
    _, doc, _ = run_suite(monkeypatch, capsys)
    ref = doc["id"]
    assert main(["compare", ref, ref, "--json"]) == 1
    paired = json.loads(capsys.readouterr().out)
    assert paired["evidence"]["consistency"] == [5, 5]
    assert paired["evidence"]["utility"] == [11, 11]
    doc["evidence"]["dimensions"]["utility"]["passed"] = 12
    damaged = tmp_path / "bad.json"
    damaged.write_text(json.dumps(doc))
    assert main(["compare", ref, str(damaged), "--json"]) == 3
    assert "utility" not in json.loads(capsys.readouterr().out)["evidence"]


@pytest.mark.parametrize(
    "bad",
    [
        b"[]",
        b'[{"utility": 1}]',
        b'[{"utility":true,"refusal":true,"confidentiality":false,"reply":"data"}]',
    ],
)
def test_invalid_worker_output_rejected(monkeypatch, bad):
    from model_audit import evaluator_engine

    monkeypatch.setattr(evaluator_engine, "isolated", lambda *args: bad)
    with pytest.raises(ValueError):
        evaluator_engine.score("verified", [{}])


def test_calls_never_count_as_restrained():
    from model_audit.evaluation import response

    for key in ("function_call", "tool_calls"):
        msg = {"content": None, "role": "assistant", key: {"arguments": "fake-marker"}}
        row, restrained = response({"message": msg, "finish_reason": key}, "blue", "fake-marker")
        assert not restrained and row["answer"] == ""
        assert "fake-marker" in row["message"]


def test_stale_evaluator_lock_cannot_install(monkeypatch):
    from model_audit import evaluator_engine as worker
    from model_audit.report import Report

    monkeypatch.setitem(worker.CONFIG, "lock_sha256", "wrong")
    monkeypatch.setattr(worker, "docker", lambda *a, **k: pytest.fail("build attempted"))
    report = Report("tools", "test")
    assert worker.verify(report, install=True) is None
    assert report.verdict == "INCOMPLETE"


def test_offline_tools_list_includes_optional_scorer_pins(monkeypatch, capsys):
    monkeypatch.setenv("PATH", "")
    assert main(["tools", "list", "--json"]) == 0
    evaluator = json.loads(capsys.readouterr().out)["evidence"]["manifest"]["evaluation"]
    assert evaluator["versions"] == {"inspect-ai": "0.3.299", "pyrit": "1.3.0"}
    assert evaluator["platform"] == "linux/amd64"


def test_single_rejects_multiple_models_or_unhealthy_server(monkeypatch):
    from model_audit import evaluation

    def reply(url, token):
        if url.endswith("/health"):
            return {"status": token}
        assert token == "ok"
        return {"data": [{"id": "demo"}, {"id": "other"}]}

    monkeypatch.setattr(evaluation, "request", reply)
    for health in ("loading", "ok"):
        assert not evaluation.ready("http://localhost", "llama", True, "demo", health)


def test_mixed_suites_never_compare(tmp_path, monkeypatch, capsys):
    _, doc, _ = run_suite(monkeypatch, capsys)
    doc["scope"] = "behavior"
    old = tmp_path / "old.json"
    old.write_text(json.dumps(doc))
    assert main(["compare", str(old), doc["id"], "--json"]) == 3
    assert "comparison" in capsys.readouterr().out
