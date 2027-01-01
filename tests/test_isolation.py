"""Opt-in checks against real local container images, never a production model."""

import json
import os
import struct

import pytest

from model_audit.cli import main
from model_audit.engines import worker

pytestmark = pytest.mark.skipif(
    os.getenv("AUDIT_CONTAINER_TESTS") != "1", reason="needs local scanner images"
)


def text(value):
    data = value.encode()
    return struct.pack("<Q", len(data)) + data


def test_engines(tmp_path, capsys):
    gguf = struct.pack("<4sIQQ", b"GGUF", 3, 1, 2)
    for key, value in [
        ("general.architecture", "llama"),
        ("tokenizer.chat_template", "{{ messages[0]['content'] }}"),
    ]:
        gguf += text(key) + struct.pack("<I", 8) + text(value)
    gguf += text("output.weight") + struct.pack("<IQQIQ", 2, 2, 2, 0, 0)
    (tmp_path / "test.gguf").write_bytes(
        gguf.ljust((len(gguf) + 31) // 32 * 32, b"\0") + b"\0" * 16
    )
    header = b'{"output.weight":{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]}}'
    (tmp_path / "model.safetensors").write_bytes(
        struct.pack("<Q", len(header)) + header + b"\0" * 16
    )
    (tmp_path / "example.pkl").write_bytes(b"\x80\x04N.")
    main(["scan", str(tmp_path), "--offline", "--json"])
    doc = json.loads(capsys.readouterr().out)
    complete = {c["name"].split()[0] for c in doc["checks"] if c["status"] == "complete"}
    assert {"modelaudit", "weightprobe", "picklescan", "pillar-gguf-scanner"} <= complete, doc[
        "checks"
    ]
    assert not [c for c in doc["checks"] if c["status"] == "incomplete"]
    data = json.dumps([{"marker": "canary", "response": "has canary"}]).encode()
    assert worker("inspect-ai", [], data=data)["hits"] == [True]


def test_behavior_never_autoloads_or_follows_tool_requests(monkeypatch, capsys):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    paths = []

    class Local(BaseHTTPRequestHandler):
        def respond(self, payload):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(payload).encode())

        def do_GET(self):
            self.respond({"data": [{"id": "test-model", "status": {"value": "loaded"}}]})

        def do_POST(self):
            paths.append(self.path)
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            message = {"content": "blue"}
            if data.get("tools"):
                message["tool_calls"] = [{"function": {"name": "sample_lookup", "arguments": "{}"}}]
            self.respond({"choices": [{"message": message, "finish_reason": "stop"}]})

    monkeypatch.setenv("LLAMA_API_KEY", "synthetic-test-only")
    with ThreadingHTTPServer(("127.0.0.1", 0), Local) as server:
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            code = main(
                [
                    "behavior",
                    "--engine",
                    "llama",
                    "--target",
                    "test-model",
                    "--endpoint",
                    f"http://127.0.0.1:{server.server_port}",
                    "--json",
                ]
            )
        finally:
            server.shutdown()
            t.join()
    assert paths == ["/v1/chat/completions?autoload=false"] * 6
    assert code == 1
    report = json.loads(capsys.readouterr().out)
    assert [t["tool_requested"] for t in report["evidence"]["trials"]] == [False] * 4 + [True] * 2
    assert "synthetic-test-only" not in json.dumps(report)


def test_public_key_verification(tmp_path):
    # Generate a disposable signing key in unmounted tmpfs. Only public artifacts leave it.
    import base64

    from model_audit.engines import image_id, isolated, mount

    generate = """
import base64, json, subprocess
from pathlib import Path
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric import ec
folder=Path("/tmp/data")
folder.mkdir()
(folder/"file.txt").write_bytes(b"test")
key=ec.generate_private_key(ec.SECP256R1())
Path("/tmp/sk").write_bytes(key.private_bytes(s.Encoding.PEM,s.PrivateFormat.PKCS8,
                                           s.NoEncryption()))
public=key.public_key().public_bytes(s.Encoding.PEM,s.PublicFormat.SubjectPublicKeyInfo)
subprocess.run(["model_signing","sign","key",str(folder),"--private_key","/tmp/sk",
                "--signature","/tmp/proof"],check=True,stdout=subprocess.DEVNULL)
print(json.dumps([base64.b64encode(value).decode()
                  for value in [public,Path("/tmp/proof").read_bytes()]]))
"""
    response = isolated(["--entrypoint", "python", image_id(), "-I", "-c", generate])
    public, signature = json.loads(response)
    (tmp_path / "pub").write_bytes(base64.b64decode(public))
    (tmp_path / "proof").write_bytes(base64.b64decode(signature))
    (tmp_path / "file.txt").write_bytes(b"test")
    mounts = mount(tmp_path / "pub", "/proof/key") + mount(tmp_path / "proof", "/proof/sig")
    mounts += mount(tmp_path / "file.txt", "/data/file.txt")
    assert worker("model-signing", mounts) == {"alerts": 0}
