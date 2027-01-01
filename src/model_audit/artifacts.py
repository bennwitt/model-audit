"""Inventory files without importing model sources or following arbitrary links."""

import hashlib
import os
import re
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .lineage import REPO, modifications, read_gguf
from .report import Report

SHA = re.compile(r"[0-9a-fA-F]{64}")
OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
PART = re.compile(r"(.*)-(\d{5})-of-(\d{5})(\.\w+)")
PICKLES = {".pkl", ".pickle", ".bin", ".pt", ".pth", ".ckpt"}
WEIGHTS = PICKLES | {".gguf", ".safetensors"}


@dataclass
class Artifact:
    path: Path
    root: Path
    source: Path
    meta: dict[str, Any]
    identity: os.stat_result

    @property
    def name(self) -> str:
        return str(self.meta["name"])

    def unchanged(self) -> bool:
        current = self.source.lstat()
        return (
            os.path.samestat(current, self.identity)
            and current.st_mtime_ns == self.identity.st_mtime_ns
            and current.st_ctime_ns == self.identity.st_ctime_ns
            and current.st_size == self.identity.st_size
        )

    def git_blob(self, oid: str) -> str:
        """Compare ordinary repository files using Git's object encoding."""
        if not OID.fullmatch(oid) or not self.unchanged():
            raise ValueError
        digest = hashlib.new("sha1" if len(oid) == 40 else "sha256", usedforsecurity=False)
        digest.update(f"blob {self.identity.st_size}\0".encode())
        with os.fdopen(
            os.open(self.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
        ) as src:
            if not os.path.samestat(os.fstat(src.fileno()), self.identity):
                raise ValueError
            while chunk := src.read(1024**2):
                digest.update(chunk)
        if not self.unchanged():
            raise ValueError
        return digest.hexdigest()


def snapshot(path: Path) -> Path | None:
    for part in [path, *path.parents]:
        if (
            part.parent.name == "snapshots"
            and part.parent.parent.name.startswith("models--")
            and OID.fullmatch(part.name)
        ):
            return part
    return None


def resolve(path: Path, snap: Path | None) -> Path:
    if not path.is_symlink():
        return path
    if snap:
        blobs = snap.parent.parent / "blobs"
        destination = Path(os.path.normpath(path.parent / path.readlink()))
        if (
            OID.fullmatch(destination.name)
            and destination.parent == blobs
            and blobs.resolve() == blobs
            and not destination.is_symlink()
        ):
            return destination
    raise ValueError("unsafe link")


def inventory(report: Report, path: Path, expected: str | None = None) -> list[Artifact]:
    path = path.expanduser().absolute()
    path = path.parent.resolve() / path.name
    if expected and (not SHA.fullmatch(expected) or path.is_dir()):
        raise ValueError("Supply one file and a 64-digit SHA-256 digest")
    paths: Iterator[Path]
    if path.is_dir() and not path.is_symlink():
        paths = path.rglob("*")
        base = path
    else:
        paths = iter([path])
        base = path.parent
    artifacts: list[Artifact] = []
    report.evidence.setdefault("files", [])
    for candidate in paths:
        relative = candidate.relative_to(base)
        if ".git" in relative.parts or ".cache" in relative.parts:
            continue
        if not candidate.is_symlink() and candidate.is_dir():
            continue
        if len(artifacts) >= 10000:
            report.missing("inventory", "File count limit reached")
            break
        snap = snapshot(candidate)
        root = snap or base
        name = str(candidate.relative_to(root))
        if candidate.name in {".env", "credentials", "token"} or candidate.name.startswith(".env."):
            report.missing("sensitive file", "Remove secret files from the selected model tree")
            continue
        try:
            source = resolve(candidate, snap)
            if not stat.S_ISREG(source.lstat().st_mode):
                raise ValueError("non-regular file")
            with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
                info = os.fstat(f.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("non-regular file")
                digest = hashlib.file_digest(f, "sha256").hexdigest()
            meta: dict[str, Any] = dict(name=name, bytes=info.st_size, sha256=digest)
            if snap:
                meta.update(repo=snap.parent.parent.name[8:].replace("--", "/"), revision=snap.name)
            file = Artifact(candidate, root, source, meta, info)
            if not file.unchanged():
                raise ValueError("changed file")
            if (expected and expected.lower() != digest) or (
                source != candidate and SHA.fullmatch(source.name) and source.name != digest
            ):
                report.flag("hash-mismatch", f"{name} differs from its expected digest", block=True)
            artifacts.append(file)
            report.evidence["files"].append(meta)
        except ValueError:
            report.flag(
                "unsafe-path", f"Rejected link, special or changing file {name}", block=True
            )
        except OSError:
            report.missing("read", f"Could not read {name}")
    if not artifacts:
        report.missing("inventory", "No readable artifacts")
        return []
    report.check("sha256", detail=f"{len(artifacts)} file(s)")
    seen: dict[tuple[Path, str, str, int], set[int]] = {}
    for file in artifacts:
        if m := PART.fullmatch(file.name):
            seen.setdefault((file.root, m[1], m[4], int(m[3])), set()).add(int(m[2]))
    for (_, stem, _, count), numbers in seen.items():
        if not count or len(numbers) != count or min(numbers) != 1 or max(numbers) != count:
            report.flag("missing-shard", f"Check all {count} shards of {stem}")
    return artifacts


def inspect_files(report: Report, files: list[Artifact]) -> None:
    import json

    names = {(f.root, f.name) for f in files}
    for f in files:
        ext = f.path.suffix.lower()
        if ext in PICKLES:
            report.flag("serialization", f"Review potential pickle weights {f.name}")
        if ext in {".py", ".sh", ".dll", ".so", ".dylib", ".exe", ".bat", ".ps1"}:
            report.flag("executable", f"Audit code before enabling it in {f.name}")
        try:
            with os.fdopen(
                os.open(f.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
            ) as stream:
                if not f.unchanged() or not os.path.samestat(f.identity, os.fstat(stream.fileno())):
                    report.flag("file-changed", f"Reacquire {f.name} before scanning", block=True)
                    continue
                start = stream.read(24)
                if start.startswith((b"MZ", b"\x7fELF", b"#!", b"\x80\x04", b"\x80\x05")):
                    report.flag(
                        "active-content", f"Review executable or serialized data in {f.name}"
                    )
                if ext == ".gguf":
                    read_gguf(stream, f.identity.st_size, f.meta)
                elif ext == ".safetensors":
                    length = int.from_bytes(start[:8], "little")
                    if len(start) < 8 or not 2 <= length <= 16 * 1024**2:
                        raise ValueError
                    stream.seek(8)
                    obj = json.loads(stream.read(length))
                    if not isinstance(obj, dict):
                        raise ValueError
                    spans = []
                    for key, tensor in obj.items():
                        if key == "__metadata__":
                            continue
                        if not isinstance(tensor, dict):
                            raise ValueError
                        left, right = tensor["data_offsets"]
                        if type(left) is not int or type(right) is not int or left > right:
                            raise ValueError
                        spans.append((left, right))
                    end = 0
                    for left, right in sorted(spans):
                        if left != end:
                            raise ValueError
                        end = right
                    if not spans or end + length + 8 != f.identity.st_size:
                        raise ValueError
                    f.meta["tensors"] = len(spans)
                elif ext in {".json", ".jinja", ".j2"}:
                    if f.identity.st_size > 16 * 1024**2:
                        report.missing("metadata", f"Metadata limit exceeded for {f.name}")
                        continue
                    stream.seek(0)
                    text = stream.read(16 * 1024**2).decode()
                    if ext == ".json":
                        obj = json.loads(text)
                        if isinstance(obj, dict):
                            if obj.get("auto_map") or obj.get("trust_remote_code"):
                                report.flag("custom-code", f"Review custom loading in {f.name}")
                            if f.name.endswith(".index.json") and "weight_map" in obj:
                                if not isinstance(obj["weight_map"], dict):
                                    raise ValueError
                                for shard in set(obj["weight_map"].values()):
                                    if not isinstance(shard, str):
                                        raise ValueError
                                    if Path(shard).is_absolute() or ".." in Path(shard).parts:
                                        report.flag(
                                            "unsafe-path", f"Unsafe shard in {f.name}", block=True
                                        )
                                    elif (f.root, str(Path(f.name).parent / shard)) not in names:
                                        report.flag("missing-shard", f"Missing shard for {f.name}")
                            parent = obj.get("base_model_name_or_path")
                            if isinstance(parent, str) and REPO.fullmatch(parent):
                                f.meta["declared_parents"] = [parent]
                            if isinstance(obj.get("chat_template"), str):
                                f.meta["template_sha256"] = hashlib.sha256(
                                    obj["chat_template"].encode()
                                ).hexdigest()
                    if re.search(r"(?i)__globals__|__subclasses__|os\.system|subprocess\.", text):
                        report.flag(
                            "template-code", f"Inspect template or configuration in {f.name}"
                        )
        except (KeyError, ValueError, TypeError, RecursionError):
            report.flag("invalid-header", f"Invalid or unsupported metadata in {f.name}")
        except OSError:
            report.missing("metadata", f"Could not read {f.name}")
        f.meta["modifications"] = modifications(
            f.name, f.meta.get("repo"), f.meta.get("gguf", {}).get("finetune")
        )
    if files:
        report.check("local policy", detail="File types, headers and configuration")
        if not any(f.path.suffix.lower() in WEIGHTS for f in files):
            report.missing("weights", "No supported model weights in selection")
