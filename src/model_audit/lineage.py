"""Bounded readers for declared lineage. Metadata never authorizes an operation."""

import hashlib
import re
from typing import Any, BinaryIO

REPO = re.compile(r"[\w-][\w.-]{0,95}/[\w-][\w.-]{0,95}", re.ASCII)
_WIDTH = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
_LABELS = {
    "uncensored": r"uncensored",
    "abliterated": r"(?:ab|ob)literat(?:ed|ion|us)",
    "heretic": r"heretic",
    "adapter": r"\b(?:peft|adapter|lora|qlora)\b",
    "finetune": r"fine[- ]?tun(?:e|ed|ing)",
    "merge": r"\bmerge(?:d)?\b",
    "quantized": r"quantized|\b(?:i?q[0-9]|[fg]p8|gptq|awq|bnb4)",
}


def modifications(*values: object) -> list[str]:
    text = " ".join(v for v in values if isinstance(v, str)).replace("_", " ")
    return [label for label, pattern in _LABELS.items() if re.search(pattern, text, re.I)]


def _parent(text: str) -> str | None:
    name = text.removeprefix("https://huggingface.co/").rstrip("/")
    if REPO.fullmatch(name):
        return name
    return None


def read_gguf(stream: BinaryIO, size: int, meta: dict[str, Any]) -> None:
    """Walk the GGUF metadata block. Skip numeric arrays and token bytes in place."""
    stream.seek(0)
    limit = min(size, 64 * 1024**2)

    def read(length: int) -> bytes:
        if length > limit - stream.tell():
            raise ValueError
        result = stream.read(length)
        if len(result) != length:
            raise ValueError
        return result

    def number(width: int = 4) -> int:
        return int.from_bytes(read(width), "little")

    def skip(length: int) -> None:
        if length > limit - stream.tell():
            raise ValueError
        stream.seek(length, 1)

    def string(max_size: int) -> bytes:
        length = number(8)
        if length > max_size:
            raise ValueError
        return read(length)

    if read(4) != b"GGUF" or number() not in (2, 3):
        raise ValueError
    tensors, count = number(8), number(8)
    if count > 65536 or tensors > 1_000_000:
        raise ValueError
    metadata: dict[str, Any] = {"tensors": tensors, "templates": {}}
    parents = set()
    keys = set()
    remaining = 1_000_000
    for _ in range(count):
        key = string(1024).decode()
        if key in keys:
            raise ValueError
        keys.add(key)
        kind = number()
        if kind == 9:
            elem, n = number(), number(8)
            if elem == 8:
                remaining -= n
                if remaining < 0:
                    raise ValueError
                for _ in range(n):
                    skip(number(8))
            else:
                skip(n * _WIDTH[elem])
        elif kind == 8:
            if re.fullmatch(r"tokenizer\.chat_template(?:\.[a-zA-Z0-9_-]{1,64})?", key):
                if len(metadata["templates"]) >= 64:
                    raise ValueError
                metadata["templates"][key] = hashlib.sha256(string(2**20)).hexdigest()
            elif re.fullmatch(r"general\.base_model\.\d+\.repo_url", key):
                if parent := _parent(string(1024).decode()):
                    parents.add(parent)
            elif key == "general.source.repo_url":
                if origin := _parent(string(1024).decode()):
                    metadata["source"] = origin
            elif key in {
                "general.architecture",
                "general.finetune",
                "general.quantized_by",
                "general.organization",
            }:
                label = string(1024).decode()
                if re.fullmatch(r"[\w .+-]{1,160}", label):
                    metadata[key.removeprefix("general.")] = label
            else:
                skip(number(8))
        elif key == "general.file_type" and kind == 4:
            metadata["file_type"] = number()
        else:
            skip(_WIDTH[kind])
    # Tensor headers have at least a name length, dimension count, type and offset.
    if tensors and size - stream.tell() < tensors * 24:
        raise ValueError
    meta["gguf"] = metadata
    meta["declared_parents"] = sorted(parents)
