"""Tamper-evident audit chain: each entry hashes the previous entry's hash plus its own fields."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

GENESIS_HASH = "0" * 64
_RESERVED = ("prev_hash", "entry_hash")


def canonical_json(data: Mapping[str, Any]) -> str:
    """Stable serialization. Raises TypeError for values that are not plain JSON types."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def compute_entry_hash(prev_hash: str, fields: Mapping[str, Any]) -> str:
    body = {k: v for k, v in fields.items() if k not in _RESERVED}
    return hashlib.sha256((prev_hash + "\n" + canonical_json(body)).encode("utf-8")).hexdigest()


def seal(prev_hash: str, fields: Mapping[str, Any]) -> dict[str, Any]:
    """Return ``fields`` plus ``prev_hash`` and ``entry_hash``."""
    body = {k: v for k, v in fields.items() if k not in _RESERVED}
    return {**body, "prev_hash": prev_hash, "entry_hash": compute_entry_hash(prev_hash, body)}


@dataclass(frozen=True)
class ChainResult:
    ok: bool
    checked: int
    first_bad_index: int | None = None
    reason: str | None = None


def verify_chain(entries: Iterable[Mapping[str, Any]], *, start_hash: str = GENESIS_HASH) -> ChainResult:
    prev, count = start_hash, 0
    for idx, entry in enumerate(entries):
        if entry.get("prev_hash") != prev:
            return ChainResult(False, count, idx, "prev_hash does not match previous entry")
        if entry.get("entry_hash") != compute_entry_hash(prev, entry):
            return ChainResult(False, count, idx, "entry content does not match its hash")
        prev, count = entry["entry_hash"], count + 1
    return ChainResult(True, count)
