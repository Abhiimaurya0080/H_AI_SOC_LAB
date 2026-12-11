"""Input loader: accept JSONL (one object per line) or a single JSON object/array.

Backward compatible with the original pipeline's Splunk JSONL exports.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

__all__ = ["load_input", "load_jsonl", "write_jsonl", "is_bundle"]


def load_input(path) -> list[dict[str, Any]]:
    """Load an input file into a list of raw events (dicts)."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Input file not found: {p}")
    suffix = p.suffix.lower()
    if suffix == ".jsonl" or suffix == ".ndjson":
        return load_jsonl(p)
    if suffix == ".json":
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        if isinstance(data, list):
            return [d for d in data if isinstance(d, dict)]
        if isinstance(data, dict):
            return [data]
        raise ValueError("JSON input must be an object or an array of objects.")
    # Fall back: try JSONL parsing for unknown extensions.
    return load_jsonl(p)


def load_jsonl(p: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with open(p, "r", encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                events.append(obj)
    return events


def write_jsonl(events: Iterable[dict[str, Any]], path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        for event in events:
            fh.write(json.dumps(event, default=str) + "\n")


def is_bundle(obj: Any) -> bool:
    return isinstance(obj, dict) and "evidence" in obj and "detections" in obj