"""Helpers for raw vendor events: dotted-path access, VRL-compatible string
coercion, leaf flattening and fixture loading.

Paths are dotted; a purely numeric segment indexes a list ("sourceIPs.0",
"target.0.alternateId"). The coercion rules here mirror the VRL functions the
generated parser uses, so the Python reference parser and parser.vrl agree.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

FIXTURE_TAG = "_fixture"

_MISSING = object()


def get_path(event: Any, path: str) -> Any:
    """Value at a dotted path, or None if any segment is absent."""
    cur = event
    for seg in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(seg, _MISSING)
        elif isinstance(cur, list) and seg.isdigit():
            idx = int(seg)
            cur = cur[idx] if idx < len(cur) else _MISSING
        else:
            return None
        if cur is _MISSING:
            return None
    return cur


def coalesce(event: Any, paths: Iterable[str]) -> Any:
    """First non-null value among paths (VRL: chained `if v == null`)."""
    for p in paths:
        v = get_path(event, p)
        if v is not None:
            return v
    return None


def is_indexed(path: str) -> bool:
    return any(seg.isdigit() for seg in path.split("."))


def delete_path(event: dict, path: str) -> None:
    """Delete a non-indexed dotted path in place (VRL `del`)."""
    *parents, last = path.split(".")
    cur: Any = event
    for seg in parents:
        if not isinstance(cur, dict) or seg not in cur:
            return
        cur = cur[seg]
    if isinstance(cur, dict):
        cur.pop(last, None)


def compact(value: Any) -> Any:
    """Drop nulls and empty objects recursively; keep empty strings and arrays.

    Mirrors VRL `compact(value, string: false, array: false)`. Keys come back
    sorted, as VRL objects are.
    """
    if isinstance(value, dict):
        out = {}
        for k, v in sorted(value.items()):
            v = compact(v)
            if v is None or (isinstance(v, dict) and not v):
                continue
            out[k] = v
        return out
    if isinstance(value, list):
        return [c for c in (compact(v) for v in value) if c is not None and not (isinstance(c, dict) and not c)]
    return value


def to_str(value: Any) -> str:
    """VRL-style to_string: null -> "", bools lowercase, objects/arrays -> ""."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return ""
    return str(value)


def to_json_str(value: Any) -> str:
    """String for a mapped field: scalars via to_str, objects/arrays via JSON."""
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    return to_str(value)


def flatten_leaves(value: Any, prefix: str = "") -> dict[str, Any]:
    """Dotted leaf paths of nested dicts. Lists are leaves."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            out.update(flatten_leaves(v, f"{prefix}{k}."))
        return out
    return {prefix[:-1]: value} if prefix else {}


def strip_fixture_tag(event: dict) -> dict:
    return {k: v for k, v in event.items() if k != FIXTURE_TAG}


def fixture_meta(event: dict) -> dict:
    return event.get(FIXTURE_TAG) or {"safe": False, "expect": []}


def read_fixture_text(path: Path) -> str:
    """Fixture file contents, honouring the in-memory overlay (interactive wizard)."""
    from agent import overlay_fixture

    text = overlay_fixture(path)
    return text if text is not None else Path(path).read_text(encoding="utf-8")


def fixture_exists(path: Path) -> bool:
    from agent import overlay_fixture

    return overlay_fixture(path) is not None or Path(path).is_file()


def load_events(paths: Iterable[Path], raw_format: str = "json") -> list[dict]:
    """Read JSONL files in order. Blank lines are skipped.

    Non-JSON sources store each raw line as {"_raw": ..., "_fixture": ...}; those are
    decoded with agent.formats into the structure Vector's decode step produces.
    """
    from agent.formats import decode_event

    events: list[dict] = []
    for p in paths:
        for line in read_fixture_text(p).splitlines():
            if line.strip():
                events.append(decode_event(json.loads(line), raw_format))
    return events
