"""Append-only audit log at data/audit.jsonl.

One JSON line per stage and per refusal, always with the same keys:

    {"ts", "run_id", "stage", "source", "outcome", "reason", "details"}

outcome is one of: ok, refused, failed. The audit log is the only file the agent
writes outside output/integrations/<source>/ (invariant 2). It is never rewritten
or truncated by the agent.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent import DATA_DIR

DEFAULT_AUDIT_PATH = DATA_DIR / "audit.jsonl"

OUTCOMES = ("ok", "refused", "failed")


def log_event(
    stage: str,
    source: str,
    outcome: str,
    reason: str | None = None,
    details: dict[str, Any] | None = None,
    *,
    run_id: str | None = None,
    path: Path | None = None,
) -> dict[str, Any]:
    """Append one audit line and return the record written."""
    if outcome not in OUTCOMES:
        raise ValueError(f"outcome must be one of {OUTCOMES}, got {outcome!r}")
    if outcome in ("refused", "failed") and not reason:
        raise ValueError(f"a {outcome} audit line must carry a reason")

    record = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "run_id": run_id,
        "stage": stage,
        "source": source,
        "outcome": outcome,
        "reason": reason,
        "details": details or {},
    }
    path = Path(path) if path else DEFAULT_AUDIT_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True, default=str) + "\n")
    return record


def read_all(path: Path | None = None) -> list[dict[str, Any]]:
    """Return every audit record, oldest first. Missing log -> empty list."""
    path = Path(path) if path else DEFAULT_AUDIT_PATH
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
