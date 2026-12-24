"""Stage 1 - intake.

Load a SourceEntry from config/sources_registry.yaml, refusing (invariant 5):

    1. name not in the registry                         -> UnknownSource
    2. every coverage tag already owned by another
       source in the registry's `coverage` block        -> DuplicateCoverage
    3. no fixture on disk and no live-pull authorisation -> NoFixtureNoAuth

Coverage is checked before data availability: a source that adds no visibility
is refused even if a fixture is later captured for it. Every refusal is written
to the audit log with its reason before the exception is raised.

Intake reads the registry only. It never reads, accepts or stores credentials;
`live_pull_authorised` is a policy flag, not a secret.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import re

import yaml

from agent import CONFIG_DIR, REPO_ROOT, audit, load_config
from agent.events import fixture_exists

DEFAULT_REGISTRY_PATH = CONFIG_DIR / "sources_registry.yaml"

REQUIRED_ENTRY_KEYS = ("name", "family", "transport", "auth_method", "emits", "fixtures", "coverage_block", "notes")
PARSER_TEMPLATES = ("vector_vrl", "sigma")
# Source names become directory names under output/integrations/: no separators, no dots.
SOURCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_]*$")


class RegistryError(Exception):
    """The registry file itself is malformed. A config bug, not a refusal."""


class IntakeRefusal(Exception):
    """Base class for the three refusal conditions."""

    code = "refused"

    def __init__(self, source_name: str, reason: str, details: dict[str, Any] | None = None):
        super().__init__(reason)
        self.source_name = source_name
        self.reason = reason
        self.details = details or {}


class UnknownSource(IntakeRefusal):
    code = "unknown_source"


class DuplicateCoverage(IntakeRefusal):
    code = "duplicate_coverage"


class NoFixtureNoAuth(IntakeRefusal):
    code = "no_fixture_no_auth"


@dataclass(frozen=True)
class SourceEntry:
    name: str
    family: str
    transport: tuple[str, ...]
    auth_method: str
    emits: tuple[str, ...]
    fixtures: tuple[str, ...]
    coverage_block: tuple[str, ...]
    notes: str
    live_pull_authorised: bool = False
    parser_template: str = "vector_vrl"
    catalog_id: str = ""               # optional: the catalogue product this source is (integration guide)
    fixture_paths: tuple[Path, ...] = field(default=(), compare=False)

    @property
    def fixture_only(self) -> bool:
        """True unless the run is authorised for live pull (never in this build)."""
        return not self.live_pull_authorised


def load_registry(registry_path: Path | None = None) -> dict[str, Any]:
    path = Path(registry_path) if registry_path else DEFAULT_REGISTRY_PATH
    try:
        data = load_config("sources_registry") if registry_path is None else             yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise RegistryError(f"registry not found: {path}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        raise RegistryError(f"{path}: expected a mapping with a `sources` list")
    data.setdefault("coverage", {})
    names = [s.get("name") for s in data["sources"]]
    dupes = sorted({n for n in names if names.count(n) > 1})
    if dupes:
        raise RegistryError(f"{path}: duplicate source names {dupes}")
    return data


def parse_entry(raw: dict[str, Any], repo_root: Path | None = None) -> SourceEntry:
    """Build a SourceEntry from a registry dict. Validates shape only, never refuses."""
    missing = [k for k in REQUIRED_ENTRY_KEYS if k not in raw]
    if missing:
        raise RegistryError(f"source {raw.get('name', '<unnamed>')!r} missing keys {missing}")
    if not isinstance(raw["name"], str) or not SOURCE_NAME_RE.match(raw["name"]):
        raise RegistryError(f"source name {raw['name']!r} must match {SOURCE_NAME_RE.pattern}")
    template = raw.get("parser_template", "vector_vrl")
    if template not in PARSER_TEMPLATES:
        raise RegistryError(f"source {raw['name']!r}: parser_template must be one of {PARSER_TEMPLATES}")
    root = Path(repo_root) if repo_root else REPO_ROOT
    fixtures = tuple(raw["fixtures"] or ())
    return SourceEntry(
        name=raw["name"],
        family=raw["family"],
        transport=tuple(raw["transport"] or ()),
        auth_method=raw["auth_method"],
        emits=tuple(raw["emits"] or ()),
        fixtures=fixtures,
        coverage_block=tuple(raw["coverage_block"] or ()),
        notes=raw["notes"] or "",
        live_pull_authorised=bool(raw.get("live_pull_authorised", False)),
        parser_template=template,
        catalog_id=str(raw.get("catalog_id") or ""),
        fixture_paths=tuple(root / f for f in fixtures),
    )


def _check_coverage(entry: SourceEntry, coverage: dict[str, Any]) -> DuplicateCoverage | None:
    if not entry.coverage_block:
        return DuplicateCoverage(entry.name, "source declares no coverage_block tags, so it adds no visibility")
    owners = {}
    for tag in entry.coverage_block:
        owner = (coverage.get(tag) or {}).get("owner")
        if owner is None or owner == entry.name:
            return None  # at least one tag is new or owned by this source
        owners[tag] = owner
    listing = ", ".join(f"{t} (owned by {o})" for t, o in owners.items())
    return DuplicateCoverage(
        entry.name,
        f"all coverage tags already owned by other sources: {listing}",
        {"owners": owners},
    )


def _check_data(entry: SourceEntry) -> NoFixtureNoAuth | None:
    present = [p for p in entry.fixture_paths if fixture_exists(p)]
    if present or entry.live_pull_authorised:
        return None
    if entry.fixtures:
        reason = f"listed fixtures not found on disk ({', '.join(entry.fixtures)}) and live pull not authorised"
    else:
        reason = "no fixture and live pull not authorised"
    return NoFixtureNoAuth(entry.name, reason, {"fixtures": list(entry.fixtures)})


def load(
    source_name: str,
    *,
    registry_path: Path | None = None,
    repo_root: Path | None = None,
    audit_path: Path | None = None,
    run_id: str | None = None,
    audit_refusal: bool = True,
) -> SourceEntry:
    """Return the SourceEntry for source_name or raise an IntakeRefusal.

    Refusals are audited unless audit_refusal=False (used by `cli.py list` to
    preview status without writing to the audit log).
    """
    registry = load_registry(registry_path)
    raw = next((s for s in registry["sources"] if s.get("name") == source_name), None)

    refusal: IntakeRefusal | None
    entry = None
    if raw is None:
        known = sorted(s["name"] for s in registry["sources"])
        refusal = UnknownSource(source_name, f"source {source_name!r} is not in the sources registry", {"known_sources": known})
    else:
        entry = parse_entry(raw, repo_root)
        refusal = _check_coverage(entry, registry["coverage"]) or _check_data(entry)

    if refusal is not None:
        if not audit_refusal:
            raise refusal
        audit.log_event(
            "intake", source_name, "refused", refusal.reason,
            {"code": refusal.code, **refusal.details}, run_id=run_id, path=audit_path,
        )
        raise refusal
    return entry
