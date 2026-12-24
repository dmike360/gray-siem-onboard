"""Stage 2 - discovery.

Read knowledge/<family>.yaml and return what the generators need: the chosen
transport and auth method (with human provisioning steps), vendor sample schema,
field hints, known gotchas and recommended starter detections.

If the family has no knowledge file but is a catalogue product id
(knowledge/catalog/), the knowledge is synthesised from the catalogue entry
(knowledge_source: catalog). Otherwise discovery degrades to generic_jsonl and sets
degraded_discovery=True so the PR description and validation report say so. A
knowledge file that exists but is malformed is an error, not a degrade: silently
falling back would hide a broken curated file.

Discovery reads local files only. It never makes a network call.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from agent import KNOWLEDGE_DIR, overlay_knowledge
from agent import formats as fmt
from agent.intake import SourceEntry

FALLBACK_FAMILY = "generic_jsonl"

REQUIRED_KEYS = (
    "transport_options",
    "auth_methods",
    "expected_event_types",
    "known_gotchas",
    "recommended_starter_detections",
)
MIN_GOTCHAS = 3
MIN_DETECTIONS = 2
DETECTION_KEYS = ("id", "title", "description", "level", "detection")


class KnowledgeError(Exception):
    """A knowledge file is missing required structure."""


@dataclass(frozen=True)
class Discovery:
    source: str
    family: str                       # family requested by the registry
    knowledge_family: str             # knowledge file actually used
    degraded_discovery: bool
    display_name: str
    parser_template: str
    transport: str                    # selected transport
    transport_documented: bool        # selected transport appears in the knowledge file
    transport_options: list[dict[str, Any]]
    auth: dict[str, Any]              # selected auth method, with human_steps
    auth_documented: bool
    auth_methods: list[dict[str, Any]]
    expected_event_types: list[str]
    sample_schema: dict[str, Any]
    field_hints: dict[str, list[str]]
    status_rules: dict[str, Any]
    message_template: str | None
    known_gotchas: list[str]
    recommended_starter_detections: list[dict[str, Any]]
    health_defaults: dict[str, Any]
    raw_format: str = "json"           # wire format of the raw events (agent.formats)
    knowledge_source: str = "curated"  # curated | catalog | generic (degraded)
    catalog_id: str | None = None      # catalogue product this source is, if known

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _validate(knowledge: Any, path: Path) -> dict[str, Any]:
    if not isinstance(knowledge, dict):
        raise KnowledgeError(f"{path}: expected a mapping")
    missing = [k for k in REQUIRED_KEYS if not knowledge.get(k)]
    if missing:
        raise KnowledgeError(f"{path}: missing or empty keys {missing}")
    for method in knowledge["auth_methods"]:
        if not method.get("name") or not method.get("human_steps"):
            raise KnowledgeError(f"{path}: every auth method needs a name and human_steps")
        if not all(isinstance(s, str) for s in method["human_steps"]):
            raise KnowledgeError(f"{path}: human_steps of {method['name']} must be strings (quote items containing ': ')")
    for key in ("known_gotchas", "expected_event_types"):
        if not all(isinstance(item, str) for item in knowledge[key]):
            raise KnowledgeError(f"{path}: every {key} item must be a string (quote items containing ': ')")
    if len(knowledge["known_gotchas"]) < MIN_GOTCHAS:
        raise KnowledgeError(f"{path}: needs at least {MIN_GOTCHAS} known_gotchas")
    detections = knowledge["recommended_starter_detections"]
    if len(detections) < MIN_DETECTIONS:
        raise KnowledgeError(f"{path}: needs at least {MIN_DETECTIONS} recommended_starter_detections")
    for det in detections:
        absent = [k for k in DETECTION_KEYS if k not in det]
        if absent:
            raise KnowledgeError(f"{path}: detection {det.get('id', '<no id>')!r} missing {absent}")
    if knowledge.get("raw_format", "json") not in fmt.ONBOARDABLE:
        raise KnowledgeError(f"{path}: raw_format must be one of {fmt.ONBOARDABLE}")
    return knowledge


def load_knowledge(family: str, knowledge_dir: Path | None = None, *, use_catalog: bool = True) -> dict[str, Any] | None:
    """Validated knowledge for a family: overlay, curated file, then catalogue product. None if none."""
    path = Path(knowledge_dir or KNOWLEDGE_DIR) / f"{family}.yaml"
    if knowledge_dir is None and overlay_knowledge(family) is not None:
        return _validate(overlay_knowledge(family), Path(f"<overlay>/{family}.yaml"))
    if path.is_file():
        return _validate(yaml.safe_load(path.read_text(encoding="utf-8")), path)
    if use_catalog and knowledge_dir is None:
        from agent import catalog
        if catalog.get(family) is not None:
            try:
                return _validate(catalog.synthesize(family), Path(f"knowledge/catalog/<{family}>"))
            except catalog.CatalogError as exc:
                raise KnowledgeError(str(exc)) from exc
    return None


def _select_transport(source: SourceEntry, options: list[dict[str, Any]]) -> tuple[str, bool]:
    documented = [o["name"] for o in options]
    for t in source.transport:
        if t in documented:
            return t, True
    if source.transport:
        return source.transport[0], False
    preferred = next((o["name"] for o in options if o.get("preferred")), documented[0])
    return preferred, True


def _select_auth(source: SourceEntry, methods: list[dict[str, Any]], knowledge_family: str) -> tuple[dict[str, Any], bool]:
    for m in methods:
        if m["name"] == source.auth_method:
            return m, True
    return {
        "name": source.auth_method,
        "description": f"Auth method {source.auth_method!r} is not documented in knowledge/{knowledge_family}.yaml.",
        "durable_credential_in_siem": False,
        "human_steps": [
            f"Document auth method {source.auth_method!r} (with provisioning steps) in the knowledge base before any live pull.",
            "Security reviews the provisioning steps; until then the integration stays fixture_only.",
        ],
    }, False


def discover(source: SourceEntry, knowledge_dir: Path | None = None) -> Discovery:
    knowledge = load_knowledge(source.family, knowledge_dir)
    degraded = knowledge is None
    knowledge_family = source.family
    if degraded:
        knowledge_family = FALLBACK_FAMILY
        knowledge = load_knowledge(FALLBACK_FAMILY, knowledge_dir)
        if knowledge is None:
            raise KnowledgeError(
                f"no knowledge file for {source.family!r} and fallback {FALLBACK_FAMILY}.yaml is missing"
            )

    transport, transport_documented = _select_transport(source, knowledge["transport_options"])
    auth, auth_documented = _select_auth(source, knowledge["auth_methods"], knowledge_family)
    catalog_id = knowledge.get("catalog_id") or getattr(source, "catalog_id", "") or None
    knowledge_source = "generic" if degraded else ("catalog" if knowledge.get("catalog_id") else "curated")

    return Discovery(
        source=source.name,
        family=source.family,
        knowledge_family=knowledge_family,
        degraded_discovery=degraded,
        display_name=knowledge.get("display_name", knowledge_family),
        parser_template=source.parser_template or knowledge.get("default_parser_template", "vector_vrl"),
        transport=transport,
        transport_documented=transport_documented,
        transport_options=list(knowledge["transport_options"]),
        auth=auth,
        auth_documented=auth_documented,
        auth_methods=list(knowledge["auth_methods"]),
        expected_event_types=list(knowledge["expected_event_types"]),
        sample_schema=dict(knowledge.get("sample_schema") or {}),
        field_hints={k: list(v) for k, v in (knowledge.get("field_hints") or {}).items()},
        status_rules=dict(knowledge.get("status_rules") or {}),
        message_template=knowledge.get("message_template"),
        known_gotchas=list(knowledge["known_gotchas"]),
        recommended_starter_detections=list(knowledge["recommended_starter_detections"]),
        health_defaults=dict(knowledge.get("health_defaults") or {}),
        raw_format=knowledge.get("raw_format", "json"),
        knowledge_source=knowledge_source,
        catalog_id=catalog_id,
    )
