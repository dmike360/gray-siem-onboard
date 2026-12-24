"""Stage 3c - severity mapping.

Resolve the source's block in config/severity_mapping.yaml
(by_source.<name> -> by_family.<family> -> by_family.<knowledge_family> -> by_format.<raw_format>
-> global)
and apply it to the sample events. Lookup is case-insensitive on the vendor
value's string form.

Invariant 7: a vendor value with no mapping gets the default AND is recorded in
`unmapped_severities`; an event with no vendor severity at all is recorded as
"<missing>". Nothing is silently dropped.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from agent.events import coalesce, get_path, strip_fixture_tag, to_str
from agent.intake import SourceEntry

MISSING_VALUE = "<missing>"


class SeverityConfigError(Exception):
    pass


def resolve_block(cfg: dict[str, Any], source_name: str, family: str, knowledge_family: str | None = None,
                  raw_format: str | None = None) -> dict[str, Any]:
    """Return the normalised severity block for a source (no sample events needed)."""
    levels = set(cfg["gray_levels"])
    global_default = cfg["default"]
    candidates = [
        (f"by_source.{source_name}", (cfg.get("by_source") or {}).get(source_name)),
        (f"by_family.{family}", (cfg.get("by_family") or {}).get(family)),
    ]
    if knowledge_family and knowledge_family != family:
        candidates.append((f"by_family.{knowledge_family}", (cfg.get("by_family") or {}).get(knowledge_family)))
    if raw_format:
        candidates.append((f"by_format.{raw_format}", (cfg.get("by_format") or {}).get(raw_format)))
    origin, block = next(((o, b) for o, b in candidates if b), ("global", {}))

    if block.get("vendor_field"):
        fields = [block["vendor_field"]]
    else:
        fields = list(block.get("vendor_field_candidates") or [])
    mapping = {str(k).lower(): v for k, v in (block.get("map") or {}).items()}
    default = block.get("default", global_default)
    bad = sorted({v for v in mapping.values() if v not in levels} | ({default} - levels))
    if bad:
        raise SeverityConfigError(f"{origin}: values {bad} are not Gray levels {sorted(levels)}")
    return {
        "resolved_from": origin,
        "vendor_fields": fields,
        "map": dict(sorted(mapping.items())),
        "default": default,
        "default_origin": origin if "default" in block else "global",
    }


def build_lookup(sample_events: list[dict], cfg: dict[str, Any], source_name: str, family: str,
                 knowledge_family: str | None = None, raw_format: str | None = None) -> dict[str, Any]:
    """Resolved block with vendor field candidates pruned to those seen in samples."""
    block = resolve_block(cfg, source_name, family, knowledge_family, raw_format)
    if sample_events:
        seen = [f for f in block["vendor_fields"] if any(get_path(e, f) is not None for e in sample_events)]
        if seen:
            block["vendor_fields"] = seen
    return block


def lookup(raw_value: Any, block: dict[str, Any]) -> tuple[str, bool]:
    """(gray_level, mapped?) for one raw vendor value."""
    if raw_value is None:
        return block["default"], False
    level = block["map"].get(to_str(raw_value).lower())
    return (level, True) if level is not None else (block["default"], False)


def gen_severity_mapping(sample_events: list[dict], severity_mapping_cfg: dict[str, Any], *,
                         source: SourceEntry, knowledge_family: str | None = None,
                         raw_format: str | None = None) -> dict[str, Any]:
    events = [strip_fixture_tag(e) for e in sample_events]
    block = build_lookup(events, severity_mapping_cfg, source.name, source.family, knowledge_family, raw_format)

    observed: Counter = Counter()
    for e in events:
        raw = coalesce(e, block["vendor_fields"])
        observed[MISSING_VALUE if raw is None else to_str(raw)] += 1

    observed_out: dict[str, Any] = {}
    unmapped: list[dict[str, Any]] = []
    for value in sorted(observed):
        level, mapped = lookup(None if value == MISSING_VALUE else value, block)
        observed_out[value] = {"count": observed[value], "gray_severity": level, "mapped": mapped}
        if not mapped:
            unmapped.append({"value": value, "count": observed[value], "default_applied": level})

    return {
        "source": source.name,
        "resolved_from": block["resolved_from"],
        "vendor_fields": block["vendor_fields"],
        "default": block["default"],
        "default_origin": block["default_origin"],
        "map": block["map"],
        "observed": observed_out,
        "unmapped_severities": unmapped,
    }
