"""Stage 3b - field mapping.

Derive field_mapping.yaml from the parser's plan and the sample events:

- every mapped field name must exist in config/gray_schema.yaml (invariant 6),
  else SchemaViolation;
- every required field must be fed by a vendor path, a static value or a
  derivation. Missing ones are listed in `missing_required` and `complete` is
  False, which fails validation (FR-4);
- vendor fields not in the schema are listed as `unmapped_fields` (with how many
  sample events carried each), from actually running the parser on the samples.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from agent.events import flatten_leaves
from agent.parser_gen import SchemaViolation, run_parser

UNMAPPED_PREFIX = "unmapped."


def _plan_of(parser: Any) -> dict[str, Any]:
    """Accept gen_parser()'s artefact list, one artefact, or a bare plan."""
    if isinstance(parser, list):
        parser = parser[0]
    return parser["plan"] if "plan" in parser else parser


def _field_entry(name: str, plan: dict[str, Any], spec: dict[str, Any]) -> dict[str, Any] | None:
    base = {"type": spec["type"], "required": bool(spec.get("required"))}
    if spec.get("security_relevant"):
        base["security_relevant"] = True
    if name == "source":
        return {**base, "derivation": "constant", "value": plan["source"]}
    if name == "severity":
        sev = plan["severity"]
        return {**base, "derivation": "severity_lookup", "source_paths": sev["from"],
                "config": f"config/severity_mapping.yaml#{sev['resolved_from']}", "default": sev["default"]}
    if name == "message":
        msg = plan["message"]
        return {**base, "derivation": "message", "source_paths": msg["from"],
                "template": msg["template"], "fallback": msg["fallback"]}
    if name == "status":
        st = plan["status"]
        if not st:
            return None
        entry = {**base, "derivation": f"status_{st['kind']}", "default": st["default"]}
        if st["kind"] == "map":
            entry.update(source_paths=st["from"], map=st["map"])
        else:
            entry["rules"] = st["rules"]
        return entry
    f = plan["fields"].get(name)
    if not f:
        return None
    entry = {**base, "derivation": "timestamp_normalise" if spec["type"] == "datetime" else "copy",
             "source_paths": f["from"]}
    if f["static"] is not None:
        entry["static"] = f["static"]
    return entry


def gen_field_mapping(parser: Any, sample_events: list[dict], gray_schema: dict[str, Any]) -> dict[str, Any]:
    plan = _plan_of(parser)
    schema_fields = gray_schema["fields"]

    unknown = sorted(set(plan["fields"]) - set(schema_fields))
    if unknown:
        raise SchemaViolation(f"{plan['source']}: plan maps fields not in gray_schema: {unknown}")

    fields: dict[str, Any] = {}
    for name, spec in schema_fields.items():
        entry = _field_entry(name, plan, spec)
        if entry is not None:
            fields[name] = entry

    parsed = [run_parser(plan, e) for e in sample_events]
    total = len(parsed)

    required = list(gray_schema.get("required_fields") or [n for n, s in schema_fields.items() if s.get("required")])
    missing_required = [f for f in required if f not in fields]
    required_status = {
        f: {"mapped": f in fields, "present_in_samples": sum(1 for p in parsed if f in p), "samples": total}
        for f in required
    }
    security = {
        f: {"mapped": f in fields, "present_in_samples": sum(1 for p in parsed if f in p), "samples": total}
        for f in gray_schema.get("security_relevant_fields") or []
    }

    unmapped_counts: Counter = Counter()
    for p in parsed:
        for path in flatten_leaves(p.get("unmapped", {})):
            unmapped_counts[UNMAPPED_PREFIX + path] += 1

    return {
        "source": plan["source"],
        "schema": f"config/gray_schema.yaml v{gray_schema.get('version')}",
        "parser_template": plan["template"],
        "knowledge_family": plan["knowledge_family"],
        "degraded_discovery": plan["degraded_discovery"],
        "complete": not missing_required,
        "missing_required": missing_required,
        "required_fields": required_status,
        "security_relevant_fields": security,
        "fields": fields,
        "unmapped_fields": [{"field": k, "events": unmapped_counts[k]} for k in sorted(unmapped_counts)],
    }
