"""Stage 6 - SOC runbook.

Renders templates/runbook/source_runbook.md.j2 from the generated artefacts.
Required sections (FR-8): index/stream, field dictionary (from the field
mapping), detections with example alerts, and "how to spot silence".

Example alerts are built from real fixture events: each detection's first
positive event is run through the parser, so the example matches what the rule
actually saw during validation.

The runbook needs the silence window, but the health spec is stage 7. If the
bundle has no health spec yet, the runbook computes the same deterministic one.
"""
from __future__ import annotations

import json
from typing import Any

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from agent import TEMPLATES_DIR, load_config
from agent.health_spec_gen import gen_health_spec
from agent.intake import SourceEntry
from agent.parser_gen import run_parser
from agent.validate import ValidationReport

ALERT_FIELDS = ("timestamp", "host", "src_ip", "user_id", "action", "status", "severity", "message")

REQUIRED_SECTIONS = (
    "## Index / stream",
    "## Field dictionary",
    "## Detections",
    "## How to spot silence",
)

TRIAGE_BY_LEVEL = {
    "critical": "Page on-call immediately. Contain first (revoke session/credential, block IP), then investigate.",
    "high": "Triage within 15 minutes. Confirm the principal and source IP are expected; escalate to incident if not.",
    "medium": "Triage within 4 hours. Check for repeats from the same principal or IP in the last 24 hours.",
    "low": "Review in the daily queue. Escalate only on volume spikes or correlation with higher-severity alerts.",
    "informational": "No action; used for correlation.",
}


def _plan_of(parser: Any) -> dict[str, Any]:
    if isinstance(parser, list):
        parser = parser[0]
    return parser["plan"] if "plan" in parser else parser


def _example_alert(detection: dict[str, Any], plan: dict[str, Any], sample_events: list[dict]) -> dict[str, Any] | None:
    positives = detection.get("tests", {}).get("positives") or []
    if not positives or positives[0] >= len(sample_events):
        return None
    event = run_parser(plan, sample_events[positives[0]])
    alert = {"rule": detection["rule_id"], "title": detection["title"], "level": detection["level"]}
    alert.update({f: event[f] for f in ALERT_FIELDS if f in event})
    return alert


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True, autoescape=False)
    env.filters["tojson_pretty"] = lambda v: json.dumps(v, indent=2, ensure_ascii=False)
    env.filters["toyaml"] = lambda v: yaml.safe_dump(v, sort_keys=False, default_flow_style=False, width=1000).rstrip("\n")
    return env


def gen_runbook(source: SourceEntry, artefacts: dict[str, Any], validation: ValidationReport, *,
                gray_schema: dict | None = None, env_catalog: dict | None = None) -> str:
    """artefacts: {discovery, parser, field_mapping, severity_mapping, detections, sample_events, health_spec?}"""
    schema = gray_schema or load_config("gray_schema")
    env_catalog = env_catalog or load_config("env_catalog")
    discovery = artefacts["discovery"]
    plan = _plan_of(artefacts["parser"])
    sample_events = artefacts.get("sample_events") or []
    health = artefacts.get("health_spec") or gen_health_spec(source, sample_events, discovery, env_catalog=env_catalog)
    env_entry = (env_catalog.get("sources") or {}).get(source.name) or {}

    field_rows = []
    for name, entry in artefacts["field_mapping"]["fields"].items():
        if entry.get("source_paths"):
            origin = ", ".join(f"`{p}`" for p in entry["source_paths"])
            if entry.get("static") is not None:
                origin += f" (else `{entry['static']}`)"
        elif entry.get("static") is not None:
            origin = f"fixed value `{entry['static']}`"
        elif entry["derivation"] == "constant":
            origin = f"fixed value `{entry['value']}`"
        elif entry["derivation"] == "message":
            origin = f"template: `{entry['template']}`" if entry.get("template") else f"fallback `{entry['fallback']}`"
        elif entry["derivation"].startswith("status_rules"):
            origin = "status rules (see field_mapping.yaml)"
        else:
            origin = entry["derivation"]
        field_rows.append({
            "name": name,
            "type": entry["type"],
            "required": entry.get("required", False),
            "origin": origin,
            "description": schema["fields"][name]["description"],
        })

    detections = [{
        **d,
        "candidate": next((c for c in discovery.recommended_starter_detections if c["id"] == d["rule_id"]), {}),
        "example_alert": _example_alert(d, plan, sample_events),
        "triage": TRIAGE_BY_LEVEL.get(d["level"], TRIAGE_BY_LEVEL["medium"]),
    } for d in artefacts["detections"]]

    transport = next((t for t in discovery.transport_options if t["name"] == discovery.transport),
                     {"name": discovery.transport, "description": "not documented in the knowledge base"})

    text = _env().get_template("runbook/source_runbook.md.j2").render(
        source=source,
        discovery=discovery,
        env=env_entry,
        health=health,
        transport=transport,
        fields=field_rows,
        unmapped_fields=validation.unmapped_fields,
        severity=artefacts["severity_mapping"],
        detections=detections,
        validation=validation,
    )
    return text.rstrip("\n") + "\n"
