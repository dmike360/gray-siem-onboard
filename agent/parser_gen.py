"""Stage 3a - parser generation.

The generator works in two layers:

1. build_plan() turns knowledge field_hints + severity block + status rules +
   env_catalog static fields into a *parse plan*: for every Gray field, the
   vendor paths that feed it (pruned to paths seen in the sample events), how
   it is coerced, and which vendor paths are consumed. Everything not consumed
   passes through under `unmapped`.
2. The plan is rendered through a pinned template (templates/parsers/*.j2) into
   parser.vrl or parser.sigma.

run_parser() executes the same plan in Python. It is the reference
implementation the validation stage uses to "parse every fixture event with the
generated parser"; parser.vrl is rendered from the identical plan and mirrors
its semantics line for line (null-coalescing candidates, VRL to_string rules,
compact() of the passthrough).

No free-form generation: templates + plan only.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from agent import TEMPLATES_DIR, load_config
from agent import severity_gen
from agent.discover import Discovery
from agent.events import (FIXTURE_TAG, coalesce, compact, delete_path, get_path, is_indexed,
                          strip_fixture_tag, to_json_str, to_str)
from agent.intake import SourceEntry

TEMPLATES = {"vector_vrl": "parser.vrl", "sigma": "parser.sigma"}

# Fields the plan derives rather than copies.
DERIVED_FIELDS = ("source", "severity", "status", "message")
STATIC_PREFIX = "static:"


class SchemaViolation(Exception):
    """A knowledge hint targets a field that is not in config/gray_schema.yaml (invariant 6)."""


# --------------------------------------------------------------------- plan

def _present(paths: list[str], events: list[dict]) -> list[str]:
    """Keep candidate paths seen (non-null) in at least one sample. No samples -> keep all."""
    if not events:
        return list(paths)
    return [p for p in paths if any(get_path(e, p) is not None for e in events)]


def _status_plan(rules: dict[str, Any], events: list[dict]) -> dict[str, Any] | None:
    if not rules:
        return None
    default = rules.get("default", "unknown")
    if rules.get("rules"):
        return {"kind": "rules", "rules": [dict(r) for r in rules["rules"]], "default": default}
    fields = [rules["vendor_field"]] if rules.get("vendor_field") else list(rules.get("vendor_field_candidates") or [])
    fields = _present(fields, events) or fields
    mapping = {str(k).lower(): v for k, v in (rules.get("map") or {}).items()}
    return {"kind": "map", "from": fields, "map": dict(sorted(mapping.items())), "default": default}


def build_plan(source: SourceEntry, discovery: Discovery, sample_events: list[dict], *,
               template: str = "vector_vrl", gray_schema: dict | None = None,
               severity_cfg: dict | None = None, env_catalog: dict | None = None) -> dict[str, Any]:
    gray_schema = gray_schema or load_config("gray_schema")
    severity_cfg = severity_cfg or load_config("severity_mapping")
    env_catalog = env_catalog or load_config("env_catalog")
    schema_fields = gray_schema["fields"]
    events = [strip_fixture_tag(e) for e in sample_events]
    statics = dict(((env_catalog.get("sources") or {}).get(source.name) or {}).get("static_fields") or {})

    unknown = sorted((set(discovery.field_hints) | set(statics)) - set(schema_fields))
    if unknown:
        raise SchemaViolation(f"{source.name}: hints/static fields not in gray_schema: {unknown}")

    fields: dict[str, dict[str, Any]] = {}
    for name, spec in schema_fields.items():
        if name in DERIVED_FIELDS:
            continue
        hints = discovery.field_hints.get(name, [])
        paths = _present([h for h in hints if not h.startswith(STATIC_PREFIX)], events)
        static = None
        for h in hints:
            if h.startswith(STATIC_PREFIX):
                static = statics.get(h[len(STATIC_PREFIX):])
        if static is None:
            static = statics.get(name)
        if paths or static is not None:
            fields[name] = {"from": paths, "static": static, "type": spec["type"]}

    message_from = _present([h for h in discovery.field_hints.get("message", []) if not h.startswith(STATIC_PREFIX)], events)
    message = {
        "from": message_from,
        "template": discovery.message_template,
        "fallback": f"{source.name} event",
    }

    sev = severity_gen.build_lookup(events, severity_cfg, source.name, source.family, discovery.knowledge_family,
                                    discovery.raw_format)
    severity = {"from": sev["vendor_fields"], "map": sev["map"], "default": sev["default"],
                "resolved_from": sev["resolved_from"]}

    status = _status_plan(discovery.status_rules, events)

    consumed: set[str] = set()
    for f in fields.values():
        consumed.update(f["from"])
    consumed.update(message_from)
    consumed.update(severity["from"])
    if status:
        consumed.update(status.get("from", []))
        consumed.update(r["when"]["field"] for r in status.get("rules", []))

    return {
        "source": source.name,
        "family": source.family,
        "knowledge_family": discovery.knowledge_family,
        "degraded_discovery": discovery.degraded_discovery,
        "template": template,
        "schema_version": gray_schema.get("version"),
        "fixture_tag": FIXTURE_TAG,
        "fields": fields,
        "message": message,
        "severity": severity,
        "status": status,
        "consumed": sorted(consumed),
    }


# ----------------------------------------------------- reference executor

# Non-ISO formats tried after ISO-8601, in order (CEF rt, many appliances). Zoneless = UTC.
# templates/parsers/vector_vrl.j2 tries the same list with parse_timestamp.
EXTRA_TIME_FORMATS = ("%b %d %Y %H:%M:%S", "%b %d %Y %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S")


def normalise_timestamp(value: Any) -> str | None:
    """ISO-8601 / epoch s|ms|us|ns (number or digit string) / EXTRA_TIME_FORMATS -> RFC3339 UTC with ms."""
    if value is None or isinstance(value, bool):
        return None
    dt = None
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.isdigit()):
        n = int(value)
        if n > 10**17:
            seconds = n / 1e9
        elif n > 10**14:
            seconds = n / 1e6
        elif n > 10**11:
            seconds = n / 1e3
        else:
            seconds = float(n)
        dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    elif isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            for f in EXTRA_TIME_FORMATS:
                try:
                    dt = datetime.strptime(value, f)
                    break
                except ValueError:
                    continue
            else:
                return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    if dt is None:
        return None
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _coerce(value: Any, ftype: str) -> Any:
    if ftype == "datetime":
        return normalise_timestamp(value)
    if ftype == "integer":
        try:
            return int(value)
        except (TypeError, ValueError):
            return value
    return to_json_str(value)


def _render_message_template(template: str, raw: dict) -> str:
    return re.sub(r"\{([^{}]+)\}", lambda m: to_str(get_path(raw, m.group(1))), template)


def _status_matches(when: dict[str, Any], raw: dict) -> bool:
    v = get_path(raw, when["field"])
    if "equals" in when:
        return v == when["equals"]
    if "in" in when:
        return v in when["in"]
    if "gte" in when:
        try:
            return v is not None and int(v) >= when["gte"]
        except (TypeError, ValueError):
            return False
    if "exists" in when:
        return (v is not None) == bool(when["exists"])
    if "contains" in when:
        return str(when["contains"]).lower() in to_str(v).lower()
    raise ValueError(f"unknown status condition {when}")


def run_parser(plan: dict[str, Any], raw_event: dict) -> dict[str, Any]:
    """Parse one raw vendor event into a Gray event using the plan."""
    raw = json.loads(json.dumps(raw_event))  # deep copy, JSON-shaped
    raw.pop(plan["fixture_tag"], None)
    out: dict[str, Any] = {"source": plan["source"]}

    for name, spec in plan["fields"].items():
        v = coalesce(raw, spec["from"])
        if v is None:
            v = spec["static"]
        if v is None:
            continue
        coerced = _coerce(v, spec["type"])
        if coerced is not None:
            out[name] = coerced

    msg = coalesce(raw, plan["message"]["from"])
    if msg is None:
        tpl = plan["message"]["template"]
        msg = _render_message_template(tpl, raw) if tpl else plan["message"]["fallback"]
    out["message"] = to_json_str(msg)

    sev = plan["severity"]
    out["severity"] = sev["map"].get(to_str(coalesce(raw, sev["from"])).lower(), sev["default"])

    status = plan["status"]
    if status:
        result = None
        if status["kind"] == "map":
            result = status["map"].get(to_str(coalesce(raw, status["from"])).lower())
        else:
            result = next((r["status"] for r in status["rules"] if _status_matches(r["when"], raw)), None)
        out["status"] = result or status["default"]

    for path in plan["consumed"]:
        if not is_indexed(path):
            delete_path(raw, path)
    unmapped = compact(raw)
    if unmapped:
        out["unmapped"] = unmapped
    return dict(sorted(out.items()))


# ---------------------------------------------------------------- rendering

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def vrl_path(path: str, root: str = "raw") -> str:
    out = root
    for seg in path.split("."):
        if seg.isdigit():
            out += f"[{seg}]"
        elif _IDENT.match(seg):
            out += f".{seg}"
        else:
            out += "." + json.dumps(seg)
    return out


def vrl_literal(value: Any) -> str:
    """JSON literals are valid VRL literals for strings, numbers, bools, arrays, objects."""
    return json.dumps(value, sort_keys=True)


def _vrl_condition(when: dict[str, Any]) -> str:
    p = vrl_path(when["field"])
    if "equals" in when:
        return f"{p} == {vrl_literal(when['equals'])}"
    if "in" in when:
        return f"includes({vrl_literal(when['in'])}, {p})"
    if "gte" in when:
        return f"({p} != null && (to_int({p}) ?? 0) >= {int(when['gte'])})"
    if "exists" in when:
        return f"{p} {'!=' if when['exists'] else '=='} null"
    if "contains" in when:
        return f"contains(downcase(to_string({p}) ?? \"\"), {vrl_literal(str(when['contains']).lower())})"
    raise ValueError(f"unknown status condition {when}")


def _vrl_message_template(template: str) -> str:
    parts: list[str] = []
    pos = 0
    for m in re.finditer(r"\{([^{}]+)\}", template):
        if m.start() > pos:
            parts.append(vrl_literal(template[pos:m.start()]))
        parts.append(f"(to_string({vrl_path(m.group(1))}) ?? \"\")")
        pos = m.end()
    if pos < len(template):
        parts.append(vrl_literal(template[pos:]))
    return " + ".join(parts) if parts else '""'


def _vrl_context(plan: dict[str, Any]) -> dict[str, Any]:
    fields = []
    for name, spec in plan["fields"].items():
        fields.append({
            "name": name,
            "target": vrl_path(name, root=""),
            "candidates": [vrl_path(p) for p in spec["from"]],
            "static": None if spec["static"] is None else vrl_literal(spec["static"]),
            "type": spec["type"],
            "sources": spec["from"] or [f"static ({spec['static']})"],
        })
    msg = plan["message"]
    status = plan["status"]
    status_ctx = None
    if status:
        status_ctx = {"kind": status["kind"], "default": vrl_literal(status["default"])}
        if status["kind"] == "map":
            status_ctx.update(candidates=[vrl_path(p) for p in status["from"]], map=vrl_literal(status["map"]))
        else:
            status_ctx["rules"] = [{"cond": _vrl_condition(r["when"]), "status": vrl_literal(r["status"])} for r in status["rules"]]
    return {
        "plan": plan,
        "time_formats": [vrl_literal(f.replace(".%f", "%.f")) for f in EXTRA_TIME_FORMATS],
        "source_literal": vrl_literal(plan["source"]),
        "fixture_path": vrl_path(plan["fixture_tag"]),
        "fields": fields,
        "message": {
            "candidates": [vrl_path(p) for p in msg["from"]],
            "template_expr": _vrl_message_template(msg["template"]) if msg["template"] else None,
            "fallback": vrl_literal(msg["fallback"]),
        },
        "severity": {
            "candidates": [vrl_path(p) for p in plan["severity"]["from"]],
            "map": vrl_literal(plan["severity"]["map"]),
            "default": vrl_literal(plan["severity"]["default"]),
            "resolved_from": plan["severity"]["resolved_from"],
        },
        "status": status_ctx,
        "deletes": [vrl_path(p) for p in plan["consumed"] if not is_indexed(p)],
        "kept_lists": [p for p in plan["consumed"] if is_indexed(p)],
    }


def _sigma_context(plan: dict[str, Any]) -> dict[str, Any]:
    mapping = {name: spec["from"] for name, spec in plan["fields"].items() if spec["from"]}
    return {"plan": plan, "mapping": mapping}


def _env() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
        autoescape=False,
    )


def render(plan: dict[str, Any], template: str) -> str:
    if template not in TEMPLATES:
        raise ValueError(f"unknown parser template {template!r}; expected one of {sorted(TEMPLATES)}")
    ctx = _vrl_context(plan) if template == "vector_vrl" else _sigma_context(plan)
    return _env().get_template(f"parsers/{template}.j2").render(**ctx)


def gen_parser(source: SourceEntry, discovery: Discovery, sample_events: list[dict],
               template: str | None = None, **config: Any) -> list[dict[str, Any]]:
    """Return parser artefacts: [{path, content, template_used, plan}]."""
    template = template or discovery.parser_template or "vector_vrl"
    if template not in TEMPLATES:
        raise ValueError(f"unknown parser template {template!r}; expected one of {sorted(TEMPLATES)}")
    plan = build_plan(source, discovery, sample_events, template=template, **config)
    return [{
        "path": TEMPLATES[template],
        "content": render(plan, template),
        "template_used": f"templates/parsers/{template}.j2",
        "plan": plan,
    }]
