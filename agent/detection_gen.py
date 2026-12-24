"""Stage 4 - starter detections.

Candidate rules come from the knowledge file's recommended_starter_detections
(written against Gray schema fields). Each candidate is checked against the
fixture events after they pass through the generated parser:

    - every field it references must be in the Gray schema AND produced by the parser
    - it must fire on at least one fixture event              (positive)
    - it must stay silent on every event tagged safe: true    (negative)

Candidates that pass become Sigma rules (templates/detections/sigma_rule.j2), up
to MAX_RULES in knowledge-file order. Candidates that fail are returned by
evaluate_candidates() with a reason so the PR description can list them:
nothing is dropped silently. Having fewer than MIN_RULES accepted rules is a
validation failure (stage 5), not something this stage hides.

The matcher below implements the Sigma subset the knowledge base uses: field
maps (AND) with value lists (OR), case-insensitive equality, `*`/`?` wildcards,
the contains/startswith/endswith/re modifiers, null for "field absent", and
conditions built from identifiers, and/or/not, parentheses and
`1 of x*` / `all of x*` / `them`.
"""
from __future__ import annotations

import fnmatch
import json
import re
import uuid
from typing import Any

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from agent import TEMPLATES_DIR, load_config
from agent.discover import Discovery
from agent.events import fixture_meta, to_str
from agent.intake import SourceEntry
from agent.parser_gen import run_parser

MIN_RULES = 2
MAX_RULES = 4
RULE_NAMESPACE = uuid.UUID("6f1c2a52-6d0e-4b8f-9a35-0b6a0f9c1d11")  # fixed: rule ids are deterministic
SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re"}
ALWAYS_PRODUCED = {"source", "severity", "message"}


class SigmaError(Exception):
    """A rule uses Sigma syntax the matcher does not support."""


# ------------------------------------------------------------------ matcher

def _value_matches(event_value: Any, expected: Any, modifiers: list[str]) -> bool:
    if expected is None:
        return event_value is None
    if event_value is None:
        return False
    actual = to_str(event_value)
    want = to_str(expected)
    if "re" in modifiers:
        return re.search(want, actual) is not None
    actual, want = actual.lower(), want.lower()
    if "contains" in modifiers:
        return want in actual
    if "startswith" in modifiers:
        return actual.startswith(want)
    if "endswith" in modifiers:
        return actual.endswith(want)
    if "*" in want or "?" in want:
        return fnmatch.fnmatchcase(actual, want)
    return actual == want


def _field_matches(event: dict, key: str, expected: Any) -> bool:
    field, *modifiers = key.split("|")
    unknown = set(modifiers) - SUPPORTED_MODIFIERS
    if unknown:
        raise SigmaError(f"unsupported modifier(s) {sorted(unknown)} on {field}")
    value = event.get(field)
    options = expected if isinstance(expected, list) else [expected]
    return any(_value_matches(value, opt, modifiers) for opt in options)


def _selection_matches(event: dict, selection: Any) -> bool:
    if isinstance(selection, list):  # list of maps: OR
        return any(_selection_matches(event, s) for s in selection)
    if not isinstance(selection, dict):
        raise SigmaError("selections must be maps or lists of maps (keyword searches are not supported)")
    return all(_field_matches(event, k, v) for k, v in selection.items())


_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokenise(condition: str) -> list[str]:
    tokens, pos = [], 0
    condition = condition.strip()
    while pos < len(condition):
        m = _TOKEN.match(condition, pos)
        if not m:
            raise SigmaError(f"cannot parse condition near {condition[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


def _eval_condition(condition: str, results: dict[str, bool]) -> bool:
    tokens = _tokenise(condition)
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        tok = peek()
        pos += 1
        return tok

    def names(pattern):
        if pattern == "them":
            return list(results)
        matched = [n for n in results if fnmatch.fnmatchcase(n, pattern)]
        if not matched:
            raise SigmaError(f"condition pattern {pattern!r} matches no selection")
        return matched

    def atom():
        tok = take()
        if tok is None:
            raise SigmaError("unexpected end of condition")
        if tok == "(":
            val = expr()
            if take() != ")":
                raise SigmaError("unbalanced parentheses in condition")
            return val
        if tok == "not":
            return not atom()
        if tok in ("1", "all") and peek() == "of":
            take()
            selected = [results[n] for n in names(take())]
            return any(selected) if tok == "1" else all(selected)
        if tok not in results:
            raise SigmaError(f"condition references unknown selection {tok!r}")
        return results[tok]

    def conj():
        val = atom()
        while peek() == "and":
            take()
            rhs = atom()
            val = val and rhs
        return val

    def expr():
        val = conj()
        while peek() == "or":
            take()
            rhs = conj()
            val = val or rhs
        return val

    value = expr()
    if peek() is not None:
        raise SigmaError(f"trailing tokens in condition: {tokens[pos:]}")
    return value


def matches(detection: dict[str, Any], event: dict[str, Any]) -> bool:
    """Evaluate a Sigma `detection` block against one Gray-shaped event."""
    if "condition" not in detection:
        raise SigmaError("detection has no condition")
    results = {name: _selection_matches(event, sel) for name, sel in detection.items() if name != "condition"}
    conditions = detection["condition"] if isinstance(detection["condition"], list) else [detection["condition"]]
    return any(_eval_condition(c, results) for c in conditions)


def referenced_fields(detection: dict[str, Any]) -> set[str]:
    fields: set[str] = set()
    for name, sel in detection.items():
        if name == "condition":
            continue
        for block in sel if isinstance(sel, list) else [sel]:
            if isinstance(block, dict):
                fields.update(k.split("|")[0] for k in block)
    return fields


# ---------------------------------------------------------------- generation

def _produced_fields(plan: dict[str, Any]) -> set[str]:
    produced = set(plan["fields"]) | ALWAYS_PRODUCED
    if plan.get("status"):
        produced.add("status")
    return produced


def _plan_of(parser: Any) -> dict[str, Any]:
    if isinstance(parser, list):
        parser = parser[0]
    return parser["plan"] if "plan" in parser else parser


def evaluate_candidates(source: SourceEntry, discovery: Discovery, sample_events: list[dict], *,
                        parser: Any, gray_schema: dict | None = None) -> tuple[list[dict], list[dict]]:
    """Return (accepted, rejected) candidate results, knowledge-file order preserved."""
    plan = _plan_of(parser)
    schema_fields = set((gray_schema or load_config("gray_schema"))["fields"])
    produced = _produced_fields(plan)
    parsed = [(i, run_parser(plan, e), fixture_meta(e)) for i, e in enumerate(sample_events)]
    safe_total = sum(1 for _, _, meta in parsed if meta.get("safe"))

    accepted: list[dict] = []
    rejected: list[dict] = []
    for cand in discovery.recommended_starter_detections:
        result = {"id": cand["id"], "candidate": cand}
        fields = referenced_fields(cand["detection"])
        not_schema = sorted(fields - schema_fields)
        not_produced = sorted((fields & schema_fields) - produced)
        if not_schema:
            rejected.append({**result, "reason": f"references fields not in gray_schema: {not_schema}"})
            continue
        if not_produced:
            rejected.append({**result, "reason": f"references fields the parser does not produce for this source: {not_produced}"})
            continue
        try:
            hits = [(i, meta) for i, ev, meta in parsed if matches(cand["detection"], ev)]
        except SigmaError as exc:
            rejected.append({**result, "reason": f"unsupported Sigma: {exc}"})
            continue
        positives = [i for i, meta in hits if not meta.get("safe")]
        safe_hits = [i for i, meta in hits if meta.get("safe")]
        expected = [i for i, _, meta in parsed if cand["id"] in (meta.get("expect") or [])]
        tests = {
            "positives": positives,
            "safe_hits": safe_hits,
            "safe_events": safe_total,
            "expected": expected,
            "expected_missed": [i for i in expected if i not in positives],
            "unexpected_hits": [i for i in positives if expected and i not in expected],
        }
        result["tests"] = tests
        if safe_hits:
            rejected.append({**result, "reason": f"fires on safe fixture events {safe_hits} (false positive)"})
        elif not positives:
            rejected.append({**result, "reason": "fires on no fixture event (untested)"})
        elif len(accepted) >= MAX_RULES:
            rejected.append({**result, "reason": f"over the {MAX_RULES}-rule starter limit"})
        else:
            accepted.append(result)
    return accepted, rejected


def rule_uuid(source_name: str, rule_id: str) -> str:
    return str(uuid.uuid5(RULE_NAMESPACE, f"gray-siem-onboard/{source_name}/{rule_id}"))


def _yaml_block(value: Any, indent: int) -> str:
    text = yaml.safe_dump(value, sort_keys=False, default_flow_style=False, allow_unicode=True, width=1000)
    pad = " " * indent
    return "\n".join(pad + line for line in text.rstrip("\n").splitlines())


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True, autoescape=False)
    env.filters["q"] = lambda v: json.dumps(v)  # JSON strings are valid YAML scalars
    env.filters["yaml_block"] = _yaml_block
    return env


def render_rule(source: SourceEntry, discovery: Discovery, result: dict[str, Any]) -> str:
    cand = result["candidate"]
    return _env().get_template("detections/sigma_rule.j2").render(
        source=source,
        discovery=discovery,
        rule=cand,
        rule_uuid=rule_uuid(source.name, cand["id"]),
        tests=result["tests"],
        fixtures=list(source.fixtures),
    )


def gen_detections(source: SourceEntry, discovery: Discovery, sample_events: list[dict], *,
                   parser: Any, gray_schema: dict | None = None) -> list[dict[str, Any]]:
    """Accepted rules as artefacts: [{path, content, template_used, rule_id, uuid, level, tests}]."""
    accepted, _ = evaluate_candidates(source, discovery, sample_events, parser=parser, gray_schema=gray_schema)
    return [{
        "path": f"detections/{r['id']}.yml",
        "content": render_rule(source, discovery, r),
        "template_used": "templates/detections/sigma_rule.j2",
        "rule_id": r["id"],
        "uuid": rule_uuid(source.name, r["id"]),
        "title": r["candidate"]["title"],
        "level": r["candidate"]["level"],
        "detection": r["candidate"]["detection"],
        "tests": r["tests"],
    } for r in accepted]
