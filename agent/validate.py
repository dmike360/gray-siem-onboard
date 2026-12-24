"""Stage 5 - validation, and the validation_report.md renderer.

validate() re-checks everything independently of the generators (it re-parses
and re-runs detections rather than trusting their self-reported results):

    1. there is at least one fixture event                    (invariant 3)
    2. every fixture event parses with the generated parser
    3. the field mapping is complete and every required field
       is present in every parsed event                       (FR-4, 100% or fail)
    4. every mapped value has its schema type / enum value
       (an `ip` field holding a non-IP is a warning: CloudTrail puts
       service names in sourceIPAddress by design)
    5. unmapped fields are listed      -> "unmapped fields — review required"
    6. unmapped severities are listed  -> "unmapped severity — default applied"
    7. at least MIN_RULES detections; each fires on >= 1 fixture event and
       on none of the safe subset                             (FR-6)
    8. fixture `expect` tags naming a rule that was not generated are warnings
    9. (Wazuh target) every detection translates to Wazuh rules, the base rule
       matches every event, and the rendered Wazuh XML fires on exactly the
       fixture events the Sigma rule fires on

Any failed check fails the report; the orchestrator halts on a failed report.
The report contains no timestamps so it is byte-identical across runs.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from agent import TEMPLATES_DIR, load_config
from agent.detection_gen import MAX_RULES, MIN_RULES, SigmaError, matches
from agent.events import FIXTURE_TAG, fixture_meta, flatten_leaves, strip_fixture_tag
from agent.mapping_gen import UNMAPPED_PREFIX
from agent.parser_gen import run_parser

TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
UNMAPPED_FIELDS_HEADING = "unmapped fields — review required"
UNMAPPED_SEVERITY_HEADING = "unmapped severity — default applied"


@dataclass
class Check:
    name: str
    passed: bool
    detail: str


@dataclass
class ValidationReport:
    source: str
    passed: bool = False
    fixture_only: bool = True
    degraded_discovery: bool = False
    parser_template: str = ""
    fixtures: list[str] = field(default_factory=list)
    events_total: int = 0
    safe_events: int = 0
    checks: list[Check] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    required_coverage_pct: float = 0.0
    security_coverage: dict[str, float] = field(default_factory=dict)
    vendor_field_coverage_pct: float = 0.0
    unmapped_fields: list[dict[str, Any]] = field(default_factory=list)
    unmapped_severities: list[dict[str, Any]] = field(default_factory=list)
    detections: list[dict[str, Any]] = field(default_factory=list)
    rejected_detections: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    wazuh: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _plan_of(parser: Any) -> dict[str, Any]:
    if isinstance(parser, list):
        parser = parser[0]
    return parser["plan"] if "plan" in parser else parser


def _pct(num: int, den: int) -> float:
    return round(100.0 * num / den, 1) if den else 0.0


def _type_error(value: Any, spec: dict[str, Any]) -> str | None:
    if "enum" in spec and value not in spec["enum"]:
        return f"{value!r} not in {spec['enum']}"
    t = spec["type"]
    if t == "datetime" and not (isinstance(value, str) and TIMESTAMP_RE.match(value)):
        return f"{value!r} is not RFC3339 UTC with milliseconds"
    if t == "integer" and (isinstance(value, bool) or not isinstance(value, int)):
        return f"{value!r} is not an integer"
    if t in ("string", "ip") and not isinstance(value, str):
        return f"{value!r} is not a string"
    return None


def _is_ip(value: Any) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _check(report: ValidationReport, name: str, ok: bool, detail: str, failures: list[str] | None = None) -> None:
    report.checks.append(Check(name, ok, detail))
    if not ok:
        report.failures.extend(failures or [detail])


def validate(artefacts: dict[str, Any], sample_events: list[dict], *, gray_schema: dict | None = None) -> ValidationReport:
    """artefacts: {source, discovery, parser, field_mapping, severity_mapping, detections, rejected_detections?}"""
    schema = gray_schema or load_config("gray_schema")
    fields_spec = schema["fields"]
    required = list(schema["required_fields"])
    security = list(schema.get("security_relevant_fields") or [])
    source = artefacts["source"]
    discovery = artefacts["discovery"]
    plan = _plan_of(artefacts["parser"])
    mapping = artefacts["field_mapping"]
    detections = artefacts["detections"]

    report = ValidationReport(
        source=source.name,
        fixture_only=source.fixture_only,
        degraded_discovery=discovery.degraded_discovery,
        parser_template=plan["template"],
        fixtures=list(source.fixtures),
        events_total=len(sample_events),
        safe_events=sum(1 for e in sample_events if fixture_meta(e).get("safe")),
    )
    if discovery.degraded_discovery:
        report.warnings.append(f"degraded discovery: no knowledge/{discovery.family}.yaml, generic_jsonl used")

    # 1. fixtures exist -----------------------------------------------------
    _check(report, "fixture events present", bool(sample_events),
           f"{len(sample_events)} fixture events ({report.safe_events} in the safe subset)"
           if sample_events else "no fixture events: zero-test output is a build failure")
    if not sample_events:
        report.passed = False
        return report

    # 2. parse every event --------------------------------------------------
    parsed: list[dict | None] = []
    parse_errors: list[str] = []
    for i, e in enumerate(sample_events):
        try:
            parsed.append(run_parser(plan, e))
        except Exception as exc:  # a parser crash is a validation failure, not an agent crash
            parsed.append(None)
            parse_errors.append(f"event {i}: parser error {type(exc).__name__}: {exc}")
    ok_events = [(i, p) for i, p in enumerate(parsed) if p is not None]
    _check(report, "every fixture event parses", not parse_errors,
           f"{len(ok_events)}/{len(sample_events)} events parsed", parse_errors)

    # 3. required fields ----------------------------------------------------
    missing: list[str] = []
    if not mapping.get("complete", False):
        missing.append(f"field mapping incomplete: no source for required field(s) {mapping.get('missing_required')}")
    present_count = 0
    for i, p in ok_events:
        absent = [f for f in required if p.get(f) in (None, "")]
        present_count += len(required) - len(absent)
        if absent:
            missing.append(f"event {i}: missing required field(s) {absent}")
    report.required_coverage_pct = _pct(present_count, len(required) * len(sample_events))
    _check(report, "required fields present in every event", not missing,
           f"required-field coverage {report.required_coverage_pct}% ({', '.join(required)})", missing)

    for f in security:
        report.security_coverage[f] = _pct(sum(1 for _, p in ok_events if p.get(f) not in (None, "")), len(sample_events))
        if report.security_coverage[f] < 100.0:
            report.warnings.append(f"security-relevant field {f} present in {report.security_coverage[f]}% of events")

    # 4. schema types -------------------------------------------------------
    type_errors: list[str] = []
    for i, p in ok_events:
        for name, value in p.items():
            if name == "unmapped":
                continue
            spec = fields_spec.get(name)
            if spec is None:
                type_errors.append(f"event {i}: field {name} is not in gray_schema")
                continue
            err = _type_error(value, spec)
            if err:
                type_errors.append(f"event {i}: {name} {err}")
            elif spec["type"] == "ip" and not _is_ip(value):
                report.warnings.append(f"event {i}: {name} {value!r} is not an IP address")
    _check(report, "mapped values match schema types", not type_errors,
           "all mapped values have their schema type" if not type_errors else f"{len(type_errors)} type violation(s)",
           type_errors)

    # 5. unmapped fields ----------------------------------------------------
    counts: dict[str, int] = {}
    total_leaves = consumed_leaves = 0
    for i, p in ok_events:
        unmapped_leaves = flatten_leaves(p.get("unmapped", {}))
        for path in unmapped_leaves:
            counts[UNMAPPED_PREFIX + path] = counts.get(UNMAPPED_PREFIX + path, 0) + 1
        raw_leaves = [k for k, v in flatten_leaves(strip_fixture_tag(sample_events[i])).items() if v is not None]
        total_leaves += len(raw_leaves)
        consumed_leaves += sum(1 for k in raw_leaves if k not in unmapped_leaves)
    report.unmapped_fields = [{"field": k, "events": counts[k]} for k in sorted(counts)]
    report.vendor_field_coverage_pct = _pct(consumed_leaves, total_leaves)

    # 6. unmapped severities ------------------------------------------------
    report.unmapped_severities = list(artefacts["severity_mapping"].get("unmapped_severities") or [])

    # 7. detections ---------------------------------------------------------
    det_failures: list[str] = []
    if len(detections) < MIN_RULES:
        det_failures.append(f"{len(detections)} detection(s) generated; at least {MIN_RULES} required")
    if len(detections) > MAX_RULES:
        det_failures.append(f"{len(detections)} detections generated; at most {MAX_RULES} allowed")
    for det in detections:
        positives, safe_hits = [], []
        try:
            for i, p in ok_events:
                if matches(det["detection"], p):
                    (safe_hits if fixture_meta(sample_events[i]).get("safe") else positives).append(i)
            error = None
        except SigmaError as exc:
            error = str(exc)
        passed = error is None and bool(positives) and not safe_hits
        report.detections.append({"rule_id": det["rule_id"], "title": det["title"], "level": det["level"],
                                  "path": det["path"], "positives": positives, "safe_hits": safe_hits,
                                  "passed": passed})
        if error:
            det_failures.append(f"{det['rule_id']}: {error}")
        elif not positives:
            det_failures.append(f"{det['rule_id']}: fires on no fixture event")
        elif safe_hits:
            det_failures.append(f"{det['rule_id']}: false positive on safe event(s) {safe_hits}")
    _check(report, "detections fire on fixtures and stay silent on the safe subset", not det_failures,
           f"{sum(d['passed'] for d in report.detections)}/{len(detections)} detections pass "
           f"(positive >= 1, safe hits = 0)", det_failures)

    # 9. Wazuh target ----------------------------------------------------
    if artefacts.get("wazuh"):
        _validate_wazuh(report, artefacts["wazuh"], ok_events, detections)

    report.rejected_detections = [{"rule_id": r["id"], "reason": r["reason"]}
                                  for r in artefacts.get("rejected_detections") or []]
    generated = {d["rule_id"] for d in detections}

    # 8. per-event summary + expectation warnings ---------------------------
    for i, e in enumerate(sample_events):
        meta = fixture_meta(e)
        p = parsed[i]
        fired = sorted(d["rule_id"] for d in report.detections if i in d["positives"] or i in d["safe_hits"])
        for rule_id in meta.get("expect") or []:
            if rule_id not in generated:
                report.warnings.append(f"event {i} expects detection {rule_id}, which was not generated")
        report.events.append({
            "index": i,
            "safe": bool(meta.get("safe")),
            "parsed": p is not None,
            "severity": p.get("severity") if p else None,
            "missing_required": [f for f in required if not p or p.get(f) in (None, "")],
            "detections_fired": fired,
        })

    report.passed = not report.failures
    return report


def _validate_wazuh(report: ValidationReport, wazuh: dict[str, Any], ok_events: list, detections: list) -> None:
    from agent import wazuh_gen  # local import: wazuh_gen imports parser/detection modules

    model = wazuh["model"]
    errors = [f"{e['rule_id']}: {e['reason']}" for e in wazuh["errors"]]
    _check(report, "detections translate to Wazuh rules", not errors,
           f"{len(model['rules'])} Wazuh rule(s) for {len(detections)} detection(s)"
           if not errors else f"{len(errors)} detection(s) cannot be expressed in Wazuh", errors)

    try:
        rules = wazuh_gen.parse_rules_xml(wazuh["files"][wazuh["rules_path"]])
    except Exception as exc:
        _check(report, "Wazuh rules file is well-formed", False, f"{type(exc).__name__}: {exc}")
        return
    fired = {i: set(wazuh_gen.match_event(rules, p)) for i, p in ok_events}
    base = model["base"]["id"]
    no_base = [i for i, ids in fired.items() if base not in ids]
    _check(report, "Wazuh base rule matches every event", not no_base,
           f"rule {base} matches {len(fired) - len(no_base)}/{len(fired)} events",
           [f"event {i}: Wazuh base rule {base} does not match" for i in no_base])

    mismatches = []
    for det in report.detections:
        ids = set(model["rule_index"].get(det["rule_id"], []))
        sigma_hits = set(det["positives"]) | set(det["safe_hits"])
        wazuh_hits = {i for i, f in fired.items() if f & ids}
        if ids and sigma_hits != wazuh_hits:
            mismatches.append(f"{det['rule_id']}: Sigma fires on {sorted(sigma_hits)}, Wazuh rules "
                              f"{sorted(ids)} fire on {sorted(wazuh_hits)}")
    _check(report, "Wazuh rules agree with Sigma on every fixture event", not mismatches,
           "identical hits on all fixture events" if not mismatches else f"{len(mismatches)} mismatch(es)",
           mismatches)

    report.wazuh = {
        "rules_path": wazuh["rules_path"],
        "base_rule": base,
        "base_level": model["base"]["level"],
        "rule_id_origin": model["rule_id_origin"],
        "rules": [{"id": r["id"], "level": r["level"], "sigma_rule_id": r["sigma_rule_id"]} for r in model["rules"]],
    }


# ------------------------------------------------------------------ rendering

def render_report(report: ValidationReport) -> str:
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True, autoescape=False)
    text = env.get_template("validation/validation_report.md.j2").render(
        r=report,
        unmapped_fields_heading=UNMAPPED_FIELDS_HEADING,
        unmapped_severity_heading=UNMAPPED_SEVERITY_HEADING,
        fixture_tag=FIXTURE_TAG,
    )
    return text.rstrip("\n") + "\n"
