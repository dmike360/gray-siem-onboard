"""Orchestrator: one command -> one PR-shaped directory.

Stages, in order, each appending one line to the audit log:

    1. intake        refuse per invariant 5
    2. discover      knowledge file, or degraded generic_jsonl
    3. generate      parser + field mapping + severity mapping
    4. detections    2-4 Sigma starter rules
    5. validate      any failure halts the run (only validation_report.md is written)
    6. runbook
    7. health_spec
    8. pr_description

Everything is generated in memory first, then written in one pass by
_write_outputs(), which is the only code that touches the filesystem outside
the audit log. It clears and rewrites output/integrations/<source>/ and refuses
any path that resolves outside it (invariant 2).

Live pull is not built in this build. --live-pull is refused with the route to
provisioning (from the knowledge file's human steps). No credential is ever
accepted, read or stored (invariant 1), and no stage makes a network call
(invariant 8).
"""
from __future__ import annotations

import shutil
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

import agent
from agent import TEMPLATES_DIR, audit, load_config
from agent import detection_gen, discover, health_spec_gen, intake, mapping_gen, parser_gen
from agent import catalog, guide_gen, runbook_gen, severity_gen, validate, wazuh_gen
from agent.events import load_events, read_fixture_text

FILE_DESCRIPTIONS = {
    "parser.vrl": "Vector VRL parser: vendor event -> Gray schema, unknown fields under `unmapped`",
    "parser.sigma": "pySigma processing pipeline mapping Gray fields to vendor fields",
    "field_mapping.yaml": "Gray field -> vendor path(s), required-field status, unmapped field list",
    "severity_mapping.yaml": "Vendor severity -> Gray severity, observed values, unmapped severities",
    "sample_events.jsonl": "Fixture events the integration was generated and validated against",
    "validation_report.md": "Validation result, coverage, unmapped fields/severities, detection tests",
    "runbook.md": "SOC runbook: index, field dictionary, detections with example alerts, silence",
    "health_spec.yaml": "Expected rate, silence window, health alerts and rate queries",
    "PR_DESCRIPTION.md": "This description",
    "wazuh/ossec_localfile.xml": "Wazuh agent `<localfile>` block reading the normalised JSON",
    "wazuh/vector.toml": "Vector pipeline: raw log -> parser.vrl -> normalised JSON for Wazuh",
    "wazuh/logtest_events.jsonl": "Normalised fixture events for `wazuh-logtest`",
    "wazuh/README.md": "Wazuh install steps and the rule ids each logtest event must fire",
    "INTEGRATION_GUIDE.md": "Step-by-step integration guide: source-side setup, network, collector, Wazuh, verification",
}


PROPOSAL_DESCRIPTIONS = {
    "APPLY.md": "How to apply the proposed config changes in this PR",
    "sources_registry.entry.yaml": "Proposed `config/sources_registry.yaml` entry and coverage tags",
    "env_catalog.entry.yaml": "Proposed `config/env_catalog.yaml` entry (no secrets)",
    "severity_mapping.entry.yaml": "Proposed `config/severity_mapping.yaml` block for this source",
    "fixtures": "Proposed fixture: sanitised sample events with attack/routine tags",
    "knowledge": "Proposed knowledge-file additions (field hints, detections)",
}


class OutputPathError(Exception):
    """An artefact path would land outside output/integrations/<source>/."""


class LivePullRefused(Exception):
    def __init__(self, source_name: str, reason: str, human_steps: list[str]):
        super().__init__(reason)
        self.source_name = source_name
        self.reason = reason
        self.human_steps = human_steps


@dataclass
class RunResult:
    source: str
    status: str                        # completed | refused | failed
    run_id: str
    reason: str | None = None
    output_dir: Path | None = None
    files: list[str] = field(default_factory=list)
    validation_passed: bool | None = None
    fixture_only: bool | None = None
    degraded_discovery: bool | None = None
    human_steps: list[str] = field(default_factory=list)
    stages: list[str] = field(default_factory=list)


@dataclass
class _Ctx:
    source_name: str
    run_id: str
    audit_path: Path | None
    stages: list[str] = field(default_factory=list)
    quiet: bool = False                # preview runs: record stages, write no audit lines

    def log(self, stage: str, outcome: str = "ok", reason: str | None = None, **details: Any) -> None:
        if not self.quiet:
            audit.log_event(stage, self.source_name, outcome, reason, details, run_id=self.run_id,
                            path=self.audit_path)
        self.stages.append(stage)


# -------------------------------------------------------------------- writing

def _output_root(output_root: Path | None) -> Path:
    return Path(output_root) if output_root else agent.OUTPUT_DIR


def _write_outputs(out_dir: Path, files: dict[str, str]) -> list[str]:
    """Replace out_dir with exactly `files`. The only filesystem writer besides the audit log."""
    out_dir = out_dir.resolve()
    targets = {}
    for rel, content in files.items():
        target = (out_dir / rel).resolve()
        if out_dir not in target.parents:
            raise OutputPathError(f"refusing to write {rel!r}: resolves outside {out_dir}")
        targets[rel] = (target, content)
    if out_dir.exists():
        shutil.rmtree(out_dir)
    for rel, (target, content) in sorted(targets.items()):
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
    return sorted(files)


def _yaml_doc(header: str, data: Any) -> str:
    return header + yaml.safe_dump(data, sort_keys=False, default_flow_style=False, allow_unicode=True, width=1000)


def _sample_events_text(paths: list[Path]) -> str:
    lines = []
    for p in paths:
        lines.extend(line for line in read_fixture_text(p).splitlines() if line.strip())
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------- generation

def _transport(discovery) -> dict[str, Any]:
    return next((t for t in discovery.transport_options if t["name"] == discovery.transport),
                {"name": discovery.transport, "description": "not documented in the knowledge base"})


def _compose_pr(source, discovery, validation, health, file_paths: list[str], out_prefix: str,
                wazuh: dict | None = None, proposal: bool = False) -> str:
    files = []
    for path in file_paths:
        if path.startswith("proposal/"):
            desc = PROPOSAL_DESCRIPTIONS.get(path.split("/", 1)[1].split("/")[0], "Proposed config change")
        elif path.startswith("wazuh/") and path.endswith("_rules.xml"):
            desc = "Wazuh custom rules: base rule plus rules translated from the Sigma detections"
        elif path.startswith("detections/"):
            rule = next((d for d in validation.detections if d["path"] == path), None)
            desc = f"Sigma starter rule: {rule['title']} ({rule['level']})" if rule else "Sigma starter rule"
        else:
            desc = FILE_DESCRIPTIONS.get(path, "Generated artefact")
        files.append({"path": path, "description": desc})
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True, autoescape=False)
    text = env.get_template("pr/PR_DESCRIPTION.md.j2").render(
        source=source, discovery=discovery, validation=validation, health=health,
        transport=_transport(discovery), files=files, out_prefix=out_prefix, wazuh=wazuh, proposal=proposal,
    )
    return text.rstrip("\n") + "\n"


def product_for(entry, discovery) -> dict | None:
    """The catalogue product a source is: registry catalog_id, else the synthesised knowledge's id,
    else the only catalogue product backed by its curated knowledge family."""
    for pid in (entry.catalog_id, discovery.catalog_id):
        if pid and catalog.get(pid):
            return catalog.get(pid)
    linked = catalog.for_knowledge_family(discovery.knowledge_family)
    return linked[0] if len(linked) == 1 else None


def _generate(entry, discovery, events, ctx: _Ctx) -> dict[str, Any]:
    """Stages 3-5. Returns the artefact bundle plus the validation report."""
    schema = load_config("gray_schema")
    parser = parser_gen.gen_parser(entry, discovery, events)
    mapping = mapping_gen.gen_field_mapping(parser, events, schema)
    severity = severity_gen.gen_severity_mapping(events, load_config("severity_mapping"), source=entry,
                                                 knowledge_family=discovery.knowledge_family,
                                                 raw_format=discovery.raw_format)
    ctx.log("generate", template=parser[0]["plan"]["template"], mapping_complete=mapping["complete"],
            unmapped_fields=len(mapping["unmapped_fields"]),
            unmapped_severities=len(severity["unmapped_severities"]))

    _, rejected = detection_gen.evaluate_candidates(entry, discovery, events, parser=parser, gray_schema=schema)
    detections = detection_gen.gen_detections(entry, discovery, events, parser=parser, gray_schema=schema)
    wazuh = None
    if wazuh_gen.platform() == "wazuh":
        wazuh = wazuh_gen.gen_wazuh(entry, discovery, events, parser=parser, detections=detections)
    ctx.log("detections", generated=[d["rule_id"] for d in detections], rejected=[r["id"] for r in rejected],
            **({"wazuh_rules": [r["id"] for r in wazuh["model"]["rules"]]} if wazuh else {}))

    artefacts = {
        "wazuh": wazuh,
        "source": entry, "discovery": discovery, "parser": parser, "field_mapping": mapping,
        "severity_mapping": severity, "detections": detections, "rejected_detections": rejected,
        "sample_events": events,
    }
    report = validate.validate(artefacts, events, gray_schema=schema)
    artefacts["validation"] = report
    return artefacts


def _intake_and_discover(source_name: str, ctx: _Ctx, *, live_pull: bool, registry_path, repo_root,
                         knowledge_dir) -> tuple[Any, Any, list[dict]]:
    entry = intake.load(source_name, registry_path=registry_path, repo_root=repo_root,
                        audit_path=ctx.audit_path, run_id=ctx.run_id)
    ctx.log("intake", family=entry.family, fixtures=list(entry.fixtures), fixture_only=entry.fixture_only)

    discovery = discover.discover(entry, knowledge_dir)
    ctx.log("discover", knowledge_family=discovery.knowledge_family,
            degraded_discovery=discovery.degraded_discovery, transport=discovery.transport)

    if live_pull:
        if entry.live_pull_authorised:
            reason = "live pull is authorised for this source but not built in this build (fixture mode only)"
        else:
            reason = "live pull not authorised for this source (sources_registry.yaml live_pull_authorised: false)"
        ctx.log("live_pull", "refused", reason, auth_method=discovery.auth["name"])
        raise LivePullRefused(source_name, reason, list(discovery.auth["human_steps"]))

    return entry, discovery, load_events(entry.fixture_paths, discovery.raw_format)


def preview(source_name: str) -> dict[str, Any]:
    """Stages 1-5 in memory with no audit lines and no files: the wizard's live validation.

    Raises intake.IntakeRefusal (unaudited) if intake would refuse.
    """
    entry = intake.load(source_name, audit_refusal=False)
    discovery = discover.discover(entry)
    events = load_events(entry.fixture_paths, discovery.raw_format)
    return _generate(entry, discovery, events, _Ctx(source_name, "preview", None, quiet=True))


def run(source_name: str, *, live_pull: bool = False, output_root: Path | None = None,
        audit_path: Path | None = None, registry_path: Path | None = None, repo_root: Path | None = None,
        knowledge_dir: Path | None = None, proposal_files: dict[str, str] | None = None) -> RunResult:
    """proposal_files: {"proposal/<path>": content} written into the integration directory and
    listed in the PR (the interactive wizard's config changes, for a human to apply)."""
    ctx = _Ctx(source_name, uuid.uuid4().hex[:12], audit_path)
    result = RunResult(source=source_name, status="failed", run_id=ctx.run_id, stages=ctx.stages)
    out_dir = _output_root(output_root) / source_name

    try:
        entry, discovery, events = _intake_and_discover(
            source_name, ctx, live_pull=live_pull, registry_path=registry_path,
            repo_root=repo_root, knowledge_dir=knowledge_dir)
    except intake.IntakeRefusal as exc:          # already audited by intake
        ctx.stages.append("intake")
        result.status, result.reason = "refused", exc.reason
        return result
    except LivePullRefused as exc:               # already audited above
        result.status, result.reason, result.human_steps = "refused", exc.reason, exc.human_steps
        return result
    except (intake.RegistryError, discover.KnowledgeError) as exc:
        ctx.log("intake" if isinstance(exc, intake.RegistryError) else "discover", "failed", str(exc))
        result.reason = str(exc)
        return result

    result.fixture_only = entry.fixture_only
    result.degraded_discovery = discovery.degraded_discovery

    try:
        artefacts = _generate(entry, discovery, events, ctx)
    except (parser_gen.SchemaViolation, severity_gen.SeverityConfigError, health_spec_gen.HealthSpecError,
            wazuh_gen.WazuhError) as exc:
        ctx.log("generate", "failed", str(exc))
        result.reason = str(exc)
        return result

    report = artefacts["validation"]
    report_md = validate.render_report(report)
    result.validation_passed = report.passed
    if not report.passed:
        reason = f"validation failed: {len(report.failures)} failure(s); first: {report.failures[0]}"
        ctx.log("validate", "failed", reason, failures=report.failures)
        result.files = _write_outputs(out_dir, {"validation_report.md": report_md})
        result.output_dir, result.reason = out_dir, reason
        ctx.log("write_output", files=result.files, complete=False)
        return result
    ctx.log("validate", required_coverage_pct=report.required_coverage_pct,
            detections=len(report.detections), warnings=len(report.warnings))

    runbook = runbook_gen.gen_runbook(entry, artefacts, report)  # derives the same health spec internally
    ctx.log("runbook", sections=list(runbook_gen.REQUIRED_SECTIONS))
    health = health_spec_gen.gen_health_spec(entry, events, discovery)
    ctx.log("health_spec", expected_events_per_min=health["expected_events_per_min"],
            silence_window_min=health["silence_window_min"])

    parser_art = artefacts["parser"][0]
    files: dict[str, str] = {
        parser_art["path"]: parser_art["content"],
        "field_mapping.yaml": _yaml_doc(
            f"# Field mapping for {entry.name}. Generated by gray-siem-onboard; regenerate, do not hand-edit.\n",
            artefacts["field_mapping"]),
        "severity_mapping.yaml": _yaml_doc(
            f"# Severity mapping for {entry.name}. Source of truth: config/severity_mapping.yaml.\n",
            artefacts["severity_mapping"]),
        "sample_events.jsonl": _sample_events_text(list(entry.fixture_paths)),
        "validation_report.md": report_md,
        "runbook.md": runbook,
        "health_spec.yaml": health_spec_gen.render_health_spec(health),
    }
    for det in artefacts["detections"]:
        files[det["path"]] = det["content"]
    if artefacts["wazuh"]:
        files.update(artefacts["wazuh"]["files"])
        guide = guide_gen.build(product=product_for(entry, discovery), source=entry, discovery=discovery,
                                artefacts=artefacts)
        files["INTEGRATION_GUIDE.md"] = guide_gen.render(guide)
        ctx.log("integration_guide", product=(guide["product"] or {}).get("id"), path=guide["path"],
                transport=guide["transport"]["id"], unresolved=guide["unresolved"])
    for rel, content in (proposal_files or {}).items():
        if not rel.startswith("proposal/"):
            raise OutputPathError(f"proposal file {rel!r} must live under proposal/")
        files[rel] = content

    out_prefix = f"output/integrations/{entry.name}/"
    all_paths = sorted(list(files) + ["PR_DESCRIPTION.md"])
    pr = _compose_pr(entry, discovery, report, health, all_paths, out_prefix, artefacts["wazuh"],
                     proposal=bool(proposal_files))
    missing = [p for p in all_paths if f"`{p}`" not in pr]
    if missing:  # invariant 4: nothing lands silently
        ctx.log("pr_description", "failed", f"artefacts missing from PR_DESCRIPTION.md: {missing}")
        result.reason = f"artefacts missing from PR_DESCRIPTION.md: {missing}"
        return result
    files["PR_DESCRIPTION.md"] = pr
    ctx.log("pr_description", files=len(files))

    result.files = _write_outputs(out_dir, files)
    result.output_dir = out_dir
    result.status = "completed"
    ctx.log("write_output", files=result.files, complete=True, output_dir=out_prefix)
    return result


def revalidate(source_name: str, *, output_root: Path | None = None, audit_path: Path | None = None,
               registry_path: Path | None = None, repo_root: Path | None = None,
               knowledge_dir: Path | None = None) -> dict[str, Any]:
    """Re-run stages 1-5 in memory and compare with the files on disk. Writes only the audit log."""
    ctx = _Ctx(source_name, uuid.uuid4().hex[:12], audit_path)
    try:
        entry, discovery, events = _intake_and_discover(
            source_name, ctx, live_pull=False, registry_path=registry_path,
            repo_root=repo_root, knowledge_dir=knowledge_dir)
    except intake.IntakeRefusal as exc:
        return {"source": source_name, "status": "refused", "reason": exc.reason}

    artefacts = _generate(entry, discovery, events, ctx)
    report = artefacts["validation"]
    out_dir = _output_root(output_root) / source_name
    on_disk = out_dir / "validation_report.md"
    if not on_disk.exists():
        drift = "no generated output on disk; run `onboard` first"
    elif on_disk.read_text(encoding="utf-8") != validate.render_report(report):
        drift = "on-disk validation_report.md differs from a fresh run; re-run `onboard`"
    else:
        drift = None
    ctx.log("validate", "ok" if report.passed else "failed",
            None if report.passed else f"validation failed: {report.failures[0]}",
            mode="revalidate", drift=drift)
    return {"source": source_name, "status": "passed" if report.passed else "failed",
            "report": report, "drift": drift}
