import hashlib
import json
import shutil
import socket

import pytest
import yaml

from agent import KNOWLEDGE_DIR, audit, orchestrator
from tests.conftest import FIXTURE_SOURCES, REPO_ROOT, make_source

EXPECTED_FILES = {
    "parser.vrl", "field_mapping.yaml", "severity_mapping.yaml", "sample_events.jsonl",
    "validation_report.md", "runbook.md", "health_spec.yaml", "PR_DESCRIPTION.md",
}
WAZUH_FILES = {"wazuh/ossec_localfile.xml", "wazuh/vector.toml", "wazuh/logtest_events.jsonl", "wazuh/README.md",
               "INTEGRATION_GUIDE.md"}
STAGES = ["intake", "discover", "generate", "detections", "validate", "runbook", "health_spec", "integration_guide",
          "pr_description", "write_output"]
SKIP_DIRS = {".pytest_cache", "__pycache__", ".git"}


@pytest.fixture
def paths(tmp_path):
    return {"output_root": tmp_path / "output" / "integrations", "audit_path": tmp_path / "data" / "audit.jsonl"}


def snapshot(root):
    """{relative path: sha256} for every file under root (caches excluded)."""
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and not SKIP_DIRS & set(p.relative_to(root).parts):
            out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def tree(root):
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}


# ------------------------------------------------------------- full runs

@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_full_run_produces_complete_output_dir(name, paths):
    result = orchestrator.run(name, **paths)

    assert result.status == "completed", result.reason
    assert result.validation_passed and result.fixture_only is True
    out = paths["output_root"] / name
    files = tree(out)
    detections = {f for f in files if f.startswith("detections/")}
    wazuh = WAZUH_FILES | {f"wazuh/{name}_rules.xml"}
    assert EXPECTED_FILES <= files
    assert 2 <= len(detections) <= 4
    assert files == EXPECTED_FILES | detections | wazuh  # config/env_catalog.yaml: siem.platform = wazuh
    assert sorted(files) == result.files

    pr = (out / "PR_DESCRIPTION.md").read_text(encoding="utf-8")
    for f in files:                                   # invariant 4: nothing lands silently
        assert f"`{f}`" in pr
    assert "fixture_only: true" in pr
    for section in ("## Source summary", "## Transport used", "## Required human steps to provision connectivity",
                    "## Files changed", "## Validation result", "## Detections included", "## Runbook"):
        assert section in pr
    assert "**Result: PASS**" in (out / "validation_report.md").read_text(encoding="utf-8")
    for f in files:
        if f.endswith((".yaml", ".yml")):
            yaml.safe_load((out / f).read_text(encoding="utf-8"))
    for line in (out / "sample_events.jsonl").read_text(encoding="utf-8").splitlines():
        json.loads(line)


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_every_stage_appends_an_audit_line(name, paths):
    result = orchestrator.run(name, **paths)
    records = audit.read_all(paths["audit_path"])
    assert [r["stage"] for r in records] == STAGES == result.stages
    assert {r["run_id"] for r in records} == {result.run_id}
    assert all(r["outcome"] == "ok" and r["source"] == name for r in records)


def test_output_is_byte_identical_across_runs(tmp_path):
    a = orchestrator.run("cloudflare_waf", output_root=tmp_path / "a", audit_path=tmp_path / "audit.jsonl")
    b = orchestrator.run("cloudflare_waf", output_root=tmp_path / "b", audit_path=tmp_path / "audit.jsonl")
    assert a.status == b.status == "completed"
    assert snapshot(tmp_path / "a") == snapshot(tmp_path / "b")


def test_rerun_replaces_stale_files(paths):
    stale = paths["output_root"] / "okta_system_log" / "detections" / "old_rule.yml"
    stale.parent.mkdir(parents=True)
    stale.write_text("stale")
    orchestrator.run("okta_system_log", **paths)
    assert not stale.exists()


# ---------------------------------------------------------------- network

def test_fixture_run_makes_zero_network_calls(monkeypatch, paths):
    calls = []

    def blocked(*args, **kwargs):
        calls.append(args)
        raise AssertionError(f"network call attempted: {args!r}")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)

    for name in FIXTURE_SOURCES:
        assert orchestrator.run(name, **paths).status == "completed"
    assert orchestrator.run(FIXTURE_SOURCES[0], live_pull=True, **paths).status == "refused"
    assert calls == []


# --------------------------------------------------------------- refusals

@pytest.mark.parametrize("name,code", [
    ("not_in_registry", "unknown_source"),
    ("marketing_dashboard", "duplicate_coverage"),
    ("paystack_webhooks", "no_fixture_no_auth"),
])
def test_refusal_logged_to_audit_and_nothing_written(name, code, paths):
    result = orchestrator.run(name, **paths)

    assert result.status == "refused" and result.reason
    records = audit.read_all(paths["audit_path"])
    assert len(records) == 1
    assert records[0]["outcome"] == "refused" and records[0]["reason"] == result.reason
    assert records[0]["details"]["code"] == code and records[0]["source"] == name
    assert not paths["output_root"].exists()


def test_live_pull_refused_with_provisioning_route(paths):
    result = orchestrator.run("cloudflare_waf", live_pull=True, **paths)
    assert result.status == "refused" and "not authorised" in result.reason
    assert result.human_steps and any("Logpush" in s for s in result.human_steps)
    assert [r["stage"] for r in audit.read_all(paths["audit_path"])] == ["intake", "discover", "live_pull"]
    assert audit.read_all(paths["audit_path"])[-1]["outcome"] == "refused"
    assert not paths["output_root"].exists()


def test_live_pull_refused_even_when_authorised(write_registry, tmp_path, paths):
    shutil.copy(REPO_ROOT / "fixtures" / "okta_sample.jsonl", tmp_path / "okta.jsonl")
    reg = write_registry([make_source(name="okta_live", family="identity_okta_entra", live_pull_authorised=True,
                                      fixtures=["okta.jsonl"], auth_method="okta_oauth_service_app")])
    result = orchestrator.run("okta_live", live_pull=True, registry_path=reg, repo_root=tmp_path, **paths)
    assert result.status == "refused" and "not built in this build" in result.reason


# ------------------------------------------------------ validation halts

def test_validation_failure_halts_and_writes_only_the_report(write_registry, tmp_path, paths):
    events = [json.loads(l) for l in (REPO_ROOT / "fixtures" / "cloudflare_waf_sample.jsonl").read_text().splitlines()]
    del events[1]["Datetime"]
    (tmp_path / "broken.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
    reg = write_registry([make_source(name="broken_waf", family="cloudflare", fixtures=["broken.jsonl"],
                                      transport=["logpush_s3"], auth_method="cloudflare_api_token_scoped_logpush")])

    result = orchestrator.run("broken_waf", registry_path=reg, repo_root=tmp_path, **paths)

    assert result.status == "failed" and result.validation_passed is False
    assert "event 1: missing required field(s) ['timestamp']" in result.reason
    out = paths["output_root"] / "broken_waf"
    assert tree(out) == {"validation_report.md"}
    assert "**Result: FAIL**" in (out / "validation_report.md").read_text(encoding="utf-8")
    stages = [(r["stage"], r["outcome"]) for r in audit.read_all(paths["audit_path"])]
    assert ("validate", "failed") in stages and ("runbook", "ok") not in stages


def test_degraded_discovery_still_onboards_and_is_flagged(write_registry, tmp_path, paths):
    shutil.copy(REPO_ROOT / "fixtures" / "custom_service_sample.jsonl", tmp_path / "core.jsonl")
    reg = write_registry([make_source(name="core_banking", family="core_banking_mainframe", fixtures=["core.jsonl"])])
    result = orchestrator.run("core_banking", registry_path=reg, repo_root=tmp_path, **paths)
    assert result.status == "completed" and result.degraded_discovery is True
    pr = (paths["output_root"] / "core_banking" / "PR_DESCRIPTION.md").read_text(encoding="utf-8")
    assert "| degraded_discovery | true |" in pr and "Degraded discovery" in pr


def test_malformed_knowledge_fails_run_and_is_audited(tmp_path, paths):
    kdir = tmp_path / "knowledge"
    shutil.copytree(KNOWLEDGE_DIR, kdir)
    (kdir / "aws.yaml").write_text("family: aws\n")
    result = orchestrator.run("aws_cloudtrail", knowledge_dir=kdir, **paths)
    assert result.status == "failed"
    assert audit.read_all(paths["audit_path"])[-1]["stage"] == "discover"
    assert audit.read_all(paths["audit_path"])[-1]["outcome"] == "failed"


# --------------------------------------------------------- output allowlist

def test_nothing_outside_output_dir_is_modified(paths, tmp_path):
    repo_before = snapshot(REPO_ROOT)
    tmp_before = tree(tmp_path)

    for name in FIXTURE_SOURCES + ["marketing_dashboard", "paystack_webhooks", "not_in_registry"]:
        orchestrator.run(name, **paths)
    orchestrator.run("cloudflare_waf", live_pull=True, **paths)

    assert snapshot(REPO_ROOT) == repo_before                 # repo (config, knowledge, output/, data/) untouched
    new = tree(tmp_path) - tmp_before
    allowed_prefixes = tuple(f"output/integrations/{n}/" for n in FIXTURE_SOURCES)
    stray = {f for f in new if f != "data/audit.jsonl" and not f.startswith(allowed_prefixes)}
    assert stray == set()


def test_write_outputs_refuses_paths_outside_source_dir(tmp_path):
    out = tmp_path / "output" / "integrations" / "x"
    with pytest.raises(orchestrator.OutputPathError):
        orchestrator._write_outputs(out, {"../../escape.txt": "nope"})
    with pytest.raises(orchestrator.OutputPathError):
        orchestrator._write_outputs(out, {str(tmp_path / "abs.txt"): "nope"})
    assert not (tmp_path / "output" / "escape.txt").exists() and not out.exists()


def test_registry_rejects_path_like_source_names(write_registry, tmp_path, paths):
    reg = write_registry([make_source(name="../../etc", fixtures=[])])
    result = orchestrator.run("../../etc", registry_path=reg, repo_root=tmp_path, **paths)
    assert result.status == "failed" and "must match" in result.reason
    assert not paths["output_root"].exists()


# -------------------------------------------------------------- revalidate

def test_revalidate_reports_drift_and_writes_nothing(paths):
    assert orchestrator.revalidate("okta_system_log", **paths)["drift"].startswith("no generated output")
    orchestrator.run("okta_system_log", **paths)
    before = snapshot(paths["output_root"])
    outcome = orchestrator.revalidate("okta_system_log", **paths)
    assert outcome["status"] == "passed" and outcome["drift"] is None
    report = paths["output_root"] / "okta_system_log" / "validation_report.md"
    report.write_text("edited by hand\n", encoding="utf-8")
    assert "differs" in orchestrator.revalidate("okta_system_log", **paths)["drift"]
    assert set(snapshot(paths["output_root"])) == set(before)
