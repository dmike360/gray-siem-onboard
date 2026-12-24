import copy
import hashlib
import json

import pytest
import yaml

import cli
from agent import audit, load_config, orchestrator, overlay, wizard
from agent.discover import load_knowledge
from tests.conftest import REPO_ROOT

PROTECTED = ("config", "fixtures", "knowledge", "templates")


class Scripted:
    def __init__(self, answers):
        self.answers = list(answers)
        self.transcript: list[str] = []

    def say(self, text=""):
        self.transcript.append(text)

    def ask(self, prompt):
        if not self.answers:
            raise AssertionError("wizard asked more than scripted:\n" + "\n".join(self.transcript[-15:]) + "\n" + prompt)
        ans = self.answers.pop(0)
        self.transcript.append(f"{prompt}{ans}")
        return ans

    @property
    def text(self):
        return "\n".join(self.transcript)


def snapshot():
    out = {}
    for d in PROTECTED:
        for p in sorted((REPO_ROOT / d).rglob("*")):
            if p.is_file():
                out[p.relative_to(REPO_ROOT).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


@pytest.fixture
def paths(tmp_path):
    return {"output_root": tmp_path / "out", "audit_path": tmp_path / "audit.jsonl"}


def billing_line(i, act, res, lvl="info", **extra):
    ev = {"time": f"2026-11-03T10:0{i}:00Z", "who": {"uid": f"u{i}", "email": f"user{i}@gray.example"},
          "act": act, "res": res, "ip": f"203.0.113.{10 + i}", "lvl": lvl, "msg": f"{act} {res}"}
    ev.update(extra)
    return json.dumps(ev)


BILLING_SAMPLES = [
    billing_line(1, "admin.login", "success"),
    billing_line(2, "admin.login", "failure", "warning"),
    billing_line(3, "admin.mfa.disable", "success", "warning", session_id="abc123"),
    billing_line(4, "admin.invoice.view", "success"),
    billing_line(5, "admin.invoice.bulk_export", "success", "warning"),
    billing_line(6, "admin.settings.view", "success"),
]
WEB_APP = str(sorted(p.stem for p in (REPO_ROOT / "knowledge").glob("*.yaml")).index("web_app_security") + 1)
SOLUTION = ["billing_console", "", WEB_APP, "", "/var/log/billing-console/audit.jsonl", "finance-eng",
            "Billing console audit log", ""]
MAPPING = ["=billing-console-1", "ip", "who.uid", "act", "res", "lvl", "who.email=user_name", ""]


def billing_answers(tagging=("", "", "", "", "a", ""), after_tagging=("y", "", "high"), final=("y",)):
    return [*SOLUTION, *BILLING_SAMPLES, "", "y", *MAPPING, *tagging, *after_tagging, *final]


def run(answers, paths):
    io = Scripted(answers)
    result = wizard.run_wizard(io, **paths)
    assert io.answers == [], f"unused answers {io.answers}\n{io.text}"
    return result, io


# ------------------------------------------------------------ happy path

def test_new_solution_end_to_end(paths):
    before = snapshot()
    result, io = run(billing_answers(), paths)

    assert result.status == "completed", io.text
    assert snapshot() == before                      # config/, fixtures/, knowledge/ untouched
    out = paths["output_root"] / "billing_console"
    proposal = {f for f in result.files if f.startswith("proposal/")}
    assert proposal == {"proposal/APPLY.md", "proposal/sources_registry.entry.yaml", "proposal/env_catalog.entry.yaml",
                        "proposal/severity_mapping.entry.yaml", "proposal/fixtures/billing_console_sample.jsonl",
                        "proposal/knowledge/web_app_security.patch.yaml"}
    pr = (out / "PR_DESCRIPTION.md").read_text(encoding="utf-8")
    assert "Authored with the interactive wizard" in pr
    for f in result.files:
        assert f"`{f}`" in pr                        # invariant 4 covers proposal files too
    assert {f for f in result.files if f.startswith("detections/")} == {
        "detections/billing_console_admin_invoice_bulk_export.yml",
        "detections/webapp_admin_login_failure.yml", "detections/webapp_mfa_disabled.yml"}
    assert "Validation: PASS" in io.text and "Wazuh rules: base 101000" in io.text
    assert [r["stage"] for r in audit.read_all(paths["audit_path"])][-1] == "write_output"


def test_secrets_are_masked_in_every_output(paths):
    result, _ = run(billing_answers(), paths)
    out = paths["output_root"] / "billing_console"
    for f in result.files:
        assert "abc123" not in (out / f).read_text(encoding="utf-8"), f


def test_mapping_answers_land_in_the_proposal(paths):
    run(billing_answers(), paths)
    prop = paths["output_root"] / "billing_console" / "proposal"
    env = yaml.safe_load((prop / "env_catalog.entry.yaml").read_text(encoding="utf-8"))["sources"]["billing_console"]
    assert env["static_fields"] == {"host": "billing-console-1"}
    assert env["wazuh"]["rule_id_base"] == 101000 and env["location"] == "/var/log/billing-console/audit.jsonl"
    patch = yaml.safe_load((prop / "knowledge" / "web_app_security.patch.yaml").read_text(encoding="utf-8"))
    assert patch["field_hints_prepend"] == {"action": "act", "src_ip": "ip", "user_id": "who.uid",
                                            "user_name": "who.email", "vendor_severity": "lvl"}
    assert patch["status_rules_vendor_field_candidates_prepend"] == ["res"]
    assert [d["id"] for d in patch["recommended_starter_detections_add_first"]] == ["billing_console_admin_invoice_bulk_export"]
    reg = yaml.safe_load((prop / "sources_registry.entry.yaml").read_text(encoding="utf-8"))
    assert reg["coverage"] == {"billing_console_events": {"owner": "billing_console", "status": "onboarding"}}
    fixture = [json.loads(l) for l in (prop / "fixtures" / "billing_console_sample.jsonl").read_text().splitlines()]
    assert [e["_fixture"]["safe"] for e in fixture] == [True, False, False, True, False, True]


def _apply_proposal(prop_dir):
    """Do what APPLY.md tells a human to do, as an overlay (no repo writes)."""
    read = lambda p: yaml.safe_load((prop_dir / p).read_text(encoding="utf-8"))
    registry = load_config("sources_registry")
    entry = read("sources_registry.entry.yaml")
    registry["coverage"].update(entry["coverage"])
    registry["sources"].extend(entry["sources"])
    env = load_config("env_catalog")
    env["sources"].update(read("env_catalog.entry.yaml")["sources"])
    sev = load_config("severity_mapping")
    sev["by_source"].update(read("severity_mapping.entry.yaml")["by_source"])
    knowledge = load_knowledge("web_app_security")
    patch = read("knowledge/web_app_security.patch.yaml")
    for field, path in patch["field_hints_prepend"].items():
        knowledge["field_hints"].setdefault(field, []).insert(0, path)
    knowledge["status_rules"]["vendor_field_candidates"][:0] = patch["status_rules_vendor_field_candidates_prepend"]
    knowledge["recommended_starter_detections"][:0] = patch["recommended_starter_detections_add_first"]
    fixture = (prop_dir / "fixtures" / "billing_console_sample.jsonl").read_text(encoding="utf-8")
    return overlay(config={"sources_registry": registry, "env_catalog": env, "severity_mapping": sev},
                   knowledge={"web_app_security": knowledge},
                   fixtures={"fixtures/billing_console_sample.jsonl": fixture})


def test_applying_the_proposal_reproduces_the_output(paths, tmp_path):
    run(billing_answers(), paths)
    wiz_out = paths["output_root"] / "billing_console"
    with _apply_proposal(wiz_out / "proposal"):
        plain = orchestrator.run("billing_console", output_root=tmp_path / "plain", audit_path=tmp_path / "a2.jsonl")
    assert plain.status == "completed", plain.reason
    for f in plain.files:
        if f != "PR_DESCRIPTION.md":
            assert (tmp_path / "plain" / "billing_console" / f).read_bytes() == (wiz_out / f).read_bytes(), f


def test_updating_an_existing_source_with_new_samples(paths):
    lines = (REPO_ROOT / "fixtures" / "admin_portal_sample.jsonl").read_text(encoding="utf-8").splitlines()
    answers = ["admin_portal", "", "", "", "", "", "", *lines, "",
               "low",                      # Gray severity for the unmapped level 'notice'
               "",                         # no extra mappings
               *[""] * len(lines),         # accept default attack/routine tags
               "y"]
    result, io = run(answers, paths)
    assert result.status == "completed", io.text
    assert "already registered" in io.text
    prop = paths["output_root"] / "admin_portal" / "proposal"
    assert (prop / "fixtures" / "admin_portal_sample.jsonl").exists()
    reg = yaml.safe_load((prop / "sources_registry.entry.yaml").read_text(encoding="utf-8"))
    assert reg["coverage"] == {}                     # tags already owned by admin_portal
    sev = yaml.safe_load((prop / "severity_mapping.entry.yaml").read_text(encoding="utf-8"))
    assert sev["by_source"]["admin_portal"]["map"]["notice"] == "low"
    report = (paths["output_root"] / "admin_portal" / "validation_report.md").read_text(encoding="utf-8")
    assert "None: every vendor severity in the fixtures has a mapping." in report


# ------------------------------------------------------------ guard rails

def test_invalid_lines_are_ignored_and_minimum_enforced(paths):
    answers = [*SOLUTION, "not json", "[1, 2]", *BILLING_SAMPLES[:4], "", *BILLING_SAMPLES[4:], "", "y",
               *MAPPING, "", "", "", "", "a", "", "y", "", "high", "y"]
    result, io = run(answers, paths)
    assert result.status == "completed"
    assert "not valid JSON" in io.text and "must be a JSON object" in io.text
    assert "4 line(s) so far; at least 5 are needed" in io.text


def test_duplicate_coverage_is_caught_at_the_prompt(paths):
    answers = billing_answers()
    answers[7] = "edge_http_access"                 # owned by cloudflare_waf
    answers.insert(8, "")                           # then accept the default
    result, io = run(answers, paths)
    assert "all tags already covered by other sources: edge_http_access (owned by cloudflare_waf)" in io.text
    assert result.status == "completed"


def test_bad_names_and_fixed_timestamps_are_rejected(paths):
    result, io = run(["Billing Console", "../etc", *billing_answers()], paths)
    assert io.text.count("use lowercase letters, digits and _") == 2
    assert result.status == "completed"
    # timestamp is never asked in that session (`time` is detected), so check the validator directly
    w = wizard.Wizard(Scripted(["=x", "time"]))
    w.events = [json.loads(l) for l in BILLING_SAMPLES]
    w.knowledge = copy.deepcopy(load_knowledge("web_app_security"))
    w._fill("timestamp", ["time"])
    assert "timestamp must come from the events" in w.io.text
    assert w.hint_additions["timestamp"] == "time"


def test_refusing_to_mask_secrets_stops_without_writing(paths):
    answers = [*SOLUTION, *BILLING_SAMPLES, "", "n"]
    result, io = run(answers, paths)
    assert result is None and "Nothing was written" in io.text
    assert not paths["output_root"].exists() and not paths["audit_path"].exists()


def test_quit_at_any_prompt_writes_nothing(paths):
    result, io = run(["billing_console", "", "quit"], paths)
    assert result is None and "Nothing was written" in io.text
    assert not paths["output_root"].exists() and not paths["audit_path"].exists()


def test_failed_preview_loops_back_until_it_passes(paths):
    answers = billing_answers(tagging=("", "r", "r", "", "a", ""), after_tagging=("y", "", "high"),
                              final=("2", "", "", "", "", "", "", "y"))
    result, io = run(answers, paths)
    assert "Validation: FAIL" in io.text
    assert "1 detection(s) generated; at least 2 required" in io.text
    assert result.status == "completed"
    assert io.text.count("== 5. Preview ==") == 2


def test_preview_writes_no_audit_lines(paths):
    answers = billing_answers(final=("n",))
    result, io = run(answers, paths)
    assert result is None and "Validation: PASS" in io.text
    assert not paths["audit_path"].exists() and not paths["output_root"].exists()


def test_cli_has_interactive_command():
    args = cli.build_parser().parse_args(["interactive"])
    assert args.command == "interactive" and cli.COMMANDS["interactive"] is cli.cmd_interactive


# ------------------------------------------------------------ catalogue products and auto-detect

CYBERARK_RAW = [json.loads(l)["_raw"]
                for l in (REPO_ROOT / "fixtures" / "cyberark_vault_sample.jsonl").read_text().splitlines()]
CYBERARK_ANSWERS = ["pam_vault_dr", "detect", *CYBERARK_RAW, "",
                    "",                                       # product 1 (cyberark_pam_self_hosted)
                    "",                                       # transport: syslog_tls
                    "collector01.gray.example", "",      # collector host, port 6514
                    "", "pam", "CyberArk DR vault", "pam_vault_dr_audit",
                    "y", "",                                  # reuse the pasted lines as samples
                    "",                                       # no extra mappings
                    *[""] * 7,                                # default attack/routine tags
                    "y"]


def test_auto_detected_catalogue_product_onboards_with_raw_lines(paths):
    before = snapshot()
    result, io = run(CYBERARK_ANSWERS, paths)
    assert result.status == "completed", io.text
    assert snapshot() == before
    assert "cyberark_pam_self_hosted: CyberArk" in io.text and "high confidence, 7/7 lines" in io.text
    out = paths["output_root"] / "pam_vault_dr"
    prop = out / "proposal"
    reg = yaml.safe_load((prop / "sources_registry.entry.yaml").read_text(encoding="utf-8"))["sources"][0]
    assert reg["family"] == reg["catalog_id"] == "cyberark_pam_self_hosted"
    assert reg["transport"] == ["syslog_tls"] and reg["auth_method"] == "syslog_tls_server_cert"
    env = yaml.safe_load((prop / "env_catalog.entry.yaml").read_text(encoding="utf-8"))["sources"]["pam_vault_dr"]
    assert env["transport_params"] == {"port": 6514, "collector": "collector01.gray.example"}
    fixture = [json.loads(l) for l in (prop / "fixtures" / "pam_vault_dr_sample.jsonl").read_text().splitlines()]
    assert [f["_raw"] for f in fixture] == CYBERARK_RAW            # raw CEF lines kept as captured
    assert [f["_fixture"]["safe"] for f in fixture] == [True, False, False, False, False, True, True]
    guide = (out / "INTEGRATION_GUIDE.md").read_text(encoding="utf-8")
    assert "SyslogServerIP=collector01.gray.example" in guide and "<collector>" not in guide
    toml = (out / "wazuh" / "vector.toml").read_text(encoding="utf-8")
    assert "parse_cef!" in toml and 'address = "0.0.0.0:6514"' in toml


def test_catalogue_proposal_reproduces_the_output(paths, tmp_path):
    run(CYBERARK_ANSWERS, paths)
    wiz = paths["output_root"] / "pam_vault_dr"
    read = lambda p: yaml.safe_load((wiz / "proposal" / p).read_text(encoding="utf-8"))
    registry, env = load_config("sources_registry"), load_config("env_catalog")
    registry["coverage"].update(read("sources_registry.entry.yaml")["coverage"])
    registry["sources"].extend(read("sources_registry.entry.yaml")["sources"])
    env["sources"].update(read("env_catalog.entry.yaml")["sources"])
    assert not (wiz / "proposal" / "knowledge").exists()          # catalogue knowledge used as is
    fixture = (wiz / "proposal" / "fixtures" / "pam_vault_dr_sample.jsonl").read_text(encoding="utf-8")
    with overlay(config={"sources_registry": registry, "env_catalog": env},
                 fixtures={"fixtures/pam_vault_dr_sample.jsonl": fixture}):
        plain = orchestrator.run("pam_vault_dr", output_root=tmp_path / "plain", audit_path=tmp_path / "a.jsonl")
    assert plain.status == "completed", plain.reason
    for f in plain.files:
        if f != "PR_DESCRIPTION.md":
            assert (tmp_path / "plain" / "pam_vault_dr" / f).read_bytes() == (wiz / f).read_bytes(), f


def test_product_by_name_and_secret_masking_in_raw_lines(paths):
    lines = [l.replace("msg=User logged on", "msg=User logged on password=Hunter2pass") if i == 0 else l
             for i, l in enumerate(CYBERARK_RAW)]
    answers = ["pam_vault_dr", "cyberark", "",               # search, pick the first hit
               "", "", "", "", "pam", "desc", "pam_vault_dr_audit",
               *lines, "", "y",                              # paste; mask the secret
               "", *[""] * 7, "y"]
    result, io = run(answers, paths)
    assert result.status == "completed", io.text
    assert "These fields look like secrets: password" in io.text
    for f in result.files:
        assert "Hunter2pass" not in (paths["output_root"] / "pam_vault_dr" / f).read_text(encoding="utf-8"), f


def test_detect_only_product_points_to_the_native_guide(paths):
    answers = ["iis_web", "iis", "", "quit"]
    result, io = run(answers, paths)
    assert result is None
    assert "cannot be parsed by the normalised pipeline" in io.text
    assert "python cli.py guide --product microsoft_iis" in io.text
