import pytest

import cli


@pytest.fixture
def paths(tmp_path):
    return {"output_root": tmp_path / "out", "audit_path": tmp_path / "audit.jsonl"}


def test_list_shows_catalog_with_intake_status(capsys, paths):
    assert cli.main(["list"], **paths) == 0
    out = capsys.readouterr().out
    assert "cloudflare_waf" in out and "ready" in out
    assert "marketing_dashboard" in out and "refused (duplicate_coverage)" in out
    assert "paystack_webhooks" in out and "refused (no_fixture_no_auth)" in out
    assert not paths["audit_path"].exists()  # previewing does not audit


def test_onboard_success(capsys, paths):
    assert cli.main(["onboard", "--source", "cloudflare_waf"], **paths) == 0
    out = capsys.readouterr().out
    assert "completed (validation PASS, fixture_only: true)" in out
    assert "PR_DESCRIPTION.md" in out and "detections/cf_waf_sqli_blocked.yml" in out
    assert (paths["output_root"] / "cloudflare_waf" / "PR_DESCRIPTION.md").exists()


def test_onboard_refused_exits_2(capsys, paths):
    assert cli.main(["onboard", "--source", "marketing_dashboard"], **paths) == 2
    assert "REFUSED: all coverage tags already owned" in capsys.readouterr().out


def test_live_pull_prints_route_to_provisioning(capsys, paths):
    assert cli.main(["onboard", "--source", "cloudflare_waf", "--live-pull"], **paths) == 2
    out = capsys.readouterr().out
    assert "REFUSED: live pull not authorised" in out
    assert "Route to provisioning:" in out and "  1. " in out
    assert "never stored" in out
    assert not paths["output_root"].exists()


def test_validate_command(capsys, paths):
    cli.main(["onboard", "--source", "okta_system_log"], **paths)
    capsys.readouterr()
    assert cli.main(["validate", "--source", "okta_system_log"], **paths) == 0
    out = capsys.readouterr().out
    assert "result:  PASS" in out and "drift:   none" in out


def test_audit_prints_every_stage_and_refusal(capsys, paths):
    cli.main(["onboard", "--source", "cloudflare_waf"], **paths)
    cli.main(["onboard", "--source", "marketing_dashboard"], **paths)
    capsys.readouterr()
    assert cli.main(["audit"], **paths) == 0
    out = capsys.readouterr().out
    for stage in ("intake", "discover", "generate", "detections", "validate", "runbook",
                  "health_spec", "pr_description", "write_output"):
        assert stage in out
    assert "refused  all coverage tags already owned" in out

    assert cli.main(["audit", "--source", "marketing_dashboard"], **paths) == 0
    rows = capsys.readouterr().out.splitlines()
    assert len(rows) == 1 and rows[0].split()[2] == "marketing_dashboard"


def test_audit_empty(capsys, paths):
    assert cli.main(["audit"], **paths) == 0
    assert "audit log is empty" in capsys.readouterr().out


def test_cli_accepts_no_credential_arguments():
    parser = cli.build_parser()
    options = set()
    for action in parser._subparsers._group_actions[0].choices.values():
        for a in action._actions:
            options.update(a.option_strings)
    forbidden = ("token", "secret", "key", "password", "credential", "auth")
    assert not [o for o in options if any(w in o.lower() for w in forbidden)]


def test_usage_error_exits_2(capsys):
    assert cli.main(["onboard"]) == 2
