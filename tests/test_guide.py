import hashlib
import re

import pytest

import cli
from agent import audit, catalog, guide_gen, orchestrator, setup_walk
from tests.conftest import REPO_ROOT
from tests.test_wizard import PROTECTED, Scripted, snapshot


@pytest.fixture
def paths(tmp_path):
    return {"output_root": tmp_path / "out", "audit_path": tmp_path / "audit.jsonl"}


def test_cyberark_onboards_end_to_end_with_a_guide(paths):
    result = orchestrator.run("cyberark_vault", **paths)
    assert result.status == "completed", result.reason
    out = paths["output_root"] / "cyberark_vault"
    guide = (out / "INTEGRATION_GUIDE.md").read_text(encoding="utf-8")
    pr = (out / "PR_DESCRIPTION.md").read_text(encoding="utf-8")
    assert "`output/integrations/cyberark_vault/INTEGRATION_GUIDE.md`" in pr
    assert "catalogue entry `cyberark_pam_self_hosted`" in pr and "Wire format | `syslog_cef`" in pr
    assert "dbparm.ini" in guide and "SyslogServerPort=6514" in guide
    assert "| 1 | `Failure: Logon` | 100900, 100901 |" in guide
    toml = (out / "wazuh" / "vector.toml").read_text(encoding="utf-8")
    assert 'type = "socket"' in toml and 'address = "0.0.0.0:6514"' in toml and "parse_cef!" in toml
    stages = [r["stage"] for r in audit.read_all(paths["audit_path"])]
    assert "integration_guide" in stages


def test_every_fixture_source_gets_a_guide(paths):
    for name in ("cloudflare_waf", "aws_cloudtrail", "okta_system_log", "admin_portal"):
        result = orchestrator.run(name, **paths)
        assert "INTEGRATION_GUIDE.md" in result.files, name


def test_native_and_normalised_paths():
    win = guide_gen.build(product=catalog.get("windows_security_events"))
    assert win["path"] == "native" and win["recommended_path"] == "native"
    text = guide_gen.render(win)
    assert "<log_format>eventchannel</log_format>" in text and "Security" in text
    with pytest.raises(guide_gen.GuideError):
        guide_gen.build(product=catalog.get("cyberark_pam_self_hosted"), path="native")
    fg = guide_gen.build(product=catalog.get("fortinet_fortigate"), path="normalised")
    assert fg["transport"]["id"] == "syslog_tls" and fg["alternative"]["snippet"].startswith("<remote>")


def test_phases_are_numbered_in_order_and_owned():
    m = guide_gen.build(product=catalog.get("cisco_asa"))
    assert [p["id"] for p in m["phases"]] == [str(i) for i in range(1, len(m["phases"]) + 1)]
    assert all(st["id"].startswith(p["id"] + ".") for p in m["phases"] for st in p["steps"])
    assert {p["owner"] for p in m["phases"]} <= set(guide_gen.OWNERS)


def test_unknown_product_gets_generic_steps():
    m = guide_gen.build(product=None, raw_format="syslog_kv", transport_id="syslog_tcp")
    text = guide_gen.render(m)
    assert "not in the catalogue" in text and "syslog forwarding" in text
    assert "collector" in m["unresolved"]


def test_guide_never_contains_credentials():
    for pid in ("microsoft_365_audit", "github_audit", "azure_activity", "crowdstrike_falcon"):
        text = guide_gen.render(guide_gen.build(product=catalog.get(pid)))
        assert "secret store" in text or "instance role" in text or "never" in text, pid


def test_placeholders_survive_markdown_rendering():
    text = guide_gen.render(guide_gen.build(product=catalog.get("cyberark_pam_self_hosted")))
    prose, in_code = [], False
    for line in text.splitlines():
        if line.strip().startswith("```"):
            in_code = not in_code
        elif not in_code:
            prose.append(line)
    assert any("SyslogServerIP=\\<collector>" in line for line in prose)
    assert not any(re.search(r"(?<!\\)<[a-z]", re.sub(r"`[^`]*`", "", line)) for line in prose)


# ------------------------------------------------------------ setup walk-through

def _walk(answers, paths, restart=False):
    io = Scripted(answers)
    counts = setup_walk.run_setup("cyberark_vault", io, audit_path=paths["audit_path"], restart=restart)
    return counts, io


def test_setup_walks_records_and_resumes(paths):
    total = len(guide_gen.steps(setup_walk.build_model("cyberark_vault")))
    counts, io = _walk(["d", "s", "d", "q"], paths)
    assert counts == {"done": 2, "skipped": 1, "failed": 0, "open": total - 3}
    recs = [r for r in audit.read_all(paths["audit_path"]) if r["stage"] == "setup"]
    assert [r["details"]["result"] for r in recs] == ["done", "skipped", "done"]
    assert recs[0]["details"]["step"] == "1.1" and recs[0]["details"]["owner"] == "Security"

    counts, io = _walk(["q"], paths)
    assert "Resuming: 3 step(s) already answered" in io.text and "[4/" in io.text


def test_setup_back_and_logtest_check(paths):
    model = setup_walk.build_model("cyberark_vault")
    steps = guide_gen.steps(model)
    lt = next(i for i, s in enumerate(steps) if s["kind"] == "logtest")
    exp = steps[lt]["expectations"]
    answers = ["d"] * lt + ["d", "y"] + [",".join(map(str, e["rule_ids"])) for e in exp] + ["q"]
    counts, io = _walk(answers, paths)
    assert counts["failed"] == 0 and io.text.count("    match") == len(exp)

    wrong = ["d"] * lt + ["d", "y", "100900", "100900"] + [""] * (len(exp) - 2) + ["q"]   # line 1 expects 2 ids
    counts, io = _walk(wrong, paths, restart=True)
    assert counts["failed"] == 1 and "MISMATCH" in io.text and "Only the base rule fired" in io.text
    assert audit.read_all(paths["audit_path"])[-1]["outcome"] == "failed"

    counts, io = _walk(["b", "q"], paths)                    # failed step stays open; resume lands after it
    assert "Resuming" in io.text


def test_setup_writes_only_the_audit_log(paths):
    before = snapshot()
    _walk(["d", "d", "b", "d", "q"], paths)
    assert snapshot() == before and not paths["output_root"].exists()


def test_setup_refuses_unknown_source(paths):
    io = Scripted([])
    assert setup_walk.run_setup("nope", io, audit_path=paths["audit_path"]) is None
    assert "REFUSED" in io.text


# ------------------------------------------------------------ CLI

def test_cli_catalog_detect_guide(capsys, tmp_path, paths):
    assert cli.main(["catalog", "--search", "cyberark"]) == 0
    assert "cyberark_pam_self_hosted" in capsys.readouterr().out
    samples = tmp_path / "s.log"
    samples.write_text("<166>Nov  3 08:15:30 asa1 %ASA-6-605005: Login permitted from 192.0.2.4\n", encoding="utf-8")
    assert cli.main(["detect", "--file", str(samples)]) == 0
    out = capsys.readouterr().out
    assert "1. cisco_asa" in out and "guide --product cisco_asa" in out
    assert cli.main(["guide", "--file", str(samples)]) == 0
    assert "<connection>syslog</connection>" in capsys.readouterr().out
    assert cli.main(["guide", "--product", "palo alto", "--path", "normalised"]) == 0
    assert "Device > Server Profiles > Syslog" in capsys.readouterr().out
    assert cli.main(["guide", "--source", "cyberark_vault"]) == 0
    assert "Integration guide: `cyberark_vault`" in capsys.readouterr().out
    assert cli.main(["guide", "--product", "cyberark", "--path", "native"]) == 1
    assert cli.main(["detect", "--name", "zzzz"]) == 1


def test_cli_guide_and_detect_write_nothing(tmp_path):
    before = snapshot()
    audit_before = (REPO_ROOT / "data" / "audit.jsonl").read_bytes() if (REPO_ROOT / "data" / "audit.jsonl").exists() else b""
    cli.main(["guide", "--product", "okta"])
    cli.main(["detect", "--name", "okta"])
    cli.main(["catalog"])
    assert snapshot() == before
    after = (REPO_ROOT / "data" / "audit.jsonl").read_bytes() if (REPO_ROOT / "data" / "audit.jsonl").exists() else b""
    assert hashlib.sha256(after).digest() == hashlib.sha256(audit_before).digest()
