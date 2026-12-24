import copy
import re
import tomllib
import xml.etree.ElementTree as ET

import pytest

from agent import detection_gen, load_config, orchestrator, parser_gen, validate, wazuh_gen
from tests.conftest import FIXTURE_SOURCES, build_artefacts

ENV = load_config("env_catalog")


def _wazuh(name, env_catalog=None):
    artefacts, events = build_artefacts(name)
    w = wazuh_gen.gen_wazuh(artefacts["source"], artefacts["discovery"], events, parser=artefacts["parser"],
                            detections=artefacts["detections"], env_catalog=env_catalog)
    return w, artefacts, events


# ------------------------------------------------------ per-source guarantees

@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_every_detection_translates_and_rules_file_is_well_formed(name):
    w, artefacts, _ = _wazuh(name)
    assert w["errors"] == []
    root = ET.fromstring(w["files"][w["rules_path"]])
    assert root.tag == "group" and root.get("name") == f"gray,{name},"
    ids = [int(r.get("id")) for r in root.iter("rule")]
    base = ENV["sources"][name]["wazuh"]["rule_id_base"]
    assert ids[0] == base and len(ids) == len(set(ids))
    assert all(base <= i < base + 100 for i in ids)
    assert set(w["model"]["rule_index"]) == {d["rule_id"] for d in artefacts["detections"]}
    for rule in list(root.iter("rule"))[1:]:
        assert rule.findtext("if_sid") == str(base)
        assert all(f.get("type") == "pcre2" for f in rule.findall("field"))


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_wazuh_rules_fire_exactly_where_sigma_fires(name):
    w, artefacts, events = _wazuh(name)
    rules = wazuh_gen.parse_rules_xml(w["files"][w["rules_path"]])
    plan = artefacts["parser"][0]["plan"]
    for det in artefacts["detections"]:
        ids = set(w["model"]["rule_index"][det["rule_id"]])
        for i, e in enumerate(events):
            ev = parser_gen.run_parser(plan, e)
            assert detection_gen.matches(det["detection"], ev) == bool(ids & set(wazuh_gen.match_event(rules, ev))), \
                f"{det['rule_id']} disagrees on event {i}"


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_base_rule_matches_every_event_and_only_this_source(name):
    w, artefacts, events = _wazuh(name)
    rules = wazuh_gen.parse_rules_xml(w["files"][w["rules_path"]])
    base = w["model"]["base"]["id"]
    plan = artefacts["parser"][0]["plan"]
    for e in events:
        ev = parser_gen.run_parser(plan, e)
        assert base in wazuh_gen.match_event(rules, ev)
        assert wazuh_gen.match_event(rules, {**ev, "source": "some_other_source"}) == []


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_supporting_files_parse(name):
    w, _, events = _wazuh(name)
    localfile = ET.fromstring(w["files"]["wazuh/ossec_localfile.xml"])
    assert localfile.findtext("log_format") == "json"
    assert localfile.findtext("location") == f"{ENV['siem']['wazuh']['normalized_log_dir']}/{name}.jsonl"
    vec = tomllib.loads(w["files"]["wazuh/vector.toml"])
    assert vec["sinks"][f"{name}_wazuh"]["path"] == localfile.findtext("location")
    assert vec["transforms"][f"{name}_gray"]["file"].endswith(f"/{name}/parser.vrl")
    assert len(w["files"]["wazuh/logtest_events.jsonl"].splitlines()) == len(events)
    for e in w["expectations"]:
        assert f"| {e['index']} | `{e['action']}` | {', '.join(map(str, e['rule_ids']))} |" in w["files"]["wazuh/README.md"]


def test_file_tail_source_gets_a_real_vector_source_block():
    w, _, _ = _wazuh("admin_portal")
    vec = tomllib.loads(w["files"]["wazuh/vector.toml"])
    assert vec["sources"]["admin_portal_raw"] == {"type": "file", "include": ["/var/log/admin-portal/security.jsonl"],
                                                  "read_from": "end"}


def test_transport_without_a_playbook_gets_a_loud_placeholder():
    w, _, _ = _wazuh("cloudflare_waf")            # logpush_s3: no Vector playbook
    text = w["files"]["wazuh/vector.toml"]
    assert "sources" not in tomllib.loads(text)
    assert 'REQUIRED: transport "logpush_s3" has no Vector source' in text


def test_playbook_transport_renders_its_source_and_flags_open_values():
    w, _, _ = _wazuh("aws_cloudtrail")            # s3_sqs playbook -> aws_s3 source
    text = w["files"]["wazuh/vector.toml"]
    src = tomllib.loads(text)["sources"]["aws_cloudtrail_raw"]
    assert src["type"] == "aws_s3" and src["sqs"]["queue_url"] == "<queue_url>"
    assert "REQUIRED before deploy: fill queue_url, region" in text
    assert w["vector_source"]["unresolved"] == ["queue_url", "region"]


def test_levels_follow_level_map_and_mitre_ids_are_kept():
    w, artefacts, _ = _wazuh("admin_portal")
    level_map = ENV["siem"]["wazuh"]["level_map"]
    by_sigma = {d["rule_id"]: d["level"] for d in artefacts["detections"]}
    for r in w["model"]["rules"]:
        assert r["level"] == level_map[by_sigma[r["sigma_rule_id"]]]
    assert w["model"]["base"]["level"] == ENV["siem"]["wazuh"]["base_rule_level"]
    mfa = next(r for r in w["model"]["rules"] if r["sigma_rule_id"] == "webapp_mfa_disabled")
    assert mfa["mitre"] == ["T1556.006"]


def test_output_is_deterministic():
    a, _, _ = _wazuh("okta_system_log")
    b, _, _ = _wazuh("okta_system_log")
    assert a["files"] == b["files"]


# ------------------------------------------------------------ translation

def _dnf(detection):
    return [[(f, p, n) for f, p, n in term] for term in wazuh_gen.to_dnf(detection)]


@pytest.mark.parametrize("key,value,pattern", [
    ("action", "admin.login", r"(?i)^(?:admin\.login)$"),
    ("action", ["get", "list"], r"(?i)^(?:get|list)$"),
    ("action|contains", "impersonate.start", r"(?i)(?:impersonate\.start)"),
    ("url_path|startswith", "/admin", r"(?i)^(?:/admin)"),
    ("action|endswith", ".mfa.disable", r"(?i)(?:\.mfa\.disable)$"),
    ("action", "Get*Value", r"(?i)^(?:Get.*Value)$"),
    ("action|contains", "a*b", r"(?i)(?:a\*b)"),                    # wildcards only for plain values
    ("action|re", "^Get[A-Z]", r"^Get[A-Z]"),
    ("http_status", 403, r"(?i)^(?:403)$"),
    ("message", "x(1)+[y]?", r"(?i)^(?:x\(1\)\+\[y\].)$"),
])
def test_field_regex(key, value, pattern):
    assert wazuh_gen.field_regex(key, value)[1] == pattern


def test_regex_agrees_with_sigma_matcher():
    cases = [("action", "Admin.Login", "admin.login"), ("action|endswith", "MFA.disable", "admin.mfa.DISABLE"),
             ("action", "Get*Value", "GetSecretValue"), ("action", "Get*Value", "GetSecret")]
    for key, expected, actual in cases:
        _, pattern = wazuh_gen.field_regex(key, expected)
        sigma = detection_gen.matches({"s": {key: expected}, "condition": "s"}, {key.split("|")[0]: actual})
        assert (re.search(pattern, actual) is not None) == sigma


def test_not_becomes_negated_field():
    terms = _dnf({"s": {"action": "get"}, "f": {"user_id|startswith": "system:"}, "condition": "s and not f"})
    assert terms == [[("action", "(?i)^(?:get)$", False), ("user_id", "(?i)^(?:system:)", True)]]


def test_or_and_list_of_maps_become_separate_rules():
    terms = _dnf({"a": {"action": "x"}, "b": [{"status": "failure"}, {"http_status": 403}], "condition": "a or b"})
    assert len(terms) == 3


def test_not_of_conjunction_distributes():
    terms = _dnf({"s": {"action": "x"}, "f": {"user_id": "a", "host": "b"}, "condition": "s and not f"})
    assert sorted(t[1][0] if t[0][0] == "action" else t[0][0] for t in terms) == ["host", "user_id"]
    assert all(any(lit[2] for lit in t) for t in terms)


def test_one_of_and_all_of():
    det = {"sel_a": {"action": "x"}, "sel_b": {"status": "failure"}, "condition": "1 of sel_*"}
    assert len(_dnf(det)) == 2
    det["condition"] = "all of sel_*"
    assert len(_dnf(det)) == 1 and len(_dnf(det)[0]) == 2


@pytest.mark.parametrize("detection,message", [
    ({"s": {"k8s_name": None}, "condition": "s"}, "null"),
    ({"s": {"action": "x"}, "t": {"action|contains": "y"}, "condition": "s and t"}, "several conditions"),
    ({"s": "keyword", "condition": "s"}, "keyword"),
    ({"s": {"action": "x"}, "condition": "s and not s"}, "never match"),
    ({"s": {"action": "x"}, "condition": "s and ghost"}, "unknown selection"),
])
def test_untranslatable_detections_raise(detection, message):
    with pytest.raises(wazuh_gen.TranslationError, match=message):
        wazuh_gen.to_dnf(detection)


def test_xml_special_characters_are_escaped():
    artefacts, events = build_artefacts("cloudflare_waf")
    det = copy.deepcopy(artefacts["detections"][0])
    det["detection"] = {"s": {"url_query|contains": "<script>&"}, "condition": "s"}
    det["title"] = 'Script <tag> & "quotes"'
    w = wazuh_gen.gen_wazuh(artefacts["source"], artefacts["discovery"], events, parser=artefacts["parser"],
                            detections=[det])
    rule = list(ET.fromstring(w["files"][w["rules_path"]]).iter("rule"))[1]
    assert rule.find("field").text == "(?i)(?:<script>&)"
    assert rule.findtext("description").endswith('Script <tag> & "quotes"')


# ---------------------------------------------------------------- rule ids

def test_duplicate_rule_id_blocks_are_rejected():
    env = copy.deepcopy(ENV)
    env["sources"]["aws_cloudtrail"]["wazuh"]["rule_id_base"] = 100150
    with pytest.raises(wazuh_gen.WazuhError, match="used by both"):
        wazuh_gen.rule_id_base("cloudflare_waf", env)


def test_out_of_range_rule_id_is_rejected():
    env = copy.deepcopy(ENV)
    env["sources"]["cloudflare_waf"]["wazuh"]["rule_id_base"] = 5000
    with pytest.raises(wazuh_gen.WazuhError, match="outside custom range"):
        wazuh_gen.rule_id_base("cloudflare_waf", env)


def test_derived_rule_id_is_stable_and_in_range():
    base, origin = wazuh_gen.rule_id_base("brand_new_source", ENV)
    assert base == wazuh_gen.rule_id_base("brand_new_source", ENV)[0]
    assert 100000 <= base <= 119900 and base % 100 == 0 and origin.startswith("derived")


# ----------------------------------------------------- validation + output

def _validated(name, tamper=None):
    artefacts, events = build_artefacts(name)
    artefacts["wazuh"] = wazuh_gen.gen_wazuh(artefacts["source"], artefacts["discovery"], events,
                                             parser=artefacts["parser"], detections=artefacts["detections"])
    if tamper:
        tamper(artefacts["wazuh"])
    return validate.validate(artefacts, events)


def test_validation_passes_and_reports_wazuh_section():
    report = _validated("admin_portal")
    assert report.passed, report.failures
    names = [c.name for c in report.checks]
    assert {"detections translate to Wazuh rules", "Wazuh base rule matches every event",
            "Wazuh rules agree with Sigma on every fixture event"} <= set(names)
    md = validate.render_report(report)
    assert "## Wazuh rules" in md and "| 100801 | 5 | `webapp_admin_login_failure` |" in md


def test_validation_fails_when_wazuh_xml_diverges_from_sigma():
    def tamper(w):
        w["files"][w["rules_path"]] = w["files"][w["rules_path"]].replace(
            r"(?i)(?:\.mfa\.disable)$", r"(?i)(?:\.mfa\.enable)$")
    report = _validated("admin_portal", tamper)
    assert not report.passed
    assert any(f.startswith("webapp_mfa_disabled: Sigma fires on [2], Wazuh rules") for f in report.failures)


def test_validation_fails_on_translation_error():
    def tamper(w):
        w["errors"].append({"rule_id": "x", "reason": "null (field absent) cannot be expressed"})
    report = _validated("okta_system_log", tamper)
    assert "x: null (field absent) cannot be expressed" in report.failures


def test_generic_platform_emits_no_wazuh_files(monkeypatch, tmp_path):
    monkeypatch.setattr(wazuh_gen, "platform", lambda env_catalog=None: "generic")
    result = orchestrator.run("okta_system_log", output_root=tmp_path / "out", audit_path=tmp_path / "a.jsonl")
    assert result.status == "completed"
    assert not [f for f in result.files if f.startswith("wazuh/")]


def test_admin_portal_onboards_end_to_end_for_wazuh(tmp_path):
    result = orchestrator.run("admin_portal", output_root=tmp_path / "out", audit_path=tmp_path / "a.jsonl")
    assert result.status == "completed", result.reason
    out = tmp_path / "out" / "admin_portal"
    pr = (out / "PR_DESCRIPTION.md").read_text(encoding="utf-8")
    assert "## Wazuh deployment" in pr and "wazuh-logtest" in pr
    assert "`wazuh/admin_portal_rules.xml`" in pr
    assert len([f for f in result.files if f.startswith("detections/")]) == 4
