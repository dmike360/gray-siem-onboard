import json
import re

import pytest

from agent import runbook_gen, validate
from tests.conftest import FIXTURE_SOURCES, build_artefacts


def _runbook(name):
    artefacts, events = build_artefacts(name)
    artefacts["sample_events"] = events
    report = validate.validate(artefacts, events)
    return runbook_gen.gen_runbook(artefacts["source"], artefacts, report), artefacts, report


def _section(md, heading):
    start = md.index(heading + "\n")
    nxt = md.find("\n## ", start + len(heading))
    return md[start: nxt if nxt != -1 else len(md)]


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_runbook_contains_all_required_sections(name):
    md, _, _ = _runbook(name)
    for heading in runbook_gen.REQUIRED_SECTIONS:
        assert heading + "\n" in md, f"{name}: missing {heading}"
    assert md.startswith("# Runbook: ")


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_index_stream_section_names_index_and_transport(name):
    md, artefacts, _ = _runbook(name)
    section = _section(md, "## Index / stream")
    from agent import health_spec_gen
    health = health_spec_gen.gen_health_spec(artefacts["source"], artefacts["sample_events"], artefacts["discovery"])
    assert f"SIEM index | `{health['siem_index']}`" in section
    assert f"`{artefacts['discovery'].transport}`" in section
    assert health["query_snippet"] in section  # rate/view query in the configured dialect


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_field_dictionary_comes_from_mapping(name):
    md, artefacts, _ = _runbook(name)
    section = _section(md, "## Field dictionary")
    for field in artefacts["field_mapping"]["fields"]:
        assert f"| `{field}` |" in section, f"{name}: {field} missing from field dictionary"
    for u in artefacts["field_mapping"]["unmapped_fields"]:
        assert f"`{u['field']}`" in section


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_every_detection_listed_with_an_example_alert(name):
    md, artefacts, _ = _runbook(name)
    section = _section(md, "## Detections")
    alerts = [json.loads(b) for b in re.findall(r"```json\n(.*?)\n```", section, re.S)]
    assert len(alerts) == len(artefacts["detections"])
    for det, alert in zip(artefacts["detections"], alerts):
        assert f"### {det['title']}" in section
        assert alert["rule"] == det["rule_id"] and alert["level"] == det["level"]
        assert alert["timestamp"] and alert["host"] and alert["message"]
    assert "**Triage:**" in section


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_how_to_spot_silence_has_rate_window_and_query(name):
    md, artefacts, _ = _runbook(name)
    section = _section(md, "## How to spot silence")
    health = artefacts["discovery"].health_defaults
    assert f"**{health['expected_events_per_min']} events/min**" in section
    assert f"**{health['silence_window_min']} minutes**" in section
    assert "silence" in section and "low_volume" in section
    assert "Escalate to" in section


def test_gotchas_and_human_steps_rendered_as_text():
    md, artefacts, _ = _runbook("kubernetes_audit")
    gotchas = _section(md, "## Known gotchas")
    assert "{" not in gotchas  # every gotcha is a plain string, not a parsed mapping
    assert len(re.findall(r"^- ", gotchas, re.M)) == len(artefacts["discovery"].known_gotchas)
    steps = _section(md, "## Provisioning and connectivity (human steps)")
    assert "1. " in steps and "agent does not provision" in steps


def test_runbook_is_deterministic():
    a, _, _ = _runbook("okta_system_log")
    b, _, _ = _runbook("okta_system_log")
    assert a == b and a.endswith("\n") and not a.endswith("\n\n")


def test_runbook_reports_failed_validation():
    artefacts, events = build_artefacts("cloudflare_waf")
    artefacts["sample_events"] = events
    report = validate.validate(artefacts, events)
    report.passed = False
    md = runbook_gen.gen_runbook(artefacts["source"], artefacts, report)
    assert "| Validation | FAIL" in md
