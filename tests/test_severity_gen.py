import copy

import pytest

from agent import load_config, parser_gen, severity_gen
from agent.events import coalesce, to_str
from tests.conftest import FIXTURE_SOURCES, source_bundle

CFG = load_config("severity_mapping")


def _sev(name, events=None):
    entry, _, fixture_events = source_bundle(name)
    return severity_gen.gen_severity_mapping(events if events is not None else fixture_events, CFG, source=entry)


def _unmapped(m):
    return {u["value"]: u for u in m["unmapped_severities"]}


def test_cloudflare_severity_gaps_are_recorded_with_default():
    m = _sev("cloudflare_waf")
    gaps = _unmapped(m)
    assert set(gaps) == {"jschallenge", "skip"}
    assert all(g["default_applied"] == "medium" and g["count"] == 1 for g in gaps.values())
    assert sum(o["count"] for o in m["observed"].values()) == 5
    assert m["observed"]["block"] == {"count": 1, "gray_severity": "high", "mapped": True}


def test_custom_service_nonstandard_levels_recorded():
    m = _sev("gray_custom_service")
    assert m["vendor_fields"] == ["lvl"]
    assert m["resolved_from"] == "by_family.generic_jsonl"
    assert set(_unmapped(m)) == {"ERR", "notice"}


def test_source_default_used_and_reported():
    m = _sev("aws_cloudtrail")
    assert m["default"] == "informational" and m["default_origin"] == "by_source.aws_cloudtrail"
    assert _unmapped(m)["DescribeInstances"]["default_applied"] == "informational"


def test_missing_vendor_severity_is_recorded_not_dropped():
    entry, _, events = source_bundle("okta_system_log")
    events = copy.deepcopy(events)
    del events[0]["severity"]
    m = severity_gen.gen_severity_mapping(events, CFG, source=entry)
    assert _unmapped(m)[severity_gen.MISSING_VALUE] == {"value": "<missing>", "count": 1, "default_applied": "medium"}


def test_lookup_is_case_insensitive():
    m = _sev("okta_system_log")
    assert m["unmapped_severities"] == []
    assert m["observed"]["WARN"]["gray_severity"] == "medium"


def test_invalid_level_in_config_is_rejected():
    cfg = copy.deepcopy(CFG)
    cfg["by_source"]["cloudflare_waf"]["map"]["block"] = "apocalyptic"
    entry, _, events = source_bundle("cloudflare_waf")
    with pytest.raises(severity_gen.SeverityConfigError, match="apocalyptic"):
        severity_gen.gen_severity_mapping(events, cfg, source=entry)


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_parser_severity_agrees_with_severity_mapping(name):
    entry, disc, events = source_bundle(name)
    plan = parser_gen.gen_parser(entry, disc, events)[0]["plan"]
    m = severity_gen.gen_severity_mapping(events, CFG, source=entry, knowledge_family=disc.knowledge_family,
                                          raw_format=disc.raw_format)
    for e in events:
        raw = coalesce(e, m["vendor_fields"])
        expected = m["observed"][severity_gen.MISSING_VALUE if raw is None else to_str(raw)]["gray_severity"]
        assert parser_gen.run_parser(plan, e)["severity"] == expected
