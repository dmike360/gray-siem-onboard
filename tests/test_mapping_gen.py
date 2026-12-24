import dataclasses

import pytest

from agent import load_config, mapping_gen, parser_gen
from tests.conftest import FIXTURE_SOURCES, source_bundle

SCHEMA = load_config("gray_schema")
REQUIRED = SCHEMA["required_fields"]


def _mapping(name, disc_override=None, env_catalog=None):
    entry, disc, events = source_bundle(name)
    disc = disc_override(disc) if disc_override else disc
    kwargs = {"env_catalog": env_catalog} if env_catalog is not None else {}
    parser = parser_gen.gen_parser(entry, disc, events, **kwargs)
    return mapping_gen.gen_field_mapping(parser, events, SCHEMA)


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_every_required_field_is_mapped_and_present(name):
    m = _mapping(name)
    assert m["complete"] is True and m["missing_required"] == []
    for field in REQUIRED:
        assert field in m["fields"], f"{name}: {field} not mapped"
        status = m["required_fields"][field]
        assert status["mapped"] and status["present_in_samples"] == status["samples"] >= 5


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_mapping_uses_only_schema_field_names(name):
    m = _mapping(name)
    assert set(m["fields"]) <= set(SCHEMA["fields"])
    assert all(u["field"].startswith("unmapped.") for u in m["unmapped_fields"])


def test_dropped_timestamp_hint_fails_mapping():
    def no_ts(d):
        return dataclasses.replace(d, field_hints={k: v for k, v in d.field_hints.items() if k != "timestamp"})

    m = _mapping("cloudflare_waf", no_ts)
    assert m["complete"] is False
    assert m["missing_required"] == ["timestamp"]
    assert m["required_fields"]["timestamp"]["mapped"] is False


def test_missing_static_host_fails_mapping():
    # Kubernetes audit events have no host; without env_catalog's static host it cannot map.
    m = _mapping("kubernetes_audit", env_catalog={"sources": {}})
    assert m["complete"] is False and m["missing_required"] == ["host"]


def test_hint_pointing_at_absent_vendor_field_is_not_mapped():
    def wrong_host(d):
        return dataclasses.replace(d, field_hints={**d.field_hints, "host": ["NoSuchField"]})

    m = _mapping("cloudflare_waf", wrong_host)
    assert "host" in m["missing_required"]


def test_unmapped_fields_listed_for_custom_service():
    m = _mapping("gray_custom_service")
    listed = {u["field"]: u["events"] for u in m["unmapped_fields"]}
    assert listed["unmapped.amount_kobo"] == 1
    assert listed["unmapped.svc"] == 5
    assert {"unmapped.currency", "unmapped.beneficiary_ref", "unmapped.latency_ms"} <= set(listed)


def test_security_relevant_coverage_reported():
    m = _mapping("okta_system_log")
    sec = m["security_relevant_fields"]
    assert set(sec) == {"src_ip", "user_id", "action", "status"}
    assert all(v["mapped"] for v in sec.values())


def test_non_schema_field_in_plan_is_schema_violation():
    entry, disc, events = source_bundle("cloudflare_waf")
    parser = parser_gen.gen_parser(entry, disc, events)
    parser[0]["plan"]["fields"]["rogue_field"] = {"from": ["Action"], "static": None, "type": "string"}
    with pytest.raises(parser_gen.SchemaViolation, match="rogue_field"):
        mapping_gen.gen_field_mapping(parser, events, SCHEMA)
