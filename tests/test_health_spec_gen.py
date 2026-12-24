import copy
import dataclasses

import pytest
import yaml

from agent import discover, health_spec_gen, load_config
from tests.conftest import FIXTURE_SOURCES, source_bundle

ENV = load_config("env_catalog")


def env_with(dialect):
    env = copy.deepcopy(ENV)
    env["siem"]["query_dialect"] = dialect
    return env


def _spec(name, env_catalog=None):
    entry, disc, events = source_bundle(name)
    return health_spec_gen.gen_health_spec(entry, events, disc, env_catalog=env_catalog or ENV), disc


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_spec_has_rate_window_and_query(name):
    spec, disc = _spec(name, env_with("spl"))
    assert spec["expected_events_per_min"] == disc.health_defaults["expected_events_per_min"] > 0
    assert spec["silence_window_min"] == disc.health_defaults["silence_window_min"] > 0
    assert spec["tunable"] is True
    assert spec["siem_index"] == ENV["sources"][name]["siem_index"]
    assert spec["siem_index"] in spec["query_snippet"] and name in spec["query_snippet"]
    assert set(health_spec_gen.DIALECTS) <= set(spec["query_snippets"])
    assert spec["query_snippet"] == spec["query_snippets"]["spl"]
    assert f"{spec['silence_window_min']} minutes" in spec["alerts"]["silence"]["condition"]


def test_wazuh_dialect_counts_alerts_by_source(name="okta_system_log"):
    spec, disc = _spec(name, env_with("wazuh"))
    wazuh_index = ENV["siem"]["wazuh"]["alerts_index"]
    assert spec["siem_index"] == wazuh_index
    assert spec["query_snippet"].startswith(f"GET {wazuh_index}/_count ")
    assert '"data.source":"okta_system_log"' in spec["query_snippet"]
    assert f'"gte":"now-{disc.health_defaults["silence_window_min"]}m"' in spec["query_snippet"]
    assert spec["query_snippets"]["wazuh_dql"].startswith('data.source:"okta_system_log"')


def test_env_catalog_override_wins_and_is_attributed():
    env = env_with("spl")
    env["sources"]["cloudflare_waf"]["health"] = {"silence_window_min": 25}
    spec, _ = _spec("cloudflare_waf", env)
    assert spec["silence_window_min"] == 25
    assert spec["value_origin"]["silence_window_min"] == "config/env_catalog.yaml#sources.cloudflare_waf.health"
    assert spec["value_origin"]["expected_events_per_min"] == "knowledge/cloudflare.yaml#health_defaults"
    assert "earliest=-25m" in spec["query_snippet"]


def test_query_dialect_selects_primary_snippet():
    env = copy.deepcopy(ENV)
    env["siem"]["query_dialect"] = "kql"
    spec, _ = _spec("okta_system_log", env)
    assert spec["query_snippet"].startswith("gray-identity-okta | where")


@pytest.mark.parametrize("bad_env", [
    {"siem": {"query_dialect": "sql9000"}},
    {"sources": {"cloudflare_waf": {"health": {"silence_window_min": 0}}}},
])
def test_invalid_values_rejected(bad_env):
    env = copy.deepcopy(ENV)
    for k, v in bad_env.items():
        if k == "sources":
            env["sources"]["cloudflare_waf"].update(v["cloudflare_waf"])
        else:
            env[k] = v
    with pytest.raises(health_spec_gen.HealthSpecError):
        _spec("cloudflare_waf", env)


def test_degraded_source_uses_generic_defaults_and_fallback_index():
    entry, _, events = source_bundle("gray_custom_service")
    entry = dataclasses.replace(entry, name="legacy_core_banking", family="core_banking_mainframe")
    disc = discover.discover(entry)
    spec = health_spec_gen.gen_health_spec(entry, events, disc, env_catalog=env_with("spl"))
    assert spec["expected_events_per_min"] == 30 and spec["silence_window_min"] == 15
    assert spec["siem_index"] == "gray-legacy-core-banking"
    assert spec["value_origin"]["silence_window_min"] == "knowledge/generic_jsonl.yaml#health_defaults"


def test_rendered_yaml_round_trips_and_is_deterministic():
    spec, _ = _spec("aws_cloudtrail")
    text = health_spec_gen.render_health_spec(spec)
    assert yaml.safe_load(text) == spec
    assert text == health_spec_gen.render_health_spec(_spec("aws_cloudtrail")[0])
