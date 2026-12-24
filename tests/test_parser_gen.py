import dataclasses

import pytest

from agent import discover, load_config, parser_gen
from agent.events import FIXTURE_TAG, flatten_leaves, strip_fixture_tag
from tests.conftest import FIXTURE_SOURCES, source_bundle

SCHEMA = load_config("gray_schema")
ALLOWED_TOP_LEVEL = set(SCHEMA["fields"]) | {"unmapped"}


@pytest.mark.parametrize("template", ["vector_vrl", "sigma"])
@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_produces_parser_artefact_per_template(name, template):
    entry, disc, events = source_bundle(name)
    arts = parser_gen.gen_parser(entry, disc, events, template)

    assert len(arts) >= 1
    art = arts[0]
    assert art["path"] == parser_gen.TEMPLATES[template]
    assert art["template_used"] == f"templates/parsers/{template}.j2"
    assert art["content"].strip()
    assert art["plan"]["template"] == template
    assert name in art["content"]


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_vrl_assigns_every_planned_field_and_passthrough(name):
    entry, disc, events = source_bundle(name)
    art = parser_gen.gen_parser(entry, disc, events, "vector_vrl")[0]
    vrl = art["content"]

    assert f'.source = "{name}"' in vrl
    for field in list(art["plan"]["fields"]) + ["message", "severity"]:
        assert f".{field} = " in vrl
    assert "\n.." not in vrl and " .." not in vrl
    assert f"del(raw.{FIXTURE_TAG})" in vrl
    assert ".unmapped = unmapped" in vrl


def test_sigma_pipeline_maps_gray_to_vendor_fields():
    entry, disc, events = source_bundle("cloudflare_waf")
    content = parser_gen.gen_parser(entry, disc, events, "sigma")[0]["content"]
    assert "type: field_name_mapping" in content
    assert '      src_ip:\n        - "ClientIP"' in content


def test_unknown_template_rejected():
    entry, disc, events = source_bundle("cloudflare_waf")
    with pytest.raises(ValueError, match="unknown parser template"):
        parser_gen.gen_parser(entry, disc, events, "splunk_props")


def test_output_is_deterministic():
    entry, disc, events = source_bundle("aws_cloudtrail")
    a = parser_gen.gen_parser(entry, disc, events)[0]["content"]
    b = parser_gen.gen_parser(entry, disc, events)[0]["content"]
    assert a == b


# ---------------------------------------------------------------- unmapped.*

def test_unknown_fields_pass_through_under_unmapped():
    entry, disc, events = source_bundle("gray_custom_service")
    plan = parser_gen.gen_parser(entry, disc, events)[0]["plan"]
    transfer = next(e for e in events if e.get("op") == "transfer")

    out = parser_gen.run_parser(plan, transfer)
    assert out["unmapped"]["amount_kobo"] == 250000
    assert out["unmapped"]["currency"] == "NGN"
    assert out["unmapped"]["beneficiary_ref"] == "BEN-REDACTED-01"
    # Mapped vendor fields are consumed, not duplicated.
    for consumed in ("uid", "op", "result", "ts", "lvl", "msg", "client_addr", "node", "trace_id"):
        assert consumed not in out["unmapped"]
    assert out["user_id"] == "u_1001" and out["action"] == "transfer" and out["status"] == "success"


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_parsed_events_contain_only_schema_fields_and_unmapped(name):
    entry, disc, events = source_bundle(name)
    plan = parser_gen.gen_parser(entry, disc, events)[0]["plan"]
    for e in events:
        out = parser_gen.run_parser(plan, e)
        assert set(out) <= ALLOWED_TOP_LEVEL
        assert FIXTURE_TAG not in out and FIXTURE_TAG not in out.get("unmapped", {})


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_no_vendor_field_is_silently_dropped(name):
    """Every non-null vendor leaf is either consumed by a mapped field or kept under unmapped."""
    entry, disc, events = source_bundle(name)
    plan = parser_gen.gen_parser(entry, disc, events)[0]["plan"]
    consumed = set(plan["consumed"])
    for e in events:
        out = parser_gen.run_parser(plan, e)
        kept = set(flatten_leaves(out.get("unmapped", {})))
        for path, value in flatten_leaves(strip_fixture_tag(e)).items():
            if value is None:
                continue
            assert path in consumed or path in kept, f"{name}: {path} dropped"


def test_static_host_from_env_catalog():
    entry, disc, events = source_bundle("kubernetes_audit")
    plan = parser_gen.gen_parser(entry, disc, events)[0]["plan"]
    assert {parser_gen.run_parser(plan, e)["host"] for e in events} == {"gray-prod-eks-1"}


def test_status_rules_cloudtrail_console_failure_without_error_code():
    entry, disc, events = source_bundle("aws_cloudtrail")
    plan = parser_gen.gen_parser(entry, disc, events)[0]["plan"]
    statuses = {e["eventID"][-1]: parser_gen.run_parser(plan, e)["status"] for e in events}
    assert statuses == {"1": "success", "2": "success", "3": "success", "4": "success", "5": "failure"}


# ------------------------------------------------------ timestamp handling

@pytest.mark.parametrize("value,expected", [
    ("2026-11-02T08:15:30Z", "2026-11-02T08:15:30.000Z"),
    ("2026-11-02T08:20:01.104233Z", "2026-11-02T08:20:01.104Z"),
    ("2026-11-02T09:15:30+01:00", "2026-11-02T08:15:30.000Z"),
    (1762071300, "2025-11-02T08:15:00.000Z"),
    (1762071300123, "2025-11-02T08:15:00.123Z"),
    ("1762071300123", "2025-11-02T08:15:00.123Z"),
    (1762071300123456, "2025-11-02T08:15:00.123Z"),
    (1762071300123456789, "2025-11-02T08:15:00.123Z"),
    ("not a time", None),
    (None, None),
    (True, None),
])
def test_timestamp_normalisation(value, expected):
    assert parser_gen.normalise_timestamp(value) == expected


def test_unparseable_timestamp_leaves_field_absent():
    entry, disc, events = source_bundle("cloudflare_waf")
    plan = parser_gen.gen_parser(entry, disc, events)[0]["plan"]
    bad = dict(events[0], Datetime="yesterday-ish")
    assert "timestamp" not in parser_gen.run_parser(plan, bad)


# ------------------------------------------------------ schema / degraded

def test_hint_outside_schema_is_schema_violation():
    entry, disc, events = source_bundle("cloudflare_waf")
    bad = dataclasses.replace(disc, field_hints={**disc.field_hints, "attacker_mood": ["Action"]})
    with pytest.raises(parser_gen.SchemaViolation, match="attacker_mood"):
        parser_gen.gen_parser(entry, bad, events)


def test_degraded_source_still_gets_a_parser():
    entry, _, events = source_bundle("gray_custom_service")
    entry = dataclasses.replace(entry, name="legacy_core_banking", family="core_banking_mainframe")
    disc = discover.discover(entry)
    assert disc.degraded_discovery
    art = parser_gen.gen_parser(entry, disc, events)[0]
    assert "DEGRADED" in art["content"]
    out = parser_gen.run_parser(art["plan"], events[0])
    assert out["source"] == "legacy_core_banking" and out["timestamp"]
