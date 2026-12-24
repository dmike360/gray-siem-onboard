import copy
import dataclasses

import pytest

from agent import validate
from tests.conftest import FIXTURE_SOURCES, build_artefacts


def _failed_check(report, name):
    return next(c for c in report.checks if c.name == name and not c.passed)


# ------------------------------------------------------------- clean fixtures

@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_passes_clean_fixtures(name):
    artefacts, events = build_artefacts(name)
    report = validate.validate(artefacts, events)

    assert report.passed, report.failures
    assert report.failures == []
    assert report.required_coverage_pct == 100.0
    assert report.events_total == len(events) >= 5 and report.safe_events >= 2
    assert all(c.passed for c in report.checks)
    assert all(d["passed"] and d["positives"] and not d["safe_hits"] for d in report.detections)


# --------------------------------------------------- dropped required fields

def test_fails_when_required_field_dropped_from_an_event():
    artefacts, events = build_artefacts("cloudflare_waf")
    events = copy.deepcopy(events)
    del events[2]["Datetime"]
    report = validate.validate(artefacts, events)

    assert not report.passed
    assert "event 2: missing required field(s) ['timestamp']" in report.failures
    assert report.required_coverage_pct == 96.0  # 24 of 25
    assert report.events[2]["missing_required"] == ["timestamp"]


def test_fails_when_required_field_dropped_from_mapping():
    def no_timestamp(d):
        return dataclasses.replace(d, field_hints={k: v for k, v in d.field_hints.items() if k != "timestamp"})

    artefacts, events = build_artefacts("okta_system_log", no_timestamp)
    report = validate.validate(artefacts, events)

    assert not report.passed
    check = _failed_check(report, "required fields present in every event")
    assert check.detail.startswith("required-field coverage 80.0%")
    assert "field mapping incomplete: no source for required field(s) ['timestamp']" in report.failures
    assert all(e["missing_required"] == ["timestamp"] for e in report.events)


def test_unparseable_timestamp_counts_as_missing():
    artefacts, events = build_artefacts("aws_cloudtrail")
    events = copy.deepcopy(events)
    events[0]["eventTime"] = "last tuesday"
    report = validate.validate(artefacts, events)
    assert not report.passed and report.events[0]["missing_required"] == ["timestamp"]


# ------------------------------------------------------------- other failures

def test_fails_with_zero_fixture_events():
    artefacts, _ = build_artefacts("cloudflare_waf")
    report = validate.validate(artefacts, [])
    assert not report.passed
    assert "zero-test output is a build failure" in report.failures[0]


def test_parser_crash_is_a_failure_not_an_exception():
    artefacts, events = build_artefacts("cloudflare_waf")
    artefacts["parser"][0]["plan"]["status"] = {"kind": "rules", "rules": [{"when": {"field": "Action", "between": [1, 2]}, "status": "x"}], "default": "unknown"}
    report = validate.validate(artefacts, events)
    assert not report.passed
    assert any("parser error" in f for f in report.failures)


def test_fails_on_schema_type_violation():
    artefacts, events = build_artefacts("cloudflare_waf")
    artefacts["parser"][0]["plan"]["severity"]["map"]["block"] = "catastrophic"
    report = validate.validate(artefacts, events)
    assert not report.passed
    assert any("severity 'catastrophic' not in" in f for f in report.failures)


def test_detection_with_false_positive_fails():
    artefacts, events = build_artefacts("kubernetes_audit")
    artefacts["detections"][0]["detection"] = {"selection": {"host": "gray-prod-eks-1"}, "condition": "selection"}
    report = validate.validate(artefacts, events)
    assert not report.passed
    assert any("false positive on safe event(s)" in f for f in report.failures)


def test_detection_that_never_fires_fails():
    artefacts, events = build_artefacts("kubernetes_audit")
    artefacts["detections"][0]["detection"] = {"selection": {"action": "teleport"}, "condition": "selection"}
    report = validate.validate(artefacts, events)
    assert any("fires on no fixture event" in f for f in report.failures)


def test_too_few_detections_fails():
    artefacts, events = build_artefacts("aws_cloudtrail")
    artefacts["detections"] = artefacts["detections"][:1]
    report = validate.validate(artefacts, events)
    assert not report.passed
    assert "1 detection(s) generated; at least 2 required" in report.failures
    assert any("expects detection" in w for w in report.warnings)


# ------------------------------------------------------- unmapped listings

def test_unmapped_fields_and_severities_listed():
    artefacts, events = build_artefacts("gray_custom_service")
    report = validate.validate(artefacts, events)
    fields = {u["field"] for u in report.unmapped_fields}
    assert {"unmapped.amount_kobo", "unmapped.svc", "unmapped.latency_ms"} <= fields
    assert {s["value"] for s in report.unmapped_severities} == {"ERR", "notice"}
    assert report.vendor_field_coverage_pct < 100.0


def test_report_markdown_has_required_sections():
    artefacts, events = build_artefacts("gray_custom_service")
    md = validate.render_report(validate.validate(artefacts, events))
    assert "**Result: PASS**" in md
    assert "Required-field coverage | 100.0%" in md
    assert "## unmapped fields — review required" in md
    assert "`unmapped.amount_kobo` | 1/5" in md
    assert "## unmapped severity — default applied" in md
    assert "| `ERR` | 1 | medium |" in md
    assert "`generic_auth_failure`" in md


def test_failing_report_renders_failures():
    artefacts, events = build_artefacts("cloudflare_waf")
    events = copy.deepcopy(events)
    del events[0]["ClientRequestHost"]
    md = validate.render_report(validate.validate(artefacts, events))
    assert "**Result: FAIL**" in md and "## Failures" in md
    assert "event 0: missing required field(s) ['host']" in md


def test_report_is_deterministic():
    artefacts, events = build_artefacts("okta_system_log")
    a = validate.render_report(validate.validate(artefacts, events))
    b = validate.render_report(validate.validate(artefacts, events))
    assert a == b and a.endswith("\n") and not a.endswith("\n\n")


def test_ip_field_with_non_ip_value_is_a_warning_not_a_failure():
    artefacts, events = build_artefacts("aws_cloudtrail")
    events = copy.deepcopy(events)
    events[3]["sourceIPAddress"] = "cloudformation.amazonaws.com"
    report = validate.validate(artefacts, events)
    assert report.passed
    assert any("is not an IP address" in w for w in report.warnings)
