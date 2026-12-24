import dataclasses
import uuid

import pytest
import yaml

from agent import detection_gen, parser_gen
from agent.events import fixture_meta
from tests.conftest import FIXTURE_SOURCES, source_bundle


def _generate(name, disc_override=None):
    entry, disc, events = source_bundle(name)
    disc = disc_override(disc) if disc_override else disc
    parser = parser_gen.gen_parser(entry, disc, events)
    return entry, disc, events, parser


def _parsed(parser, events):
    plan = parser[0]["plan"]
    return [(parser_gen.run_parser(plan, e), fixture_meta(e)) for e in events]


# ------------------------------------------------- the two required properties

@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_every_generated_detection_fires_on_at_least_one_fixture(name):
    entry, disc, events, parser = _generate(name)
    rules = detection_gen.gen_detections(entry, disc, events, parser=parser)

    assert detection_gen.MIN_RULES <= len(rules) <= detection_gen.MAX_RULES
    parsed = _parsed(parser, events)
    for rule in rules:
        hits = [ev for ev, meta in parsed if not meta["safe"] and detection_gen.matches(rule["detection"], ev)]
        assert hits, f"{rule['rule_id']} never fires"


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_every_generated_detection_stays_silent_on_safe_subset(name):
    entry, disc, events, parser = _generate(name)
    rules = detection_gen.gen_detections(entry, disc, events, parser=parser)

    safe = [ev for ev, meta in _parsed(parser, events) if meta["safe"]]
    assert safe, f"{name} has no safe subset"
    for rule in rules:
        assert not [ev for ev in safe if detection_gen.matches(rule["detection"], ev)], rule["rule_id"]


@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_rules_fire_exactly_where_fixtures_expect(name):
    entry, disc, events, parser = _generate(name)
    for rule in detection_gen.gen_detections(entry, disc, events, parser=parser):
        t = rule["tests"]
        assert t["expected"] and t["positives"] == t["expected"]
        assert t["expected_missed"] == [] and t["unexpected_hits"] == []


# ------------------------------------------------------- rendered Sigma rules

@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_rendered_rules_are_valid_sigma_yaml(name):
    entry, disc, events, parser = _generate(name)
    for art in detection_gen.gen_detections(entry, disc, events, parser=parser):
        doc = yaml.safe_load(art["content"])
        assert art["path"] == f"detections/{art['rule_id']}.yml"
        assert {"title", "id", "status", "logsource", "detection", "level"} <= set(doc)
        assert doc["detection"] == art["detection"]
        assert doc["logsource"] == {"product": "gray", "service": name}
        assert uuid.UUID(doc["id"]).version == 5


def test_rule_ids_and_content_are_deterministic():
    entry, disc, events, parser = _generate("okta_system_log")
    a = detection_gen.gen_detections(entry, disc, events, parser=parser)
    b = detection_gen.gen_detections(entry, disc, events, parser=parser)
    assert [r["content"] for r in a] == [r["content"] for r in b]
    assert detection_gen.rule_uuid("okta_system_log", "x") != detection_gen.rule_uuid("aws_cloudtrail", "x")


# ------------------------------------------------------------ rejection paths

def _with_detections(extra):
    def override(disc):
        return dataclasses.replace(disc, recommended_starter_detections=list(disc.recommended_starter_detections) + extra)
    return override


def _cand(rule_id, detection):
    return {"id": rule_id, "title": rule_id, "description": "test", "level": "low", "detection": detection}


def test_rule_on_field_parser_does_not_produce_is_rejected():
    extra = [_cand("cf_k8s_confusion", {"selection": {"k8s_namespace": "payments"}, "condition": "selection"})]
    entry, disc, events, parser = _generate("cloudflare_waf", _with_detections(extra))
    accepted, rejected = detection_gen.evaluate_candidates(entry, disc, events, parser=parser)
    assert "cf_k8s_confusion" not in [a["id"] for a in accepted]
    assert "does not produce" in next(r for r in rejected if r["id"] == "cf_k8s_confusion")["reason"]


def test_rule_on_non_schema_field_is_rejected():
    extra = [_cand("bad_field", {"selection": {"Action": "block"}, "condition": "selection"})]
    entry, disc, events, parser = _generate("cloudflare_waf", _with_detections(extra))
    _, rejected = detection_gen.evaluate_candidates(entry, disc, events, parser=parser)
    assert "not in gray_schema" in next(r for r in rejected if r["id"] == "bad_field")["reason"]


def test_rule_that_never_fires_is_rejected():
    extra = [_cand("never", {"selection": {"action": "teleport"}, "condition": "selection"})]
    entry, disc, events, parser = _generate("cloudflare_waf", _with_detections(extra))
    _, rejected = detection_gen.evaluate_candidates(entry, disc, events, parser=parser)
    assert next(r for r in rejected if r["id"] == "never")["reason"] == "fires on no fixture event (untested)"


def test_rule_with_false_positive_on_safe_subset_is_rejected():
    extra = [_cand("noisy", {"selection": {"url_domain|endswith": ".gray.example"}, "condition": "selection"})]
    entry, disc, events, parser = _generate("cloudflare_waf", _with_detections(extra))
    accepted, rejected = detection_gen.evaluate_candidates(entry, disc, events, parser=parser)
    assert "noisy" not in [a["id"] for a in accepted]
    assert "false positive" in next(r for r in rejected if r["id"] == "noisy")["reason"]


def test_starter_set_is_capped_at_four():
    extra = [_cand(f"extra_{i}", {"selection": {"action": "block"}, "condition": "selection"}) for i in range(3)]
    entry, disc, events, parser = _generate("cloudflare_waf", _with_detections(extra))
    accepted, rejected = detection_gen.evaluate_candidates(entry, disc, events, parser=parser)
    assert [a["id"] for a in accepted] == ["cf_waf_sqli_blocked", "cf_admin_path_challenged",
                                           "cf_attack_logged_not_blocked", "extra_0"]
    assert {r["id"] for r in rejected if "limit" in r["reason"]} == {"extra_1", "extra_2"}


# ------------------------------------------------------------- Sigma matcher

EVENT = {"action": "GetSecretValue", "user_id": "system:serviceaccount:x", "http_status": 403, "url_path": "/Admin/login"}


@pytest.mark.parametrize("detection,expected", [
    ({"s": {"action": "getsecretvalue"}, "condition": "s"}, True),                  # case-insensitive
    ({"s": {"action": ["Nope", "GetSecretValue"]}, "condition": "s"}, True),        # list = OR
    ({"s": {"action": "Get*Value"}, "condition": "s"}, True),                       # wildcard
    ({"s": {"url_path|startswith": "/admin"}, "condition": "s"}, True),
    ({"s": {"url_path|endswith": "LOGIN"}, "condition": "s"}, True),
    ({"s": {"action|contains": "secret"}, "condition": "s"}, True),
    ({"s": {"action|re": "^Get[A-Z]"}, "condition": "s"}, True),
    ({"s": {"http_status": 403}, "condition": "s"}, True),                          # int vs int
    ({"s": {"http_status": "403"}, "condition": "s"}, True),                        # str vs int
    ({"s": {"k8s_name": None}, "condition": "s"}, True),                            # null = absent
    ({"s": {"action": "GetSecretValue", "http_status": 200}, "condition": "s"}, False),  # map = AND
    ({"s": [{"action": "x"}, {"http_status": 403}], "condition": "s"}, True),       # list of maps = OR
    ({"s": {"action|contains": "Secret"}, "f": {"user_id|startswith": "system:"}, "condition": "s and not f"}, False),
    ({"s": {"action": "x"}, "f": {"http_status": 403}, "condition": "s or f"}, True),
    ({"s": {"action": "x"}, "f": {"http_status": 403}, "condition": "not (s or f)"}, False),
    ({"sel_a": {"action": "x"}, "sel_b": {"http_status": 403}, "condition": "1 of sel_*"}, True),
    ({"sel_a": {"action": "x"}, "sel_b": {"http_status": 403}, "condition": "all of sel_*"}, False),
    ({"a": {"http_status": 403}, "b": {"url_path|contains": "admin"}, "condition": "all of them"}, True),
])
def test_matcher(detection, expected):
    assert detection_gen.matches(detection, EVENT) is expected


@pytest.mark.parametrize("detection", [
    {"s": {"action|base64offset": "x"}, "condition": "s"},
    {"s": {"action": "x"}, "condition": "s and ghost"},
    {"s": {"action": "x"}, "condition": "(s"},
    {"s": {"action": "x"}},
    {"s": "keyword search", "condition": "s"},
])
def test_matcher_rejects_unsupported_sigma(detection):
    with pytest.raises(detection_gen.SigmaError):
        detection_gen.matches(detection, EVENT)


def test_unsupported_sigma_in_knowledge_becomes_a_rejection_not_a_crash():
    extra = [_cand("fancy", {"s": {"action|base64offset": "x"}, "condition": "s"})]
    entry, disc, events, parser = _generate("cloudflare_waf", _with_detections(extra))
    _, rejected = detection_gen.evaluate_candidates(entry, disc, events, parser=parser)
    assert next(r for r in rejected if r["id"] == "fancy")["reason"].startswith("unsupported Sigma")
