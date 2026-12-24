import shutil

import pytest
import yaml

from agent import KNOWLEDGE_DIR, discover, intake

FAMILIES = ["cloudflare", "aws", "kubernetes", "generic_jsonl", "identity_okta_entra", "payment_providers"]

# One registry source per family (payment_providers' source is refused at intake,
# but discovery itself must still work for it).
SOURCE_FOR_FAMILY = {
    "cloudflare": "cloudflare_waf",
    "aws": "aws_cloudtrail",
    "kubernetes": "kubernetes_audit",
    "generic_jsonl": "gray_custom_service",
    "identity_okta_entra": "okta_system_log",
    "payment_providers": "paystack_webhooks",
}


def _entry(name):
    registry = intake.load_registry()
    return intake.parse_entry(next(s for s in registry["sources"] if s["name"] == name))


@pytest.mark.parametrize("family", FAMILIES)
def test_returns_expected_structure_for_each_knowledge_file(family):
    source = _entry(SOURCE_FOR_FAMILY[family])
    d = discover.discover(source, KNOWLEDGE_DIR)

    assert d.family == family and d.knowledge_family == family
    assert d.degraded_discovery is False
    assert d.transport in source.transport and d.transport_documented
    assert d.auth["name"] == source.auth_method and d.auth_documented
    assert d.auth["human_steps"]
    assert d.expected_event_types
    assert len(d.known_gotchas) >= 3
    assert len(d.recommended_starter_detections) >= 2
    for det in d.recommended_starter_detections:
        assert {"id", "title", "level", "detection"} <= set(det)
    assert d.field_hints
    assert d.health_defaults["expected_events_per_min"] > 0
    assert d.health_defaults["silence_window_min"] > 0
    assert d.to_dict()["source"] == source.name


def test_degrades_to_generic_jsonl_when_knowledge_missing():
    source = intake.parse_entry({
        "name": "legacy_core_banking", "family": "core_banking_mainframe",
        "transport": ["syslog_tls"], "auth_method": "mainframe_service_account",
        "emits": ["txn_log"], "fixtures": [], "coverage_block": ["core_banking"], "notes": "",
    })
    d = discover.discover(source, KNOWLEDGE_DIR)

    assert d.degraded_discovery is True
    assert d.family == "core_banking_mainframe"
    assert d.knowledge_family == "generic_jsonl"
    # Generic knowledge is used, but the source's own transport/auth are flagged undocumented.
    assert d.transport == "syslog_tls" and d.transport_documented is False
    assert d.auth["name"] == "mainframe_service_account" and d.auth_documented is False
    assert any("Document auth method" in s for s in d.auth["human_steps"])
    assert len(d.recommended_starter_detections) >= 2


def test_malformed_knowledge_raises_instead_of_degrading(tmp_path):
    shutil.copy(KNOWLEDGE_DIR / "generic_jsonl.yaml", tmp_path / "generic_jsonl.yaml")
    knowledge = yaml.safe_load((KNOWLEDGE_DIR / "cloudflare.yaml").read_text(encoding="utf-8"))
    knowledge["known_gotchas"] = knowledge["known_gotchas"][:2]
    (tmp_path / "cloudflare.yaml").write_text(yaml.safe_dump(knowledge), encoding="utf-8")

    with pytest.raises(discover.KnowledgeError, match="known_gotchas"):
        discover.discover(_entry("cloudflare_waf"), tmp_path)


def test_unquoted_colon_in_gotcha_is_rejected(tmp_path):
    shutil.copy(KNOWLEDGE_DIR / "generic_jsonl.yaml", tmp_path / "generic_jsonl.yaml")
    text = (KNOWLEDGE_DIR / "cloudflare.yaml").read_text(encoding="utf-8")
    text = text.replace("known_gotchas:\n", "known_gotchas:\n  - Watch out: this becomes a mapping\n", 1)
    (tmp_path / "cloudflare.yaml").write_text(text, encoding="utf-8")
    with pytest.raises(discover.KnowledgeError, match="must be a string"):
        discover.discover(_entry("cloudflare_waf"), tmp_path)


def test_missing_fallback_is_an_error(tmp_path):
    with pytest.raises(discover.KnowledgeError, match="fallback"):
        discover.discover(_entry("cloudflare_waf"), tmp_path)


def test_discovery_makes_no_network_calls(monkeypatch):
    import socket

    def boom(*a, **k):
        raise AssertionError("network call during discovery")

    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    for family in FAMILIES:
        discover.discover(_entry(SOURCE_FOR_FAMILY[family]), KNOWLEDGE_DIR)
