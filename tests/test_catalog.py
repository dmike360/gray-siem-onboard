import json

import pytest

from agent import catalog, discover, load_config
from agent import formats as fmt
from agent.discover import load_knowledge
from tests.conftest import REPO_ROOT, registry_entry

CAT = catalog.load()


def test_catalogue_is_broad_and_valid():
    products = CAT["products"]
    assert len(products) >= 80
    assert {p["category"] for p in products.values()} == set(CAT["categories"])
    for p in products.values():
        assert p["setup"] and p["transports"]
        assert p["recommended_transport"] in p["transports"]


def test_no_secrets_in_the_catalogue():
    text = "".join(p.read_text(encoding="utf-8") for p in (REPO_ROOT / "knowledge" / "catalog").glob("*.yaml"))
    for marker in ("AKIA", "BEGIN PRIVATE KEY", "password:", "secret:", "token:"):
        assert marker not in text


def test_curated_entries_point_at_existing_knowledge_files():
    for p in CAT["products"].values():
        if p.get("knowledge_family"):
            assert (REPO_ROOT / "knowledge" / f"{p['knowledge_family']}.yaml").is_file(), p["id"]
            assert p.get("curation") == "curated"


@pytest.mark.parametrize("query,expected", [
    ("cyberark", "cyberark_pam_self_hosted"), ("CyberArk", "cyberark_pam_self_hosted"),
    ("palo alto", "palo_alto_ngfw"), ("fortigate", "fortinet_fortigate"), ("okta", "okta"),
    ("entra id", "microsoft_entra_id"), ("sysmon", "windows_sysmon"), ("guardduty", "aws_guardduty"),
])
def test_search_by_name(query, expected):
    assert catalog.search(query)[0]["product"]["id"] == expected


def test_search_unknown_returns_nothing():
    assert catalog.search("definitely not a product") == []


IDENTIFY = {
    "cyberark_pam_self_hosted": ["<134>Nov  3 08:15:30 vault01 CEF:0|Cyber-Ark|Vault|14.0|7|Logon|5|act=Logon suser=j"],
    "fortinet_fortigate": ["Nov  3 08:15:30 fw01 date=2026-11-03 devname=FGT1 devid=FG1 logid=0000000013 type=traffic"],
    "cisco_asa": ["<166>Nov  3 08:15:30 asa1 %ASA-6-302013: Built inbound TCP connection 1 for outside"],
    "aws_cloudtrail": [json.dumps({"eventVersion": "1.08", "eventSource": "iam.amazonaws.com", "eventName": "CreateUser"})],
    "okta": [json.dumps({"eventType": "user.session.start", "actor": {}, "outcome": {}, "uuid": "x"})],
    "windows_security_events": ["<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
                                "<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID></System></Event>"],
    "suricata": [json.dumps({"timestamp": "t", "event_type": "alert", "flow_id": 1, "src_ip": "192.0.2.1"})],
    "linux_auditd": ['type=USER_LOGIN msg=audit(1700000000.123:42): pid=1 uid=0 res=failed'],
}


@pytest.mark.parametrize("expected,lines", IDENTIFY.items())
def test_auto_detect_from_raw_lines(expected, lines):
    result = catalog.identify(lines)
    assert result["candidates"][0]["product"]["id"] == expected, result["candidates"][:3]


def test_identify_unknown_lines_still_reports_the_format():
    result = catalog.identify(["user=bob action=frobnicate result=ok", "user=amy action=frobnicate result=ok"])
    assert result["format"]["format"] == "kv" and result["format"]["onboardable"]


def test_synthesised_knowledge_passes_discovery_validation():
    for pid, p in CAT["products"].items():
        if p.get("knowledge_family") or catalog.onboardable_format(p) is None:
            continue
        k = discover._validate(catalog.synthesize(pid), REPO_ROOT / pid)
        assert k["raw_format"] in fmt.ONBOARDABLE
        assert set(k["field_hints"]) <= set(load_config("gray_schema")["fields"]), pid


def test_detect_only_products_point_to_the_native_path():
    with pytest.raises(catalog.CatalogError, match="native Wazuh path"):
        catalog.synthesize("microsoft_iis")


def test_catalogue_product_as_registry_family():
    entry = registry_entry("cyberark_vault")
    disc = discover.discover(entry)
    assert disc.knowledge_source == "catalog" and not disc.degraded_discovery
    assert disc.raw_format == "syslog_cef" and disc.catalog_id == "cyberark_pam_self_hosted"
    assert disc.auth["name"] == "syslog_tls_server_cert" and disc.auth_documented
    assert load_knowledge("cyberark_pam_self_hosted", use_catalog=False) is None   # no curated file


def test_fill_placeholders_records_unresolved():
    missing = set()
    assert catalog.fill("{collector}:{port} {x y}", {"port": 6514}, missing) == "<collector>:6514 {x y}"
    assert missing == {"collector"}
