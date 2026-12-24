import json

import pytest

from agent import formats as fmt
from agent.events import load_events
from tests.conftest import REPO_ROOT

CEF_SYSLOG = ("<134>Nov  3 08:15:30 vault01 CEF:0|Cyber-Ark|Vault|14.0|7|Logon|5|act=Logon suser=jdoe "
              "shost=192.0.2.10 fname= cs2Label=Safe Name cs2=Linux Root msg=a\\=b ok")
LINES = {
    "json": '{"a": 1, "b": {"c": "x"}}',
    "cef": "CEF:0|Security|threatmanager|1.0|100|worm stopped|10|src=10.0.0.1 dst=192.0.2.2 spt=1232",
    "syslog_cef": CEF_SYSLOG,
    "leef": "LEEF:1.0|Microsoft|MSExchange|4.0 SP1|15345|src=192.0.2.1\tdst=192.0.2.9\tusrName=joe",
    "syslog_kv": "Nov  3 08:15:30 fw01 date=2026-11-03 devname=FGT1 logid=13 action=deny srcip=198.51.100.7",
    "syslog": "<165>1 2026-11-03T08:00:00.000Z fw01 sshd 123 ID47 - Failed password for root",
    "syslog_json": '<14>Nov  3 08:15:30 app01 svc: {"user": "bob", "action": "login"}',
    "kv": "user=bob action=login result=fail",
    "clf": '127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /a.gif HTTP/1.0" 200 2326',
    "windows_xml": "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID></System></Event>",
}


@pytest.mark.parametrize("expected,line", LINES.items())
def test_every_format_is_recognised(expected, line):
    assert fmt.classify_line(line) == expected


def test_cef_header_extensions_escapes_and_custom_labels():
    ev = fmt.decode(CEF_SYSLOG, "syslog_cef")
    assert ev["deviceVendor"] == "Cyber-Ark" and ev["deviceEventClassId"] == "7" and ev["severity"] == "5"
    assert ev["msg"] == "a=b ok"                          # \= unescaped, value with spaces kept
    assert ev["Safe Name"] == "Linux Root"                # cs2Label/cs2 translated by label
    assert "cs2" not in ev and "cs2Label" not in ev
    assert "fname" not in ev                              # empty values dropped
    assert ev["syslog"] == {"facility": "local0", "severity": "info", "timestamp": "2026-11-03T08:15:30Z",
                            "hostname": "vault01"}


def test_leef_1_and_2_delimiters():
    assert fmt.decode(LINES["leef"], "leef")["usrName"] == "joe"
    ev = fmt.decode("LEEF:2.0|Lancope|StealthWatch|1.0|41|^|src=10.0.1.8^dst=10.0.0.5^sev=5", "leef")
    assert ev["dst"] == "10.0.0.5" and ev["sev"] == "5"
    ev = fmt.decode("LEEF:2.0|V|P|1|9|x09|a=1\tb=2", "leef")
    assert ev == {"leefVersion": "2.0", "deviceVendor": "V", "deviceProduct": "P", "deviceVersion": "1",
                  "eventId": "9", "a": "1", "b": "2"}


def test_syslog_5424_structured_data_and_3164():
    ev = fmt.decode('<165>1 2026-11-03T08:00:00Z h app 1 ID [sd@1 k="v \\"q\\""] msg', "syslog")
    assert ev["syslog"]["sd@1"] == {"k": 'v "q"'} and ev["message"] == "msg"
    ev = fmt.decode("Nov  3 08:15:30 host sshd[42]: Accepted publickey", "syslog")
    assert ev["syslog"]["appname"] == "sshd" and ev["syslog"]["procid"] == 42


def test_kv_quotes_and_syslog_kv_keeps_header():
    assert fmt.decode('a=1 b="two words" c=', "kv") == {"a": "1", "b": "two words"}
    ev = fmt.decode(LINES["syslog_kv"], "syslog_kv")
    assert ev["devname"] == "FGT1" and ev["syslog"]["hostname"] == "fw01"


def test_detect_only_formats_cannot_be_decoded():
    with pytest.raises(fmt.DecodeError):
        fmt.decode(LINES["clf"], "clf")
    assert not fmt.detect_format([LINES["clf"]])["onboardable"]


def test_majority_format_and_confidence():
    d = fmt.detect_format([LINES["kv"], LINES["kv"], "garbage line"])
    assert d["format"] == "kv" and d["confidence"] == 0.67 and d["onboardable"]


def test_every_onboardable_format_has_a_vrl_decoder():
    assert set(fmt.VRL_DECODERS) == set(fmt.ONBOARDABLE)
    for name, vrl in fmt.VRL_DECODERS.items():
        assert ".message" in vrl, name
        assert name == "json" or "compact(" in vrl, name   # empty values dropped as in decode()


def test_raw_fixtures_are_decoded_on_load():
    events = load_events([REPO_ROOT / "fixtures" / "cyberark_vault_sample.jsonl"], "syslog_cef")
    assert all("_raw" not in e and e["deviceVendor"] == "Cyber-Ark" for e in events)
    assert all("_fixture" in e for e in events)
    raw = [json.loads(l) for l in (REPO_ROOT / "fixtures" / "cyberark_vault_sample.jsonl").read_text().splitlines()]
    assert all(set(r) == {"_raw", "_fixture"} for r in raw)
