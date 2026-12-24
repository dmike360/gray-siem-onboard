import pytest

from agent import audit

KEYS = {"ts", "run_id", "stage", "source", "outcome", "reason", "details"}


def test_lines_are_appended_with_consistent_keys(audit_path):
    audit.log_event("intake", "cloudflare_waf", "ok", path=audit_path, run_id="r1")
    audit.log_event("intake", "nope", "refused", "not in registry", {"code": "unknown_source"}, path=audit_path)

    records = audit.read_all(audit_path)
    assert [r["outcome"] for r in records] == ["ok", "refused"]
    assert all(set(r) == KEYS for r in records)
    assert records[0]["run_id"] == "r1"
    assert records[1]["details"] == {"code": "unknown_source"}


def test_refusal_without_reason_is_rejected(audit_path):
    with pytest.raises(ValueError):
        audit.log_event("intake", "x", "refused", path=audit_path)
    assert not audit_path.exists()


def test_unknown_outcome_rejected(audit_path):
    with pytest.raises(ValueError):
        audit.log_event("intake", "x", "maybe", path=audit_path)


def test_read_all_missing_log_is_empty(audit_path):
    assert audit.read_all(audit_path) == []
