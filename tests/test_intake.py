import pytest

from agent import audit, intake
from tests.conftest import FIXTURE_SOURCES, make_source


def _only_refusal(audit_path):
    records = audit.read_all(audit_path)
    assert len(records) == 1
    rec = records[0]
    assert rec["stage"] == "intake" and rec["outcome"] == "refused" and rec["reason"]
    return rec


# ------------------------------------------------ the three refusal conditions

def test_refuses_unknown_source(audit_path):
    with pytest.raises(intake.UnknownSource) as exc:
        intake.load("not_a_real_source", audit_path=audit_path)
    assert "not in the sources registry" in exc.value.reason
    rec = _only_refusal(audit_path)
    assert rec["source"] == "not_a_real_source"
    assert rec["details"]["code"] == "unknown_source"


def test_refuses_duplicate_coverage(audit_path):
    with pytest.raises(intake.DuplicateCoverage) as exc:
        intake.load("marketing_dashboard", audit_path=audit_path)
    assert "edge_http_access (owned by cloudflare_waf)" in exc.value.reason
    rec = _only_refusal(audit_path)
    assert rec["details"]["code"] == "duplicate_coverage"
    assert rec["details"]["owners"] == {"edge_http_access": "cloudflare_waf"}


def test_refuses_no_fixture_no_auth(audit_path):
    with pytest.raises(intake.NoFixtureNoAuth) as exc:
        intake.load("paystack_webhooks", audit_path=audit_path)
    assert exc.value.reason == "no fixture and live pull not authorised"
    assert _only_refusal(audit_path)["details"]["code"] == "no_fixture_no_auth"


# ------------------------------------------------------------- acceptance path

@pytest.mark.parametrize("name", FIXTURE_SOURCES)
def test_accepts_every_fixture_source_without_auditing(name, audit_path):
    entry = intake.load(name, audit_path=audit_path)
    assert entry.name == name
    assert entry.fixture_only is True
    assert all(p.is_file() for p in entry.fixture_paths)
    assert audit.read_all(audit_path) == []  # orchestrator logs success, intake logs refusals


# ------------------------------------------------------------------ edge cases

def test_listed_fixture_missing_on_disk_is_no_fixture(write_registry, tmp_path, audit_path):
    reg = write_registry([make_source(fixtures=["fixtures/ghost.jsonl"])])
    with pytest.raises(intake.NoFixtureNoAuth) as exc:
        intake.load("test_source", registry_path=reg, repo_root=tmp_path, audit_path=audit_path)
    assert "not found on disk" in exc.value.reason


def test_live_pull_authorised_without_fixture_is_accepted(write_registry, tmp_path, audit_path):
    reg = write_registry([make_source(live_pull_authorised=True)])
    entry = intake.load("test_source", registry_path=reg, repo_root=tmp_path, audit_path=audit_path)
    assert entry.fixture_only is False


def test_partial_overlap_is_not_duplicate(write_registry, tmp_path, audit_path):
    (tmp_path / "f.jsonl").write_text("{}\n")
    reg = write_registry(
        [make_source(fixtures=["f.jsonl"], coverage_block=["edge_http_access", "brand_new_tag"])],
        coverage={"edge_http_access": {"owner": "cloudflare_waf"}},
    )
    assert intake.load("test_source", registry_path=reg, repo_root=tmp_path, audit_path=audit_path)


def test_own_coverage_tags_are_not_duplicate(write_registry, tmp_path, audit_path):
    (tmp_path / "f.jsonl").write_text("{}\n")
    reg = write_registry(
        [make_source(fixtures=["f.jsonl"], coverage_block=["test_tag"])],
        coverage={"test_tag": {"owner": "test_source"}},
    )
    assert intake.load("test_source", registry_path=reg, repo_root=tmp_path, audit_path=audit_path)


def test_empty_coverage_block_is_refused(write_registry, tmp_path, audit_path):
    (tmp_path / "f.jsonl").write_text("{}\n")
    reg = write_registry([make_source(fixtures=["f.jsonl"], coverage_block=[])])
    with pytest.raises(intake.DuplicateCoverage):
        intake.load("test_source", registry_path=reg, repo_root=tmp_path, audit_path=audit_path)


def test_coverage_checked_before_fixture(write_registry, tmp_path, audit_path):
    reg = write_registry(
        [make_source(coverage_block=["taken"])],
        coverage={"taken": {"owner": "someone_else"}},
    )
    with pytest.raises(intake.DuplicateCoverage):
        intake.load("test_source", registry_path=reg, repo_root=tmp_path, audit_path=audit_path)


def test_malformed_entry_is_registry_error_not_refusal(write_registry, tmp_path, audit_path):
    bad = make_source()
    del bad["auth_method"]
    reg = write_registry([bad])
    with pytest.raises(intake.RegistryError):
        intake.load("test_source", registry_path=reg, repo_root=tmp_path, audit_path=audit_path)
    assert audit.read_all(audit_path) == []


def test_registry_rejects_duplicate_names(write_registry):
    reg = write_registry([make_source(), make_source()])
    with pytest.raises(intake.RegistryError):
        intake.load_registry(reg)


def test_entry_has_no_credential_fields():
    fields = set(intake.SourceEntry.__dataclass_fields__)
    assert not {f for f in fields if any(w in f for w in ("token", "secret", "password", "key"))}
