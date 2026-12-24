"""Shared pytest fixtures for gray-siem-onboard.

Tests never write the real data/audit.jsonl: every test that can audit gets a
tmp audit path.
"""
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent

FIXTURE_SOURCES = ["cloudflare_waf", "aws_cloudtrail", "kubernetes_audit", "gray_custom_service", "okta_system_log",
                   "admin_portal", "cyberark_vault"]


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def audit_path(tmp_path) -> Path:
    return tmp_path / "audit.jsonl"


@pytest.fixture
def write_registry(tmp_path):
    """Write a custom registry to tmp and return its path (repo_root = tmp_path)."""

    def _write(sources, coverage=None) -> Path:
        path = tmp_path / "config" / "sources_registry.yaml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump({"version": 1, "coverage": coverage or {}, "sources": sources}), encoding="utf-8")
        return path

    return _write


def registry_entry(name):
    from agent import intake

    registry = intake.load_registry()
    return intake.parse_entry(next(s for s in registry["sources"] if s["name"] == name))


def source_bundle(name):
    """(SourceEntry, Discovery, raw fixture events) for a registry source."""
    from agent import discover
    from agent.events import load_events

    entry = registry_entry(name)
    disc = discover.discover(entry)
    return entry, disc, load_events(entry.fixture_paths, disc.raw_format)


def build_artefacts(name, disc_override=None, events=None):
    """Stage 3-4 artefact bundle for validate(); returns (artefacts, events)."""
    from agent import detection_gen, load_config, mapping_gen, parser_gen, severity_gen

    entry, disc, fixture_events = source_bundle(name)
    disc = disc_override(disc) if disc_override else disc
    events = fixture_events if events is None else events
    parser = parser_gen.gen_parser(entry, disc, events)
    _, rejected = detection_gen.evaluate_candidates(entry, disc, events, parser=parser)
    artefacts = {
        "wazuh": None,
        "source": entry,
        "discovery": disc,
        "parser": parser,
        "field_mapping": mapping_gen.gen_field_mapping(parser, events, load_config("gray_schema")),
        "severity_mapping": severity_gen.gen_severity_mapping(events, load_config("severity_mapping"), source=entry,
                                                              knowledge_family=disc.knowledge_family,
                                                              raw_format=disc.raw_format),
        "detections": detection_gen.gen_detections(entry, disc, events, parser=parser),
        "rejected_detections": rejected,
    }
    return artefacts, events


def make_source(**overrides) -> dict:
    base = {
        "name": "test_source",
        "family": "generic_jsonl",
        "transport": ["vector_file_tail"],
        "auth_method": "none_local_agent",
        "emits": ["app_log"],
        "fixtures": [],
        "coverage_block": ["test_tag"],
        "live_pull_authorised": False,
        "notes": "",
    }
    base.update(overrides)
    return base
