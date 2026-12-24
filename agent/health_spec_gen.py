"""Stage 7 - source-health spec.

How the SOC notices that a source has gone quiet. Values come from the
knowledge file's health_defaults (per family), overridable per source with an
optional `health:` block in config/env_catalog.yaml. The spec carries a rate
query in every supported dialect, with the env_catalog's `siem.query_dialect`
as the primary `query_snippet`.

The fixture events are NOT used to estimate rate: five hand-picked events say
nothing about production volume. They only confirm the source emits events.
"""
from __future__ import annotations

import json
from typing import Any

import yaml

from agent import load_config
from agent.discover import Discovery
from agent.intake import SourceEntry

DIALECTS = ("spl", "esql", "kql", "wazuh")
LOW_VOLUME_PCT = 10            # alert when rate falls below this % of expected
LOW_VOLUME_WINDOW_MIN = 60
FALLBACK_DEFAULTS = {"expected_events_per_min": 30, "silence_window_min": 30}


class HealthSpecError(Exception):
    pass


def _index_for(source: SourceEntry, env_catalog: dict[str, Any]) -> str:
    entry = (env_catalog.get("sources") or {}).get(source.name) or {}
    return entry.get("siem_index") or f"gray-{source.name.replace('_', '-')}"


def query_snippets(index: str, source_name: str, window_min: int,
                   wazuh_index: str = "wazuh-alerts-*") -> dict[str, str]:
    """Rate queries. `wazuh` is an indexer _count request (Dev Tools / OpenSearch Alerting
    monitor); `wazuh_dql` is the Discover filter. Wazuh alerts carry decoded JSON under data.*."""
    wazuh_body = json.dumps({"query": {"bool": {"filter": [
        {"term": {"data.source": source_name}},
        {"range": {"timestamp": {"gte": f"now-{window_min}m"}}},
    ]}}}, separators=(",", ":"))
    return {
        "wazuh": f"GET {wazuh_index}/_count {wazuh_body}",
        "wazuh_dql": f'data.source:"{source_name}"  (time range: last {window_min} minutes)',
        "spl": (f'index={index} source="{source_name}" earliest=-{window_min}m '
                f"| stats count AS events | eval events_per_min=round(events/{window_min},2)"),
        "esql": (f'FROM {index} | WHERE source == "{source_name}" AND @timestamp > NOW() - {window_min} minutes '
                 f"| STATS events = COUNT(*) | EVAL events_per_min = ROUND(events / {window_min}.0, 2)"),
        "kql": (f'{index} | where source == "{source_name}" and TimeGenerated > ago({window_min}m) '
                f"| summarize events = count() | extend events_per_min = round(todouble(events) / {window_min}, 2)"),
    }


def gen_health_spec(source: SourceEntry, sample_events: list[dict], discovery: Discovery, *,
                    env_catalog: dict | None = None) -> dict[str, Any]:
    env_catalog = env_catalog or load_config("env_catalog")
    entry = (env_catalog.get("sources") or {}).get(source.name) or {}
    dialect = ((env_catalog.get("siem") or {}).get("query_dialect")) or "spl"
    if dialect not in DIALECTS:
        raise HealthSpecError(f"siem.query_dialect {dialect!r} not one of {DIALECTS}")

    defaults = discovery.health_defaults or FALLBACK_DEFAULTS
    override = entry.get("health") or {}
    values = {}
    origins = {}
    for key in ("expected_events_per_min", "silence_window_min"):
        if key in override:
            values[key], origins[key] = override[key], f"config/env_catalog.yaml#sources.{source.name}.health"
        elif key in defaults:
            values[key], origins[key] = defaults[key], f"knowledge/{discovery.knowledge_family}.yaml#health_defaults"
        else:
            values[key], origins[key] = FALLBACK_DEFAULTS[key], "agent fallback default"
        if not isinstance(values[key], (int, float)) or isinstance(values[key], bool) or values[key] <= 0:
            raise HealthSpecError(f"{key} must be a positive number, got {values[key]!r}")

    wazuh_index = (((env_catalog.get("siem") or {}).get("wazuh")) or {}).get("alerts_index", "wazuh-alerts-*")
    index = wazuh_index if dialect == "wazuh" else _index_for(source, env_catalog)
    window = int(values["silence_window_min"])
    rate = values["expected_events_per_min"]
    snippets = query_snippets(_index_for(source, env_catalog), source.name, window, wazuh_index)

    return {
        "source": source.name,
        "siem_index": index,
        "expected_events_per_min": rate,
        "silence_window_min": window,
        "tunable": True,
        "value_origin": origins,
        "alerts": {
            "silence": {
                "condition": f"0 events from source={source.name} in the last {window} minutes",
                "severity": "high",
            },
            "low_volume": {
                "condition": (f"fewer than {LOW_VOLUME_PCT}% of expected "
                              f"({round(rate * LOW_VOLUME_WINDOW_MIN * LOW_VOLUME_PCT / 100)} events) "
                              f"in {LOW_VOLUME_WINDOW_MIN} minutes"),
                "severity": "medium",
            },
        },
        "query_dialect": dialect,
        "query_snippet": snippets[dialect],
        "query_snippets": snippets,
        "fixture_events_seen": len(sample_events),
        "notes": [
            "Expected rate is a per-family default, not measured. Tune it after one week of production volume.",
            f"Silence window reflects {discovery.knowledge_family} delivery latency/batching; do not shorten below it.",
        ],
    }


def render_health_spec(spec: dict[str, Any]) -> str:
    header = (f"# Source-health spec for {spec['source']}. Generated by gray-siem-onboard.\n"
              "# Values are tunable; see value_origin for where each came from.\n")
    return header + yaml.safe_dump(spec, sort_keys=False, default_flow_style=False, width=1000)
