"""Integration guide: step-by-step instructions to connect a source to the Wazuh SIEM.

The guide is a model of phases -> steps, each with an owner and the exact commands or
config to apply. It is built from three pieces of knowledge:

    the product     catalogue entry: vendor-side setup steps, gotchas, native Wazuh support
    the transport   playbook (knowledge/catalog/_transports.yaml): auth, network, collector, verify
    the integration what this run generated (Vector pipeline, Wazuh rules, logtest expectations,
                    detections, health spec), when there is one

It is used three ways:

- INTEGRATION_GUIDE.md in every generated integration (listed in PR_DESCRIPTION.md);
- `cli.py guide --product X` / `--file samples.log`, printed without writing anything;
- `cli.py setup --source X`, which walks the steps one at a time and records progress in
  the audit log.

The agent never executes a step. Commands are for the humans who own each system
(invariant 8: no network egress; invariant 1: no credentials).

Two paths:
  normalised  Vector + parser.vrl -> Gray-schema JSON -> Wazuh agent -> the generated rules
  native      Wazuh collects and decodes the product itself (agent eventchannel, remote syslog,
              a Wazuh module) and its built-in rules apply
A product whose recommended transport is native gets native as the recommended path. The
integration PR always contains the normalised path.
"""
from __future__ import annotations

import re
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from agent import TEMPLATES_DIR, catalog, load_config, wazuh_gen
from agent import formats as fmt

OWNERS = ("Security", "Source admin", "Network", "Platform", "SIEM admin", "SOC")


class GuideError(Exception):
    pass


def _step(steps: list, phase: str, text: str, commands: list[str] | None = None, kind: str = "task",
          **extra: Any) -> None:
    steps.append({"id": f"{phase}.{len(steps) + 1}", "text": text, "commands": list(commands or []),
                  "kind": kind, **extra})


def _phase(pid: str, title: str, owner: str, steps: list) -> dict:
    return {"id": pid, "title": title, "owner": owner, "steps": steps}


def _native_options(product: dict | None) -> list[dict]:
    if not product:
        return []
    out = []
    for tid in product["transports"]:
        pb = catalog.transport(tid)
        if pb and pb["kind"] == "native":
            out.append(pb)
    return out


def build(*, product: dict | None, transport_id: str | None = None, source=None, discovery=None,
          env_entry: dict | None = None, artefacts: dict | None = None, path: str | None = None,
          raw_format: str | None = None, extra_params: dict | None = None) -> dict[str, Any]:
    """Guide model. `product` may be None (unknown product: generic, format-driven steps)."""
    env = load_config("env_catalog")
    cfg = wazuh_gen.wazuh_config(env)
    name = source.name if source else (product["id"] if product else "new_source")
    env_entry = env_entry if env_entry is not None else ((env.get("sources") or {}).get(name) or {})
    natives = _native_options(product)
    recommended_tid = product["recommended_transport"] if product else (transport_id or "syslog_tls")
    recommended_path = "native" if (catalog.transport(recommended_tid) or {}).get("kind") == "native" else "normalised"
    path = path or ("normalised" if artefacts else recommended_path)
    if path not in ("native", "normalised"):
        raise GuideError("path must be native or normalised")
    if path == "native" and not natives:
        raise GuideError("this product has no native Wazuh collection; use the normalised path")

    if path == "native":
        tid = transport_id if (catalog.transport(transport_id or "") or {}).get("kind") == "native" else natives[0]["id"]
    else:
        tid = (discovery.transport if discovery else None) or transport_id
        if not tid or (catalog.transport(tid) or {}).get("kind") == "native":
            tid = next((t for t in (product or {}).get("transports", [])
                        if (catalog.transport(t) or {}).get("kind", "").startswith("vector_")), tid or "syslog_tls")
    pb = catalog.transport(tid) or {"id": tid, "title": tid, "kind": "unknown", "network": [], "collector": [],
                                    "verify": [], "gotchas": [], "auth": {}}

    if artefacts and artefacts.get("wazuh"):
        params = dict(artefacts["wazuh"]["params"])
    else:
        params = {**(pb.get("defaults") or {}), **((product or {}).get("defaults") or {})}
        params.update({k: v for k, v in (env_entry.get("transport_params") or {}).items() if v not in (None, "")})
        loc = env_entry.get("location") or ""
        if loc.startswith("/"):
            params.setdefault("location", loc.split(" ")[0])
        params.update(source=name, vector_dir=cfg["vector_config_dir"],
                      normalized_log=f"{cfg['normalized_log_dir'].rstrip('/')}/{name}.jsonl")
    params.update(extra_params or {})
    params["product"] = catalog.short_name(product) if product else params.get("product", name)
    unresolved: set[str] = set()
    f = lambda s: catalog.fill(s, params, unresolved)

    raw_format = raw_format or (discovery.raw_format if discovery else None) or (
        catalog.onboardable_format(product) if product else None) or "json"
    phases: list[dict] = []

    # 1. scope and decisions
    s: list = []
    if source is not None:
        _step(s, "1", f"Confirm the visibility this adds: coverage tags {', '.join(source.coverage_block)}. "
                      "Intake refuses sources whose tags are all owned by other sources.")
    if artefacts:
        _step(s, "1", "Confirm the samples are sanitised (no secrets, masked PII) and decide masking for any "
                      "unmapped.* fields listed in validation_report.md.")
    else:
        _step(s, "1", "Capture 5 or more sanitised sample events (no secrets, masked PII), including attacks and "
                      "routine activity. They become the fixture every parser and detection is tested against.")
    if natives and path == "normalised":
        _step(s, "1", f"Choose the collection path. Native Wazuh collection exists ({natives[0]['title']}): "
                      f"{product.get('wazuh_native') or 'built-in decoders'}. This guide follows the normalised "
                      "path (Gray schema + tested detections). Run one path, not both, or every event is ingested twice.",
              kind="decision")
    if product and product.get("curation", "draft") != "curated":
        _step(s, "1", f"The catalogue entry for {product['vendor']} {product['product']} is DRAFT knowledge. "
                      "The source admin confirms each step in phase 2 against the vendor documentation for the "
                      "deployed version, and notes differences in the PR.")
    if not product:
        _step(s, "1", f"The product is not in the catalogue. The steps below are generic for "
                      f"{fmt.DESCRIPTIONS.get(raw_format, raw_format)} over {pb['title']}; the source admin finds the "
                      "vendor's 'syslog forwarding' or 'SIEM integration' documentation and records the exact steps "
                      "in the PR so they can be added to the catalogue.")
    phases.append(_phase("1", "Agree scope and decisions", "Security", s))

    # 2. source side
    s = []
    for step in (product or {}).get("setup", []):
        _step(s, "2", f(step))
    if not product:
        _step(s, "2", f(f"Configure the product to send its security/audit events to {{collector}}:{{port}} using "
                        f"{pb['title']}, in {fmt.DESCRIPTIONS.get(raw_format, raw_format)} format if it offers a choice "
                        "(prefer a structured format: JSON, CEF, LEEF or key=value)."))
    for step in (pb.get("auth") or {}).get("human_steps", []):
        _step(s, "2", f(step))
    phases.append(_phase("2", f"Configure {params['product']}", "Source admin", s))

    # 3. network
    s = []
    for step in pb.get("network", []):
        _step(s, "3", f(step))
    if s:
        phases.append(_phase("3", "Open the network path", "Network", s))

    # 4/5. collector + Wazuh
    if path == "normalised":
        s = []
        for step in pb.get("collector", []):
            _step(s, "4", f(step))
        if artefacts and artefacts.get("wazuh"):
            vsrc = artefacts["wazuh"]["vector_source"]
            if vsrc["unresolved"]:
                _step(s, "4", f"Before deploying, fill {', '.join(vsrc['unresolved'])} in config/env_catalog.yaml "
                              f"sources.{name}.transport_params and regenerate, or wazuh/vector.toml will not start.")
            if not vsrc["settings"]:
                _step(s, "4", f"wazuh/vector.toml has a placeholder source block: write the Vector source for "
                              f"{pb['title']} and name it {name}_raw.")
        else:
            _step(s, "4", f"Generate the parser and Vector pipeline first: python cli.py interactive "
                          f"(or python cli.py onboard --source {name} once it is in the registry).")
        phases.append(_phase("4", "Deploy the collector (Vector)", "Platform", s))

        s = []
        _step(s, "5", "On the same host as Vector, add wazuh/ossec_localfile.xml inside <ossec_config> in "
                      "/var/ossec/etc/ossec.conf (or the agent group's agent.conf), then restart the agent.",
              ["sudo systemctl restart wazuh-agent"])
        rules = artefacts["wazuh"]["rules_path"] if artefacts and artefacts.get("wazuh") else f"wazuh/{name}_rules.xml"
        _step(s, "5", f"On the Wazuh manager, copy {rules} to /var/ossec/etc/rules/ and restart the manager (Wazuh 4.3+).",
              [f"sudo cp {rules} /var/ossec/etc/rules/{name}_rules.xml",
               "sudo /var/ossec/bin/wazuh-analysisd -t     # config test before restart",
               "sudo systemctl restart wazuh-manager"])
        phases.append(_phase("5", "Install on Wazuh", "SIEM admin", s))
    else:
        s = []
        native = catalog.transport(tid)
        snippet = f(native.get("wazuh_snippet", "")).rstrip("\n")
        for step in native.get("collector", []):
            _step(s, "4", f(step), [snippet] if snippet and not s else [])
        phases.append(_phase("4", f"Configure Wazuh native collection ({native['title']})", "SIEM admin", s))

    # 6. verify
    s = []
    verify = [f(c) for c in pb.get("verify", [])]
    if verify:
        _step(s, "6", "Confirm events flow end to end.", verify)
    if path == "normalised":
        expectations = (artefacts or {}).get("wazuh", {}) and artefacts["wazuh"]["expectations"]
        if expectations:
            _step(s, "6", "On the manager run wazuh-logtest and paste each line of wazuh/logtest_events.jsonl. "
                          "Each line must fire the rule ids in wazuh/README.md.",
                  ["sudo /var/ossec/bin/wazuh-logtest"], kind="logtest",
                  expectations=[{"index": e["index"], "rule_ids": e["rule_ids"], "action": e["action"]}
                                for e in expectations])
        _step(s, "6", f"Search {cfg['alerts_index']} for data.source:{name} and confirm events arrive with "
                      "Gray fields (action, status, user_id, src_ip).")
    else:
        _step(s, "6", f"Generate a known event on {params['product']} (e.g. a failed admin login) and find it in "
                      f"{cfg['alerts_index']}; check the decoder name and rule id in the alert.")
    phases.append(_phase("6", "Verify", "Platform", s))

    # 7. go live
    s = []
    if artefacts:
        dets = [d["rule_id"] for d in artefacts.get("detections", [])]
        if dets:
            _step(s, "7", f"Enable the detections ({', '.join(dets)}) after reviewing thresholds and false positives.")
        _step(s, "7", "Create the silence monitor from health_spec.yaml query_snippets.wazuh (OpenSearch Alerting, "
                      "trigger on count 0 over the silence window).")
        _step(s, "7", "Hand runbook.md to the SOC.")
    elif path == "native":
        _step(s, "7", "Review which built-in Wazuh rules fire for this product and tune levels in a local rules file.")
        _step(s, "7", "To get Gray-normalised events and tested starter detections as well, onboard it with "
                      "python cli.py interactive (normalised path).")
    _step(s, "7", "After one week of real traffic, review volume against the health spec, unmapped severities "
                  "and detection noise, and update the knowledge/catalogue entry with what you learned.")
    phases.append(_phase("7", "Go live", "SOC", s))

    # Number phases and steps in order (native paths have no separate Wazuh install phase).
    for n, ph in enumerate(phases, 1):
        ph["id"] = str(n)
        for k, st in enumerate(ph["steps"], 1):
            st["id"] = f"{n}.{k}"

    gotchas = list(dict.fromkeys(list((product or {}).get("gotchas", [])) + list(pb.get("gotchas", []))))
    alternative = None
    if natives and path == "normalised":
        nat = natives[0]
        u2: set[str] = set()
        alternative = {"title": nat["title"], "text": product.get("wazuh_native") or "",
                       "snippet": catalog.fill(nat.get("wazuh_snippet", ""), params, u2).rstrip("\n")}
    return {
        "source": name,
        "product": product,
        "product_label": f"{product['vendor']} {product['product']}" if product else params["product"],
        "curation": (product or {}).get("curation", "draft") if product else "unknown",
        "path": path,
        "recommended_path": recommended_path,
        "transport": {"id": pb.get("id", tid), "title": pb["title"], "kind": pb["kind"]},
        "raw_format": raw_format,
        "format_description": fmt.DESCRIPTIONS.get(raw_format, raw_format),
        "phases": phases,
        "gotchas": [f(g) for g in gotchas],
        "unresolved": sorted(unresolved),
        "alternative": alternative,
        "with_artefacts": bool(artefacts),
    }


def steps(model: dict) -> list[dict]:
    """Flat step list with phase context (for the interactive walk-through)."""
    return [{**st, "phase": ph["id"], "phase_title": ph["title"], "owner": ph["owner"]}
            for ph in model["phases"] for st in ph["steps"]]


def _md(text: str) -> str:
    """Escape <placeholder>, which Markdown would otherwise treat as an HTML tag and hide."""
    return re.sub(r"<(?=[A-Za-z/])", r"\\<", text)


def render(model: dict) -> str:
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True, autoescape=False)
    env.filters["md"] = _md
    return env.get_template("guide/INTEGRATION_GUIDE.md.j2").render(g=model).rstrip("\n") + "\n"
