"""The source catalogue: what the agent knows about products it has no curated knowledge file for.

knowledge/catalog/ holds:

    _transports.yaml   how logs move (syslog TLS, file tail, Event Hub, Wazuh modules, ...)
    _formats.yaml      per wire format: generic field hints, status map, gotchas
    _categories.yaml   per product category: health defaults and generic starter detections
    <area>.yaml        products: vendor, aliases, fingerprints, transports, setup steps,
                       key fields, gotchas, optional starter detections

Three jobs:

- search(query)       find products by name, vendor or alias ("cyberark", "palo alto")
- identify(lines)     auto-detect the product from raw sample lines: wire format first
                      (agent.formats), then each product's fingerprints scored on the decoded events
- synthesize(id)      build a knowledge dict for a product, in the same shape as a curated
                      knowledge/<family>.yaml, so discovery and every later stage work unchanged.
                      A registry source whose `family` is a catalogue id uses it.

The catalogue is local, curated data. Nothing here makes a network call (invariant 8),
and no entry holds a credential (invariant 1).
"""
from __future__ import annotations

import copy
import functools
import re
from pathlib import Path
from typing import Any

import yaml

from agent import KNOWLEDGE_DIR, load_config
from agent import formats as fmt

CATALOG_DIR = KNOWLEDGE_DIR / "catalog"
ENTRY_KEYS = ("id", "vendor", "product", "category", "aliases", "formats", "fingerprints", "transports",
              "recommended_transport", "setup", "key_fields", "gotchas")
FINGERPRINT_KEYS = {"format", "vendor", "product", "keys", "any_keys", "match", "raw", "appname", "weight"}
PLACEHOLDER_RE = re.compile(r"\{([a-z_]+)\}")


class CatalogError(Exception):
    """The catalogue is malformed, or a product cannot be used the way it was asked."""


# ------------------------------------------------------------------ loading

def _read(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _validate_entry(e: dict, where: str, transports: dict, categories: dict, schema_fields: set) -> None:
    missing = [k for k in ENTRY_KEYS if k not in e]
    if missing:
        raise CatalogError(f"{where}: product {e.get('id', '<no id>')!r} missing {missing}")
    if not re.match(r"^[a-z0-9][a-z0-9_]*$", e["id"]):
        raise CatalogError(f"{where}: product id {e['id']!r} must be lowercase letters, digits and _")
    if e["category"] not in categories:
        raise CatalogError(f"{where}: {e['id']}: unknown category {e['category']!r}")
    for t in e["transports"]:
        if t not in transports:
            raise CatalogError(f"{where}: {e['id']}: unknown transport {t!r}")
    if e["recommended_transport"] not in e["transports"]:
        raise CatalogError(f"{where}: {e['id']}: recommended_transport must be one of its transports")
    known_formats = set(fmt.ONBOARDABLE) | set(fmt.DETECT_ONLY)
    bad = [f for f in e["formats"] if f not in known_formats]
    if bad:
        raise CatalogError(f"{where}: {e['id']}: unknown formats {bad}")
    if e.get("raw_format") and e["raw_format"] not in fmt.ONBOARDABLE:
        raise CatalogError(f"{where}: {e['id']}: raw_format must be onboardable")
    bad = sorted(set(e["key_fields"] or {}) - schema_fields)
    if bad:
        raise CatalogError(f"{where}: {e['id']}: key_fields not in gray_schema: {bad}")
    for fp in e["fingerprints"]:
        extra = set(fp) - FINGERPRINT_KEYS
        if extra:
            raise CatalogError(f"{where}: {e['id']}: unknown fingerprint keys {sorted(extra)}")
    for key in ("setup", "gotchas", "aliases"):
        if not all(isinstance(s, str) for s in e[key]):
            raise CatalogError(f"{where}: {e['id']}: every {key} item must be a string (quote items containing ': ')")
    if not e["setup"]:
        raise CatalogError(f"{where}: {e['id']}: setup steps are required")


@functools.lru_cache(maxsize=4)
def _load(catalog_dir: str) -> dict[str, Any]:
    root = Path(catalog_dir)
    transports = _read(root / "_transports.yaml")["transports"]
    formats_doc = _read(root / "_formats.yaml")["formats"]
    categories = _read(root / "_categories.yaml")["categories"]
    for name, spec in formats_doc.items():
        if "inherit" in spec:
            formats_doc[name] = {**formats_doc[spec["inherit"]], **{k: v for k, v in spec.items() if k != "inherit"}}
    schema_fields = set(load_config("gray_schema")["fields"])
    for tid, t in transports.items():
        for key in ("network", "collector", "verify", "gotchas"):
            if not all(isinstance(s, str) for s in t.get(key) or []):
                raise CatalogError(f"_transports.yaml: {tid}.{key}: every item must be a string (quote ': ')")
        if not all(isinstance(s, str) for s in (t.get("auth") or {}).get("human_steps") or []):
            raise CatalogError(f"_transports.yaml: {tid}.auth.human_steps: every item must be a string")
    for name, spec in formats_doc.items():
        if not all(isinstance(s, str) for s in spec.get("gotchas") or []):
            raise CatalogError(f"_formats.yaml: {name}.gotchas: every item must be a string (quote ': ')")
    aliases = {a: tid for tid, t in transports.items() for a in t.get("aliases", [])}
    products: dict[str, dict] = {}
    for path in sorted(root.glob("*.yaml")):
        if path.name.startswith("_"):
            continue
        for e in _read(path).get("products") or []:
            _validate_entry(e, path.name, transports, categories, schema_fields)
            if e["id"] in products:
                raise CatalogError(f"{path.name}: duplicate product id {e['id']!r}")
            products[e["id"]] = {**e, "_file": f"knowledge/catalog/{path.name}"}
    return {"transports": transports, "transport_aliases": aliases, "formats": formats_doc,
            "categories": categories, "products": products}


def load(catalog_dir: Path | None = None) -> dict[str, Any]:
    return _load(str(catalog_dir or CATALOG_DIR))


def products(catalog_dir: Path | None = None) -> dict[str, dict]:
    return load(catalog_dir)["products"]


def get(product_id: str, catalog_dir: Path | None = None) -> dict | None:
    return products(catalog_dir).get(product_id)


def transport(name: str, catalog_dir: Path | None = None) -> dict | None:
    cat = load(catalog_dir)
    tid = cat["transport_aliases"].get(name, name)
    t = cat["transports"].get(tid)
    return {**t, "id": tid} if t else None


def for_knowledge_family(family: str) -> list[dict]:
    return [p for p in products().values() if p.get("knowledge_family") == family]


# ------------------------------------------------------------------- search

def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower()))


def search(query: str, limit: int = 8) -> list[dict[str, Any]]:
    """Products ranked by name match: exact id/alias, then token overlap."""
    q = query.strip().lower()
    qt = _tokens(q)
    if not qt:
        return []
    scored = []
    for p in products().values():
        names = [p["id"].replace("_", " "), p["vendor"].lower(), p["product"].lower(), *[a.lower() for a in p["aliases"]]]
        if q in (p["id"], p["id"].replace("_", " "), *[a.lower() for a in p["aliases"]]):
            score = 1.0
        elif q in (p["vendor"].lower(), p["product"].lower()):
            score = 0.85
        else:
            hay = set().union(*(_tokens(n) for n in names))
            overlap = len(qt & hay) / len(qt)
            prefix = any(n.startswith(q) for n in names) and len(q) >= 3
            score = max(overlap * 0.9, 0.7 if prefix else 0.0)
        if score >= 0.5:
            scored.append({"product": p, "score": round(score, 2)})
    scored.sort(key=lambda s: (-s["score"], s["product"]["id"]))
    return scored[:limit]


# ----------------------------------------------------------------- identify

def _get(event: dict, path: str) -> Any:
    from agent.events import get_path

    if path in event:            # literal dotted keys (e.g. Zeek's id.orig_h)
        return event[path]
    return get_path(event, path)


def _fp_matches(fp: dict, line: str, line_fmt: str, event: dict | None) -> bool:
    if fp.get("format") and line_fmt not in fp["format"]:
        return False
    if fp.get("raw") and not re.search(fp["raw"], line):
        return False
    needs_event = any(k in fp for k in ("vendor", "product", "keys", "any_keys", "match", "appname"))
    if needs_event and event is None:
        return False
    if event is None:
        return True
    for key, field in (("vendor", "deviceVendor"), ("product", "deviceProduct")):
        if fp.get(key) and not re.search(fp[key], str(event.get(field, "")), re.I):
            return False
    if fp.get("appname") and not re.search(fp["appname"], str(_get(event, "syslog.appname") or "")):
        return False
    if fp.get("keys") and not all(_get(event, k) is not None for k in fp["keys"]):
        return False
    if fp.get("any_keys") and not any(_get(event, k) is not None for k in fp["any_keys"]):
        return False
    for path, pattern in (fp.get("match") or {}).items():
        if not re.search(pattern, str(_get(event, path) or "")):
            return False
    return True


def _specificity(fp: dict) -> float:
    """Format-only fingerprints are weak; vendor/product, raw signatures and key sets are strong."""
    if fp.get("vendor") or fp.get("raw"):
        return 1.0
    if fp.get("keys") or fp.get("match") or fp.get("appname"):
        return 0.9
    return 0.4


def identify(lines: list[str], limit: int = 5) -> dict[str, Any]:
    """Auto-detect format and product from raw sample lines. Pure; no I/O beyond the catalogue."""
    lines = [l.rstrip("\r\n") for l in lines if l.strip()]
    detected = fmt.detect_format(lines)
    decoded: list[dict | None] = []
    for line, lf in zip(lines, detected["per_line"]):
        try:
            decoded.append(fmt.decode(line, lf) if lf in fmt.ONBOARDABLE else None)
        except (ValueError, fmt.DecodeError):
            decoded.append(None)
    candidates = []
    for p in products().values():
        best, evidence = 0.0, None
        for fp in p["fingerprints"]:
            hits = sum(1 for line, lf, ev in zip(lines, detected["per_line"], decoded) if _fp_matches(fp, line, lf, ev))
            if not hits:
                continue
            score = hits / len(lines) * fp.get("weight", 1.0) * _specificity(fp)
            if score > best:
                best, evidence = score, {"fingerprint": fp, "lines_matched": hits, "lines": len(lines)}
        if best > 0:
            candidates.append({"product": p, "score": round(best, 2), "evidence": evidence,
                               "confidence": "high" if best >= 0.75 else "medium" if best >= 0.4 else "low"})
    candidates.sort(key=lambda c: (-c["score"], c["product"]["id"]))
    return {"format": detected, "candidates": candidates[:limit], "decoded": decoded}


# --------------------------------------------------------------- synthesize

def _merge_hints(*sources: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for src in sources:
        for field, paths in (src or {}).items():
            cur = out.setdefault(field, [])
            cur.extend(p for p in paths if p not in cur)
    return out


def short_name(p: dict) -> str:
    """'CyberArk Privileged Access Manager Self-Hosted' rather than the full product title."""
    return f"{p['vendor']} {p['product'].split(' (')[0].split(' / ')[0]}".strip()


def onboardable_format(p: dict) -> str | None:
    if p.get("raw_format"):
        return p["raw_format"]
    return next((f for f in p["formats"] if f in fmt.ONBOARDABLE), None)


def fill(text: str, params: dict[str, Any], unresolved: set[str] | None = None) -> str:
    """Replace {name} placeholders; unknown ones become <name> and are recorded."""
    def sub(m):
        v = params.get(m.group(1))
        if v in (None, ""):
            if unresolved is not None:
                unresolved.add(m.group(1))
            return f"<{m.group(1)}>"
        return str(v)
    return PLACEHOLDER_RE.sub(sub, text)


def synthesize(product_id: str, catalog_dir: Path | None = None) -> dict[str, Any]:
    """Knowledge dict for a catalogue product, shaped like knowledge/<family>.yaml."""
    cat = load(catalog_dir)
    p = cat["products"].get(product_id)
    if p is None:
        raise CatalogError(f"{product_id!r} is not in the catalogue")
    raw_format = onboardable_format(p)
    if raw_format is None:
        raise CatalogError(
            f"{product_id}: its formats ({', '.join(p['formats'])}) cannot be parsed by the normalised pipeline; "
            f"use the native Wazuh path ({p['recommended_transport']}) from the integration guide")
    fdefaults = cat["formats"].get(raw_format, {})
    category = cat["categories"][p["category"]]
    params = {"product": short_name(p)}

    transport_options, auth_methods, seen_auth = [], [], set()
    for tid in p["transports"]:
        t = cat["transports"][tid]
        transport_options.append({"name": tid, "description": t["title"], "kind": t["kind"],
                                  "preferred": tid == p["recommended_transport"]})
        auth = t.get("auth") or {}
        if auth.get("name") and auth["name"] not in seen_auth:
            seen_auth.add(auth["name"])
            auth_methods.append({
                "name": auth["name"], "description": auth.get("description", ""),
                "durable_credential_in_siem": False,
                "human_steps": [fill(s, params) for s in p["setup"]] + [fill(s, params) for s in auth.get("human_steps", [])],
            })
    # The registry picks the auth method; keep the recommended transport's first.
    rec_auth = (cat["transports"][p["recommended_transport"]].get("auth") or {}).get("name")
    auth_methods.sort(key=lambda a: a["name"] != rec_auth)

    status = copy.deepcopy(fdefaults.get("status") or {})
    own = p.get("status") or {}
    if own.get("rules"):
        status = {"rules": own["rules"], "default": own.get("default", "unknown")}
    elif own:
        status = {**status, **own}
        if own.get("vendor_field_candidates"):
            status["vendor_field_candidates"] = list(dict.fromkeys(
                own["vendor_field_candidates"] + list((fdefaults.get("status") or {}).get("vendor_field_candidates") or [])))

    rec = cat["transports"][p["recommended_transport"]]
    gotchas = list(p["gotchas"]) + list(fdefaults.get("gotchas") or []) + list(rec.get("gotchas") or [])
    detections = copy.deepcopy(list(p.get("starter_detections") or []) + list(category["detections"]))
    return {
        "family": product_id,
        "catalog_id": product_id,
        "curation": p.get("curation", "draft"),
        "display_name": f"{p['vendor']} {p['product']}",
        "default_parser_template": "vector_vrl",
        "raw_format": raw_format,
        "transport_options": transport_options,
        "auth_methods": auth_methods,
        "expected_event_types": [str(x) for x in (p.get("event_types") or [p["product"]])],
        "sample_schema": {},
        "field_hints": _merge_hints(p.get("key_fields"), fdefaults.get("field_hints")),
        "status_rules": status,
        "message_template": None,
        "known_gotchas": [str(g) for g in dict.fromkeys(gotchas)],
        "recommended_starter_detections": detections,
        "health_defaults": {"expected_events_per_min": category["expected_events_per_min"],
                            "silence_window_min": category["silence_window_min"]},
    }
