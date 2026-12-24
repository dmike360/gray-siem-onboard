"""Wazuh target: turn the tested Sigma starter rules into Wazuh artefacts.

Sigma stays the canonical, tested rule format. When config/env_catalog.yaml sets
`siem.platform: wazuh`, each integration also gets a wazuh/ directory:

    wazuh/<source>_rules.xml     base rule (every event) + one or more rules per detection
    wazuh/ossec_localfile.xml    <localfile> block: the Wazuh agent reads Gray-normalised JSON
    wazuh/vector.toml            Vector pipeline: raw log -> parser.vrl -> normalised JSON file
    wazuh/logtest_events.jsonl   normalised fixture events to paste into wazuh-logtest
    wazuh/README.md              install steps and the rule ids each logtest event must fire

Pipeline on the host:  app log -> Vector (parser.vrl) -> normalised JSONL -> Wazuh agent
(log_format json) -> manager. Wazuh's built-in JSON decoder extracts the Gray fields, so
rules match on Gray field names with <field name="..." type="pcre2">.

Translation: a Sigma `detection` is converted to disjunctive normal form. Each
conjunction becomes one Wazuh child rule (Wazuh <field> conditions are ANDed;
negation uses negate="yes"). Sigma's case-insensitive equality, wildcards and
contains/startswith/endswith map to anchored (?i) PCRE2 patterns.

Not expressible, so they become translation errors that fail validation rather
than being silently dropped:
- null ("field absent") values;
- two different conditions on the same field within one conjunction;
- more than MAX_TERMS conjunctions.

Verification: match_event() parses the rendered XML back and evaluates it the way
the Wazuh rule engine does for these constructs. Validation requires it to fire
on exactly the fixture events the Sigma rule fires on. A negated condition on a
field the event lacks is treated as NOT matching (conservative), so any Sigma
`not` that relies on an absent field shows up as a mismatch instead of passing
by assumption.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
import zlib
from typing import Any
from xml.sax.saxutils import escape

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from agent import TEMPLATES_DIR, load_config
from agent import catalog
from agent import formats as fmt
from agent.detection_gen import SigmaError, _tokenise
from agent.discover import Discovery
from agent.events import to_str
from agent.intake import SourceEntry
from agent.parser_gen import run_parser

MAX_TERMS = 10
PCRE_SPECIAL = set("\\^$.|?*+()[]{}")
DEFAULTS = {
    "alerts_index": "wazuh-alerts-*",
    "normalized_log_dir": "/var/log/gray/normalized",
    "vector_config_dir": "/etc/vector/gray",
    "base_rule_level": 3,
    "level_map": {"informational": 3, "low": 5, "medium": 8, "high": 12, "critical": 14},
    "rule_id_range": [100000, 119999],
    "rule_id_block": 100,
}


class WazuhError(Exception):
    """Wazuh configuration problem (e.g. rule id collision)."""


class TranslationError(Exception):
    """A Sigma detection cannot be expressed as Wazuh rules."""


# ------------------------------------------------------------------- config

def platform(env_catalog: dict | None = None) -> str:
    env_catalog = env_catalog or load_config("env_catalog")
    return ((env_catalog.get("siem") or {}).get("platform")) or "generic"


def wazuh_config(env_catalog: dict | None = None) -> dict[str, Any]:
    env_catalog = env_catalog or load_config("env_catalog")
    cfg = dict(DEFAULTS)
    cfg.update(((env_catalog.get("siem") or {}).get("wazuh")) or {})
    return cfg


def rule_id_base(source_name: str, env_catalog: dict | None = None) -> tuple[int, str]:
    """(base id, origin). Explicit ids must be unique and in range; else a stable derived block."""
    env_catalog = env_catalog or load_config("env_catalog")
    cfg = wazuh_config(env_catalog)
    lo, hi = cfg["rule_id_range"]
    block = int(cfg["rule_id_block"])
    explicit = {name: ((e or {}).get("wazuh") or {}).get("rule_id_base")
                for name, e in (env_catalog.get("sources") or {}).items()}
    explicit = {n: b for n, b in explicit.items() if b is not None}

    owners: dict[int, str] = {}
    for name, base in sorted(explicit.items()):
        if base // block in owners:
            raise WazuhError(f"Wazuh rule id block {base // block * block} used by both {owners[base // block]} and {name}")
        owners[base // block] = name
        if not lo <= base <= hi - block + 1:
            raise WazuhError(f"{name}: rule_id_base {base} outside custom range {lo}-{hi}")

    if source_name in explicit:
        return int(explicit[source_name]), f"config/env_catalog.yaml#sources.{source_name}.wazuh.rule_id_base"
    slots = (hi - lo + 1) // block
    slot = zlib.crc32(source_name.encode()) % slots
    base = lo + slot * block
    if slot in {b // block - lo // block for b in explicit.values()}:
        raise WazuhError(f"{source_name}: derived rule id block {base} collides with an explicit one; "
                         f"set sources.{source_name}.wazuh.rule_id_base")
    return base, "derived from source name (set sources.<name>.wazuh.rule_id_base to pin it)"


# -------------------------------------------------------------- translation

def _pcre_escape(text: str, wildcards: bool) -> str:
    out = []
    for ch in text:
        if wildcards and ch == "*":
            out.append(".*")
        elif wildcards and ch == "?":
            out.append(".")
        elif ch in PCRE_SPECIAL:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def field_regex(key: str, expected: Any) -> tuple[str, str]:
    """(field, pcre2 pattern) for one Sigma field condition. Mirrors detection_gen._value_matches."""
    field, *mods = key.split("|")
    values = expected if isinstance(expected, list) else [expected]
    if any(v is None for v in values):
        raise TranslationError(f"{field}: null (field absent) cannot be expressed as a Wazuh <field> condition")
    if "re" in mods:
        alts = [to_str(v) for v in values]
        return field, alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
    plain = not ({"contains", "startswith", "endswith"} & set(mods))
    alts = "|".join(_pcre_escape(to_str(v), wildcards=plain) for v in values)
    if "contains" in mods:
        return field, f"(?i)(?:{alts})"
    if "startswith" in mods:
        return field, f"(?i)^(?:{alts})"
    if "endswith" in mods:
        return field, f"(?i)(?:{alts})$"
    return field, f"(?i)^(?:{alts})$"


def _selection_terms(selection: Any) -> list[list[tuple]]:
    """A selection as DNF: list of conjunctions of positive literals (field, pattern, negate=False)."""
    blocks = selection if isinstance(selection, list) else [selection]
    terms = []
    for block in blocks:
        if not isinstance(block, dict):
            raise TranslationError("keyword (non-field) selections cannot be expressed in Wazuh")
        terms.append([(*field_regex(k, v), False) for k, v in block.items()])
    return terms


def _negate(lit: tuple) -> tuple:
    return (lit[0], lit[1], not lit[2])


def _and(a: list[list[tuple]], b: list[list[tuple]]) -> list[list[tuple]]:
    return [x + y for x in a for y in b]


def _not(dnf: list[list[tuple]]) -> list[list[tuple]]:
    # not(OR_i AND_j l_ij) = AND_i OR_j not l_ij
    result: list[list[tuple]] = [[]]
    for term in dnf:
        result = _and(result, [[_negate(l)] for l in term])
    return result


def to_dnf(detection: dict[str, Any]) -> list[list[tuple]]:
    """Sigma detection -> simplified DNF over (field, pattern, negate) literals."""
    if "condition" not in detection:
        raise TranslationError("detection has no condition")
    selections = {n: _selection_terms(s) for n, s in detection.items() if n != "condition"}
    conditions = detection["condition"] if isinstance(detection["condition"], list) else [detection["condition"]]

    def parse(condition: str) -> list[list[tuple]]:
        try:
            tokens = _tokenise(condition)
        except SigmaError as exc:
            raise TranslationError(str(exc)) from exc
        pos = 0

        def peek():
            return tokens[pos] if pos < len(tokens) else None

        def take():
            nonlocal pos
            pos += 1
            return tokens[pos - 1] if pos - 1 < len(tokens) else None

        def names(pattern):
            if pattern == "them":
                return list(selections)
            from fnmatch import fnmatchcase
            found = [n for n in selections if fnmatchcase(n, pattern)]
            if not found:
                raise TranslationError(f"pattern {pattern!r} matches no selection")
            return found

        def atom():
            tok = take()
            if tok == "(":
                val = expr()
                if take() != ")":
                    raise TranslationError("unbalanced parentheses")
                return val
            if tok == "not":
                return _not(atom())
            if tok in ("1", "all") and peek() == "of":
                take()
                parts = [selections[n] for n in names(take())]
                if tok == "1":
                    return [t for p in parts for t in p]
                acc: list[list[tuple]] = [[]]
                for p in parts:
                    acc = _and(acc, p)
                return acc
            if tok not in selections:
                raise TranslationError(f"unknown selection {tok!r}")
            return selections[tok]

        def conj():
            val = atom()
            while peek() == "and":
                take()
                val = _and(val, atom())
            return val

        def expr():
            val = conj()
            while peek() == "or":
                take()
                val = val + conj()
            return val

        out = expr()
        if peek() is not None:
            raise TranslationError(f"trailing tokens {tokens[pos:]}")
        return out

    terms = [t for c in conditions for t in parse(c)]
    simplified, seen = [], set()
    for term in terms:
        lits = sorted(set(term))
        if any(_negate(l) in lits for l in lits):
            continue  # x and not x: unsatisfiable
        fields = [l[0] for l in lits]
        if len(fields) != len(set(fields)):
            dup = sorted({f for f in fields if fields.count(f) > 1})
            raise TranslationError(f"several conditions on field(s) {dup} in one rule; Wazuh allows one <field> per name")
        key = tuple(lits)
        if key not in seen:
            seen.add(key)
            simplified.append(lits)
    if not simplified:
        raise TranslationError("condition can never match")
    if len(simplified) > MAX_TERMS:
        raise TranslationError(f"condition expands to {len(simplified)} Wazuh rules (limit {MAX_TERMS})")
    return simplified


def _mitre_ids(tags: list[str]) -> list[str]:
    return [t.split(".", 1)[1].upper() for t in tags or [] if re.match(r"^attack\.t\d{4}(\.\d{3})?$", t)]


def build_rules(source: SourceEntry, detections: list[dict], *, env_catalog: dict | None = None) -> dict[str, Any]:
    """Rule model for the template plus per-detection translation results."""
    cfg = wazuh_config(env_catalog)
    base, origin = rule_id_base(source.name, env_catalog)
    model = {
        "source": source.name,
        "base": {"id": base, "level": int(cfg["base_rule_level"]),
                 "pattern": f"^{_pcre_escape(source.name, wildcards=False)}$"},
        "rule_id_origin": origin,
        "rules": [],
        "rule_index": {},
        "errors": [],
    }
    next_id = base + 1
    for det in detections:
        try:
            terms = to_dnf(det["detection"])
        except TranslationError as exc:
            model["errors"].append({"rule_id": det["rule_id"], "reason": str(exc)})
            continue
        ids = []
        for i, term in enumerate(terms):
            if next_id >= base + int(cfg["rule_id_block"]):
                model["errors"].append({"rule_id": det["rule_id"], "reason": "rule id block exhausted"})
                break
            model["rules"].append({
                "id": next_id,
                "level": int(cfg["level_map"].get(det["level"], cfg["level_map"]["medium"])),
                "description": f"{source.name}: {det['title']}" + (f" ({i + 1}/{len(terms)})" if len(terms) > 1 else ""),
                "fields": [{"name": f, "pattern": p, "negate": n} for f, p, n in term],
                "mitre": _mitre_ids(det.get("tags") or []),
                "sigma_rule_id": det["rule_id"],
                "sigma_uuid": det["uuid"],
                "groups": ["gray_detection", det["rule_id"]],
            })
            ids.append(next_id)
            next_id += 1
        model["rule_index"][det["rule_id"]] = ids
    return model


# ------------------------------------------------------------- emulation

def parse_rules_xml(text: str) -> list[dict[str, Any]]:
    """Parse a rendered rules file into [{id, level, if_sid, decoded_as, fields}]."""
    root = ET.fromstring(text)
    rules = []
    for r in root.iter("rule"):
        rules.append({
            "id": int(r.get("id")),
            "level": int(r.get("level")),
            "if_sid": int(r.findtext("if_sid")) if r.findtext("if_sid") else None,
            "decoded_as": r.findtext("decoded_as"),
            "fields": [{"name": f.get("name"), "pattern": f.text or "", "type": f.get("type", "osregex"),
                        "negate": f.get("negate") == "yes"} for f in r.findall("field")],
        })
    return rules


def _field_ok(cond: dict[str, Any], event: dict[str, Any]) -> bool:
    if cond["type"] != "pcre2":
        raise WazuhError(f"emulator only supports pcre2 fields, got {cond['type']}")
    if cond["name"] not in event:
        return False  # conservative: absent field fails, negated or not
    hit = re.search(cond["pattern"], to_str(event[cond["name"]])) is not None
    return hit != cond["negate"]


def match_event(rules: list[dict[str, Any]], event: dict[str, Any]) -> list[int]:
    """Rule ids that fire for one normalised (Gray-shaped) event, parents before children."""
    fired: list[int] = []
    for r in rules:  # file order: base first, children after their parent
        if r["if_sid"] is not None and r["if_sid"] not in fired:
            continue
        if r["decoded_as"] not in (None, "json"):
            continue
        if all(_field_ok(c, event) for c in r["fields"]):
            fired.append(r["id"])
    return fired


# ------------------------------------------------------------- rendering

def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True, autoescape=False)
    env.filters["x"] = lambda v: escape(str(v), {'"': "&quot;"})
    env.filters["toml"] = lambda v: json.dumps(v)  # JSON strings are valid TOML basic strings
    return env


def _render(name: str, **ctx: Any) -> str:
    return _env().get_template(f"wazuh/{name}.j2").render(**ctx).rstrip("\n") + "\n"


def transport_params(source_name: str, discovery: Discovery, env_entry: dict, cfg: dict) -> dict[str, Any]:
    """Placeholder values for transport playbooks and setup steps: playbook defaults <
    catalogue entry defaults < env_catalog `transport_params`, plus derived paths."""
    pb = catalog.transport(discovery.transport) or {}
    product = catalog.get(discovery.catalog_id) if discovery.catalog_id else None
    location = env_entry.get("location") or ""
    params: dict[str, Any] = {**(pb.get("defaults") or {}), **((product or {}).get("defaults") or {})}
    if location.startswith("/") or re.match(r"^[A-Za-z]:\\", location):
        params["location"] = location.split(" ")[0]
    params.update({k: v for k, v in (env_entry.get("transport_params") or {}).items() if v not in (None, "")})
    params.update(source=source_name, vector_dir=cfg["vector_config_dir"],
                  normalized_log=f"{cfg['normalized_log_dir'].rstrip('/')}/{source_name}.jsonl",
                  product=(catalog.short_name(product) if product else discovery.display_name))
    return params


def vector_source(source_name: str, discovery: Discovery, params: dict) -> dict[str, Any]:
    """The Vector source block for the transport: {kind, settings: [(key, toml)], unresolved, title}."""
    pb = catalog.transport(discovery.transport)
    if not pb or not pb["kind"].startswith("vector_") or not pb.get("vector_source"):
        return {"kind": (pb or {}).get("kind", "unknown"), "settings": [], "unresolved": [],
                "title": (pb or {}).get("title", discovery.transport)}
    unresolved: set[str] = set()

    def render(v):
        if isinstance(v, str):
            return json.dumps(catalog.fill(v, params, unresolved))
        if isinstance(v, list):
            return "[" + ", ".join(render(x) for x in v) + "]"
        return json.dumps(v)
    settings = [(k, render(v)) for k, v in pb["vector_source"].items()]
    return {"kind": pb["kind"], "settings": settings, "unresolved": sorted(unresolved), "title": pb["title"]}


def gen_wazuh(source: SourceEntry, discovery: Discovery, sample_events: list[dict], *, parser: Any,
              detections: list[dict], env_catalog: dict | None = None) -> dict[str, Any]:
    """Return {files: {path: content}, model, errors, expectations}."""
    env_catalog = env_catalog or load_config("env_catalog")
    cfg = wazuh_config(env_catalog)
    plan = (parser[0] if isinstance(parser, list) else parser)
    plan = plan["plan"] if "plan" in plan else plan
    env_entry = (env_catalog.get("sources") or {}).get(source.name) or {}

    tags_by_rule = {c["id"]: c.get("tags") or [] for c in discovery.recommended_starter_detections}
    model = build_rules(source, [{**d, "tags": tags_by_rule.get(d["rule_id"], [])} for d in detections],
                        env_catalog=env_catalog)
    rules_path = f"wazuh/{source.name}_rules.xml"
    rules_xml = _render("rules.xml", m=model)

    normalised = [run_parser(plan, e) for e in sample_events]
    parsed_rules = parse_rules_xml(rules_xml)
    expectations = [{"index": i, "rule_ids": match_event(parsed_rules, ev),
                     "action": ev.get("action", "-")} for i, ev in enumerate(normalised)]

    log_path = f"{cfg['normalized_log_dir'].rstrip('/')}/{source.name}.jsonl"
    params = transport_params(source.name, discovery, env_entry, cfg)
    vsrc = vector_source(source.name, discovery, params)
    raw_path = params.get("location") if vsrc["kind"] == "vector_file" and "location" not in vsrc["unresolved"] else None
    decoder = fmt.VRL_DECODERS[discovery.raw_format]

    files = {
        rules_path: rules_xml,
        "wazuh/ossec_localfile.xml": _render("ossec_localfile.xml", source=source, log_path=log_path),
        "wazuh/vector.toml": _render("vector.toml", source=source, discovery=discovery, cfg=cfg,
                                     raw_path=raw_path, log_path=log_path, vsrc=vsrc, decoder=decoder,
                                     format_desc=fmt.DESCRIPTIONS.get(discovery.raw_format, discovery.raw_format)),
        "wazuh/logtest_events.jsonl": "".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n"
                                              for e in normalised),
    }
    files["wazuh/README.md"] = _render("README.md", source=source, cfg=cfg, model=model, rules_path=rules_path,
                                       log_path=log_path, expectations=expectations, raw_path=raw_path,
                                       discovery=discovery, vsrc=vsrc)
    return {"files": files, "model": model, "errors": model["errors"], "rules_path": rules_path,
            "log_path": log_path, "expectations": expectations, "params": params, "vector_source": vsrc}
