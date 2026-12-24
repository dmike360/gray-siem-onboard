"""Interactive onboarding wizard: `python cli.py interactive`.

A conversation that builds a source definition step by step and shows the
consequences live:

    1. the solution    name; the product (typed, or auto-detected from pasted lines against the
                       source catalogue); transport, log location, owner, coverage
    2. sample events   pasted lines (JSON, CEF, LEEF, syslog, key=value: whatever the product
                       emits); anything that looks like a secret must be masked
    3. field mapping   proposed from the knowledge hints; you fill gaps (vendor field or fixed value)
    4. tagging         each line: attack or routine. Shows which starter detections fire;
                       offers to create a rule for any attack nothing catches
    5. preview         full validation (and Wazuh rule check) in memory, looping back on failure
    6. onboard         generates output/integrations/<source>/ plus proposal/

Invariants hold: the wizard never writes to config/, fixtures/ or knowledge/. Everything
it would change is layered in memory (agent.overlay) for the preview and the run, and is
emitted as proposal/ files inside the integration directory for a human to apply in the
PR. It asks for no credentials and makes no network calls.

The wizard talks through an IO object (say/ask), so tests drive it with scripted answers.
"""
from __future__ import annotations

import copy
import json
import re
from typing import Any, Protocol

import yaml

from agent import KNOWLEDGE_DIR, catalog, load_config, orchestrator, overlay, wazuh_gen
from agent import formats as fmt
from agent.detection_gen import matches
from agent.discover import discover, load_knowledge
from agent.events import coalesce, flatten_leaves, get_path, to_str
from agent.intake import SOURCE_NAME_RE, IntakeRefusal, parse_entry
from agent.parser_gen import build_plan, run_parser
from agent.severity_gen import resolve_block

MIN_SAMPLES = 5
LEVELS = ("low", "medium", "high", "critical")
SEVERITY_LEVELS = ("informational",) + LEVELS
SECRET_KEY_RE = re.compile(r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|apikey|authorization|cookie|session[_-]?id|private[_-]?key)")
SECRET_VALUE_RE = re.compile(r"(?i)(^bearer\s+\S+|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
REDACTED = "REDACTED"
ASK_FIELDS = ("timestamp", "host")                       # required and not derivable
OPTIONAL_FIELDS = ("src_ip", "user_id", "action")        # security relevant; asked if missing


class Aborted(Exception):
    pass


class IO(Protocol):
    def say(self, text: str = "") -> None: ...
    def ask(self, prompt: str) -> str: ...


class ConsoleIO:
    def say(self, text: str = "") -> None:
        print(text)

    def ask(self, prompt: str) -> str:
        try:
            return input(prompt)
        except EOFError as exc:
            raise Aborted("input closed") from exc


class Wizard:
    def __init__(self, io: IO, *, output_root=None, audit_path=None):
        self.io = io
        self.output_root = output_root
        self.audit_path = audit_path
        self.registry = load_config("sources_registry")
        self.env = load_config("env_catalog")
        self.schema = load_config("gray_schema")
        self.severity_cfg = load_config("severity_mapping")
        self.severity_block: dict | None = None   # by_source.<name> block, if the wizard creates one
        self.families = sorted(p.stem for p in KNOWLEDGE_DIR.glob("*.yaml"))
        self.product: dict | None = None          # catalogue entry, when identified
        self.raw_format = "json"                  # wire format of the samples
        self.raw_lines: list[str | None] = []     # raw line per event (non-JSON formats)
        self.prefill: list[str] = []              # lines pasted for auto-detection
        self.detected_format: str | None = None   # their wire format, if detected
        self.format_adopted: str | None = None    # set when a generic family takes that format
        # what the wizard is building
        self.name = ""
        self.existing: dict | None = None
        self.entry: dict[str, Any] = {}
        self.env_entry: dict[str, Any] = {}
        self.knowledge: dict[str, Any] = {}
        self.events: list[dict] = []
        self.hint_additions: dict[str, str] = {}
        self.status_fields_added: list[str] = []
        self.new_detections: list[dict] = []
        self._skipped: set[str] = set()

    # ------------------------------------------------------------- prompting

    def ask(self, prompt: str, default: str | None = None, validate=None) -> str:
        suffix = f" [{default}]" if default not in (None, "") else ""
        while True:
            raw = self.io.ask(f"{prompt}{suffix}: ").strip()
            if not raw and default is not None:
                raw = default
            if raw.lower() in ("quit", "exit"):
                raise Aborted("quit")
            err = validate(raw) if validate else None
            if err:
                self.io.say(f"  ! {err}")
                continue
            return raw

    def yes(self, prompt: str, default: bool = True) -> bool:
        ans = self.ask(f"{prompt} (y/n)", "y" if default else "n",
                       lambda v: None if v.lower() in ("y", "n", "yes", "no") else "answer y or n")
        return ans.lower().startswith("y")

    def choose(self, prompt: str, options: list[tuple[str, str]], default: str | None = None) -> str:
        for i, (key, label) in enumerate(options, 1):
            self.io.say(f"  {i}. {key}{' - ' + label if label else ''}")
        keys = [k for k, _ in options]
        default_n = str(keys.index(default) + 1) if default in keys else None

        def ok(v):
            return None if (v.isdigit() and 1 <= int(v) <= len(keys)) or v in keys else f"pick 1-{len(keys)}"
        ans = self.ask(prompt, default_n, ok)
        return keys[int(ans) - 1] if ans.isdigit() else ans

    # ------------------------------------------------------------ overlays

    def _fixture_path(self) -> str:
        if self.existing and self.existing.get("fixtures"):
            return self.existing["fixtures"][0]
        return f"fixtures/{self.name}_sample.jsonl"

    def _fixture_text(self) -> str:
        if self.raw_format == "json":
            return "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in self.events)
        rows = []
        for raw, e in zip(self.raw_lines, self.events):
            row = {"_raw": raw}
            if "_fixture" in e:
                row["_fixture"] = e["_fixture"]
            rows.append(json.dumps(row, separators=(",", ":")) + "\n")
        return "".join(rows)

    def _registry_doc(self) -> dict:
        doc = copy.deepcopy(self.registry)
        doc["sources"] = [s for s in doc["sources"] if s["name"] != self.name] + [self.entry]
        for tag in self.entry.get("coverage_block", []):
            doc.setdefault("coverage", {}).setdefault(tag, {"owner": self.name, "status": "onboarding"})
        return doc

    def _env_doc(self) -> dict:
        doc = copy.deepcopy(self.env)
        doc.setdefault("sources", {})[self.name] = self.env_entry
        return doc

    def _severity_doc(self) -> dict:
        doc = copy.deepcopy(self.severity_cfg)
        if self.severity_block:
            doc.setdefault("by_source", {})[self.name] = self.severity_block
        return doc

    def _overlay(self):
        return overlay(
            config={"sources_registry": self._registry_doc(), "env_catalog": self._env_doc(),
                    "severity_mapping": self._severity_doc()},
            knowledge={self.entry["family"]: self.knowledge} if self.knowledge else None,
            fixtures={self._fixture_path(): self._fixture_text()} if self.events else None,
        )

    def _plan_and_parsed(self) -> tuple[dict, list[dict]]:
        with self._overlay():
            entry = parse_entry(self.entry)
            disc = discover(entry)
            plan = build_plan(entry, disc, self.events)
            return plan, [run_parser(plan, e) for e in self.events]

    # ------------------------------------------------------------ steps

    def step_solution(self) -> None:
        self.io.say("== 1. The solution ==")
        names = {s["name"]: s for s in self.registry["sources"]}
        self.name = self.ask("Solution name (lowercase, e.g. admin_portal)", None,
                             lambda v: None if SOURCE_NAME_RE.match(v) else "use lowercase letters, digits and _")
        self.existing = copy.deepcopy(names.get(self.name))
        if self.existing:
            self.io.say(f"  {self.name} is already registered; its current settings are the defaults.")
        ex = self.existing or {}

        family = self._identify_product(ex)
        if family is None:
            self.io.say("What kind of solution is it? (picks the knowledge file)")
            options = []
            for fam in self.families:
                k = load_knowledge(fam) or {}
                options.append((fam, k.get("display_name", "")))
            family = self.choose("Family", options, ex.get("family", "generic_jsonl"))
            self.knowledge = copy.deepcopy(load_knowledge(family))
            if self.detected_format and self.detected_format != self.knowledge.get("raw_format", "json"):
                self._adopt_format(self.detected_format)
        self.raw_format = self.knowledge.get("raw_format", "json")

        self.io.say("How do its logs leave the host?")
        opts = [t for t in self.knowledge["transport_options"] if t.get("kind") != "native"]
        transports = [(t["name"], t["description"][:70]) for t in opts]
        preferred = next((t["name"] for t in opts if t.get("preferred")), transports[0][0])
        transport = self.choose("Transport", transports, (ex.get("transport") or [preferred])[0])

        env_ex = (self.env.get("sources") or {}).get(self.name, {})
        params = self._ask_transport_params(transport, env_ex)
        pb = catalog.transport(transport) or {}
        loc_default = env_ex.get("location") or (
            f"{pb['title']} to the collector" if pb.get("kind", "").startswith("vector_") and pb["kind"] != "vector_file"
            else None)
        location = self.ask("Where are the logs (file path, bucket, endpoint)", loc_default,
                            lambda v: None if v else "required")
        owner = self.ask("Owning team", env_ex.get("owner_team", "unassigned"))
        notes = self.ask("One-line description", ex.get("notes", ""))

        coverage = self.registry.get("coverage", {})
        default_tags = ", ".join(ex.get("coverage_block") or [f"{self.name}_events"])

        def check_tags(v):
            tags = [t.strip() for t in v.split(",") if t.strip()]
            if not tags or not all(re.match(r"^[a-z0-9_]+$", t) for t in tags):
                return "comma-separated lowercase tags"
            owned = {t: (coverage.get(t) or {}).get("owner") for t in tags}
            if all(o not in (None, self.name) for o in owned.values()):
                listing = ", ".join(f"{t} (owned by {o})" for t, o in owned.items())
                return f"all tags already covered by other sources: {listing}. This source would be refused."
            return None
        self.io.say("What visibility does it add? Tags already in the SIEM: " + ", ".join(sorted(coverage)))
        tags = [t.strip() for t in self.ask("Coverage tags", default_tags, check_tags).split(",") if t.strip()]

        auth_default = ex.get("auth_method") or self.knowledge["auth_methods"][0]["name"]
        if self.product:
            auth_default = ex.get("auth_method") or (pb.get("auth") or {}).get("name") or auth_default
            known = {a["name"] for a in self.knowledge["auth_methods"]}
            if auth_default not in known:
                auth_default = self.knowledge["auth_methods"][0]["name"]
        self.entry = {
            "name": self.name, "family": family, "transport": [transport], "auth_method": auth_default,
            "emits": ex.get("emits") or ["app_log"], "fixtures": [self._fixture_path()],
            "coverage_block": tags, "live_pull_authorised": bool(ex.get("live_pull_authorised", False)),
            "parser_template": ex.get("parser_template", "vector_vrl"), "notes": notes,
        }
        if self.product:
            self.entry["catalog_id"] = self.product["id"]
        base = (env_ex.get("wazuh") or {}).get("rule_id_base") or self._next_rule_block()
        self.env_entry = {
            "siem_index": env_ex.get("siem_index") or (
                wazuh_gen.wazuh_config(self.env)["alerts_index"] if wazuh_gen.platform(self.env) == "wazuh"
                else f"gray-{self.name.replace('_', '-')}"),
            "location": location, "account_hint": env_ex.get("account_hint", ""),
            "static_fields": dict(env_ex.get("static_fields") or {}), "owner_team": owner,
            "wazuh": {"rule_id_base": base},
        }
        if params:
            self.env_entry["transport_params"] = params

    # --------------------------------------------------- product identification

    def _identify_product(self, ex: dict) -> str | None:
        """Ask which product this is (by name, or auto-detect from pasted lines).

        Sets self.product and self.knowledge and returns the family, or None to fall back
        to picking a knowledge family by hand."""
        self.io.say("What are you onboarding? Type the product or vendor (e.g. CyberArk, FortiGate, Okta),")
        self.io.say("'detect' to paste sample lines and let the agent identify it, or press Enter to pick a")
        self.io.say(f"knowledge family yourself. The catalogue knows {len(catalog.products())} products.")
        default = ex.get("catalog_id") or ""
        while True:
            ans = self.ask("Product", default)
            if not ans:
                return None
            if ans.lower() == "detect":
                product = self._detect_from_lines()
            elif catalog.get(ans):
                product = catalog.get(ans)
            else:
                hits = catalog.search(ans)
                if not hits:
                    self.io.say(f"  ! no catalogue product matches {ans!r}. Try another name, 'detect', or Enter.")
                    continue
                options = [(h["product"]["id"], f"{h['product']['vendor']} {h['product']['product']}"[:70])
                           for h in hits] + [("none", "none of these: pick a knowledge family instead")]
                pick = self.choose("Which one", options, hits[0]["product"]["id"])
                product = None if pick == "none" else catalog.get(pick)
            if product is None:
                return None
            family = self._use_product(product)
            if family:
                return family

    def _detect_from_lines(self) -> dict | None:
        self.io.say("Paste a few raw log lines exactly as the product sends them, then a blank line.")
        lines: list[str] = []
        while True:
            line = self.io.ask("> ").rstrip("\r\n")
            if line.strip().lower() in ("quit", "exit"):
                raise Aborted("quit")
            if not line.strip():
                if lines:
                    break
                continue
            lines.append(line.strip())
        result = catalog.identify(lines)
        f = result["format"]
        self.detected_format = f["format"] if f["onboardable"] else None
        self.io.say(f"  Format: {f.get('description', f['format'])} ({int(f['confidence'] * 100)}% of lines)")
        if not result["candidates"]:
            self.io.say("  No catalogue product matches these lines.")
            if f["onboardable"]:
                self.prefill = lines
                self.io.say("  You can still onboard it from a generic knowledge family (generic steps, format-aware).")
            return None
        for c in result["candidates"]:
            p = c["product"]
            self.io.say(f"  {p['id']}: {p['vendor']} {p['product']} [{c['confidence']} confidence, "
                        f"{c['evidence']['lines_matched']}/{c['evidence']['lines']} lines]")
        options = [(c["product"]["id"], c["confidence"]) for c in result["candidates"]] + \
                  [("none", "none of these")]
        pick = self.choose("Which product is it", options, result["candidates"][0]["product"]["id"])
        if pick == "none":
            return None
        self.prefill = lines
        return catalog.get(pick)

    def _use_product(self, product: dict) -> str | None:
        """Load knowledge for the product. Returns its family, or None if it cannot be onboarded here."""
        native = catalog.transport(product["recommended_transport"]) or {}
        self.io.say(f"  {product['vendor']} {product['product']} ({product['category']}, "
                    f"{product.get('curation', 'draft')} knowledge)")
        if native.get("kind") == "native":
            self.io.say(f"  Wazuh can collect this natively: {product.get('wazuh_native') or native['title']}")
            self.io.say(f"  For those steps: python cli.py guide --product {product['id']} --path native")
            self.io.say("  This wizard builds the normalised path (Gray schema, tested detections, PR).")
        if product.get("knowledge_family"):
            family = product["knowledge_family"]
            self.knowledge = copy.deepcopy(load_knowledge(family))
        else:
            try:
                self.knowledge = catalog.synthesize(product["id"])
            except catalog.CatalogError as exc:
                self.io.say(f"  ! {exc}")
                self.io.say(f"  Print the native guide with: python cli.py guide --product {product['id']}")
                return None
            family = product["id"]
        self.product = product
        return family

    def _adopt_format(self, raw_format: str) -> None:
        """A generic family with non-JSON samples: use the format's field hints and status rules."""
        fdef = catalog.load()["formats"].get(raw_format) or {}
        self.knowledge["raw_format"] = raw_format
        self.knowledge["field_hints"] = catalog._merge_hints(self.knowledge.get("field_hints"), fdef.get("field_hints"))
        if fdef.get("status") and not (self.knowledge.get("status_rules") or {}).get("rules"):
            self.knowledge["status_rules"] = copy.deepcopy(fdef["status"])
        self.format_adopted = raw_format
        self.io.say(f"  Samples are {fmt.DESCRIPTIONS.get(raw_format, raw_format)}: using that format's field hints.")

    def _ask_transport_params(self, transport: str, env_ex: dict) -> dict:
        """Collector host/port for network transports (placeholders in the guide and vector.toml)."""
        pb = catalog.transport(transport) or {}
        if pb.get("kind") not in ("vector_syslog", "vector_http"):
            return dict(env_ex.get("transport_params") or {})
        cur = {**(pb.get("defaults") or {}), **(env_ex.get("transport_params") or {})}
        self.io.say(f"{pb['title']}: Vector listens on a collector host that the source sends to.")
        collector = self.ask("Collector host name (blank = decide later)", cur.get("collector", ""))
        port = self.ask("Listener port", str(cur.get("port", "")),
                        lambda v: None if v.isdigit() and 0 < int(v) < 65536 else "a port number")
        if int(port) in (1514, 1515):
            self.io.say("  ! 1514/1515 are Wazuh agent ports; pick another unless you know why.")
        params = {"port": int(port)}
        if collector:
            params["collector"] = collector
        return params

    def _next_rule_block(self) -> int:
        cfg = wazuh_gen.wazuh_config(self.env)
        used = [((e or {}).get("wazuh") or {}).get("rule_id_base") for e in (self.env.get("sources") or {}).values()]
        used = [u for u in used if u]
        return (max(used) + cfg["rule_id_block"]) if used else cfg["rule_id_range"][0] + cfg["rule_id_block"]

    def step_samples(self) -> None:
        self.io.say("")
        self.io.say("== 2. Sample events ==")
        self.io.say(f"Paste at least {MIN_SAMPLES} log lines ({fmt.DESCRIPTIONS.get(self.raw_format, self.raw_format)}, "
                    "one per line). Mix attacks and routine")
        self.io.say("activity. Mask real personal data. Enter a blank line when done.")
        events: list[dict] = []
        raws: list[str | None] = []
        if self.prefill:
            if self.yes(f"Use the {len(self.prefill)} line(s) you pasted for detection as samples?", True):
                for line in self.prefill:
                    ev = self._parse_line(line)
                    if ev is not None:
                        events.append(ev)
                        raws.append(None if self.raw_format == "json" else line)
                self.io.say(f"  {len(events)} line(s) taken; add more or enter a blank line.")
            self.prefill = []
        while True:
            line = self.io.ask("> ").strip()
            if line.lower() in ("quit", "exit"):
                raise Aborted("quit")
            if not line:
                if len(events) >= MIN_SAMPLES:
                    break
                self.io.say(f"  ! {len(events)} line(s) so far; at least {MIN_SAMPLES} are needed.")
                continue
            ev = self._parse_line(line)
            if ev is None:
                continue
            events.append(ev)
            raws.append(None if self.raw_format == "json" else line)
        self.raw_lines = raws
        self.events = self._mask_secrets(events)

    def _parse_line(self, line: str) -> dict | None:
        if self.raw_format == "json":
            try:
                ev = json.loads(line)
            except json.JSONDecodeError as exc:
                self.io.say(f"  ! not valid JSON ({exc.msg} at column {exc.colno}); line ignored")
                return None
            if not isinstance(ev, dict):
                self.io.say("  ! each line must be a JSON object; line ignored")
                return None
            ev.pop("_fixture", None)
            return ev
        try:
            return fmt.decode(line, self.raw_format)
        except (ValueError, fmt.DecodeError) as exc:
            self.io.say(f"  ! not {fmt.DESCRIPTIONS.get(self.raw_format, self.raw_format)} ({exc}); line ignored")
            return None

    def _mask_secrets(self, events: list[dict]) -> list[dict]:
        hits = sorted({path for e in events for path, v in flatten_leaves(e).items()
                       if v not in (None, "", REDACTED)
                       and (SECRET_KEY_RE.search(path.split(".")[-1]) or
                            (isinstance(v, str) and SECRET_VALUE_RE.search(v)))})
        if not hits:
            return events
        self.io.say(f"  ! These fields look like secrets: {', '.join(hits)}")
        if not self.yes("Replace their values with REDACTED? (required to continue)", True):
            raise Aborted("samples contain secrets; fixtures must never hold credentials")

        def mask(obj, prefix=""):
            if isinstance(obj, dict):
                return {k: (REDACTED if f"{prefix}{k}" in hits else mask(v, f"{prefix}{k}.")) for k, v in obj.items()}
            return obj
        if self.raw_format == "json":
            return [mask(e) for e in events]
        # Raw lines: replace each secret value in the line itself, then decode again.
        masked = []
        for i, e in enumerate(events):
            raw = self.raw_lines[i]
            for path in hits:
                v = get_path(e, path)
                if isinstance(v, str) and v and v != REDACTED:
                    raw = raw.replace(v, REDACTED)
            raw = SECRET_VALUE_RE.sub(REDACTED, raw)
            self.raw_lines[i] = raw
            masked.append(fmt.decode(raw, self.raw_format))
        return masked

    def step_mapping(self) -> None:
        self.io.say("")
        self.io.say("== 3. Field mapping ==")
        leaves = sorted({p for e in self.events for p, v in flatten_leaves(e).items() if v is not None})
        while True:
            plan, parsed = self._plan_and_parsed()
            self._show_mapping(plan)
            gap = next((f for f in ASK_FIELDS if not self._mapped(plan, f)), None)
            if gap is None:
                gap = next((f for f in OPTIONAL_FIELDS if not self._mapped(plan, f) and f not in self._skipped), None)
                if gap is None:
                    break
            self._fill(gap, leaves)
        self._ask_status(plan, leaves)
        self._ask_severity(leaves)
        self._extra_mappings(leaves)

    def _mapped(self, plan: dict, field: str) -> bool:
        spec = plan["fields"].get(field)
        return bool(spec and (spec["from"] or spec["static"] is not None))

    def _show_mapping(self, plan: dict) -> None:
        for f in ASK_FIELDS + OPTIONAL_FIELDS:
            spec = plan["fields"].get(f)
            src = (", ".join(spec["from"]) if spec and spec["from"] else
                   (f"fixed '{spec['static']}'" if spec and spec["static"] is not None else "?"))
            self.io.say(f"  {f:10} <- {src}")
        msg = plan["message"]
        self.io.say(f"  {'message':10} <- {', '.join(msg['from']) or msg['template'] or msg['fallback']}")
        self.io.say(f"  {'severity':10} <- {', '.join(plan['severity']['from']) or '(default ' + plan['severity']['default'] + ')'}")

    def _fill(self, field: str, leaves: list[str]) -> None:
        required = field in ASK_FIELDS
        self.io.say(f"Which field holds {field}? ({self.schema['fields'][field]['description']})")
        for i, p in enumerate(leaves, 1):
            sample = next((get_path(e, p) for e in self.events if get_path(e, p) is not None), "")
            self.io.say(f"  {i}. {p} = {json.dumps(sample)[:50]}")
        hint = "number, field path" + (", or =fixed value" if field != "timestamp" else "") + \
            ("" if required else ", or blank to skip")

        def ok(v):
            if not v:
                return None if not required else f"{field} is required"
            if v.startswith("="):
                return None if field != "timestamp" and len(v) > 1 else "timestamp must come from the events"
            if v.isdigit():
                return None if 1 <= int(v) <= len(leaves) else f"pick 1-{len(leaves)}"
            return None if v in leaves else f"{v} is not a field in the samples"
        ans = self.ask(f"{field} ({hint})", "" if not required else None, ok)
        if not ans:
            self._skipped.add(field)
        elif ans.startswith("="):
            self.env_entry["static_fields"][field] = ans[1:]
        else:
            path = leaves[int(ans) - 1] if ans.isdigit() else ans
            hints = self.knowledge.setdefault("field_hints", {}).setdefault(field, [])
            if path in hints:
                hints.remove(path)
            hints.insert(0, path)
            self.hint_additions[field] = path

    def _ask_status(self, plan: dict, leaves: list[str]) -> None:
        rules = self.knowledge.get("status_rules") or {}
        if rules.get("rules") or not rules.get("map"):
            return  # rule-based (aws/k8s) or none: not editable here
        status = plan.get("status") or {}
        if status.get("from") and any(get_path(e, p) is not None for e in self.events for p in status["from"]):
            return
        self.io.say("No outcome field found, so every event's status would be 'unknown'.")
        ans = self.ask("Which field holds the outcome (success/failure)? (field path, blank to skip)", "",
                       lambda v: None if not v or v in leaves else f"{v} is not a field in the samples")
        if ans:
            cands = rules.setdefault("vendor_field_candidates", [])
            if rules.get("vendor_field"):
                cands.insert(0, rules.pop("vendor_field"))
            cands.insert(0, ans)
            self.status_fields_added.append(ans)

    def _ask_severity(self, leaves: list[str]) -> None:
        cfg = self._severity_doc()
        block = resolve_block(cfg, self.name, self.entry["family"], None, self.raw_format)
        fields = [f for f in block["vendor_fields"] if any(get_path(e, f) is not None for e in self.events)]
        if not fields:
            self.io.say(f"No severity field found ({', '.join(block['vendor_fields']) or 'none configured'}), "
                        f"so every event would get the default '{block['default']}'.")
            ans = self.ask("Which field holds the vendor severity/level? (field path, blank to keep the default)", "",
                           lambda v: None if not v or v in leaves else f"{v} is not a field in the samples")
            if not ans:
                return
            fields = [ans]
            self.severity_block = {"vendor_field": ans, "map": dict(block["map"]), "default": block["default"]}
            hints = self.knowledge.setdefault("field_hints", {}).setdefault("vendor_severity", [])
            if ans not in hints:
                hints.insert(0, ans)
                self.hint_additions["vendor_severity"] = ans
        values = sorted({to_str(coalesce(e, fields)) for e in self.events if coalesce(e, fields) is not None})
        mapping = (self.severity_block or block)["map"]
        unknown = [v for v in values if v.lower() not in mapping]
        if not unknown:
            self.io.say(f"  severity values {', '.join(values)} are all mapped.")
            return
        self.io.say(f"Severity values with no mapping (would get '{block['default']}'): {', '.join(unknown)}")
        for v in unknown:
            level = self.ask(f"  Gray severity for '{v}' ({'/'.join(SEVERITY_LEVELS)}, blank = default)", "",
                             lambda x: None if not x or x in SEVERITY_LEVELS else f"one of {', '.join(SEVERITY_LEVELS)}")
            if level:
                if self.severity_block is None:
                    self.severity_block = {"vendor_field": fields[0], "map": dict(block["map"]), "default": block["default"]}
                self.severity_block["map"][v.lower()] = level

    def _extra_mappings(self, leaves: list[str]) -> None:
        plan, _ = self._plan_and_parsed()
        consumed = set(plan["consumed"])
        rest = [p for p in leaves if p not in consumed]
        if not rest:
            return
        self.io.say(f"Unmapped fields (kept under unmapped.*): {', '.join(rest)}")
        mappable = sorted(f for f in self.schema["fields"] if f not in ("source", "severity", "message", "status"))

        def ok(v):
            if not v:
                return None
            if "=" not in v:
                return "use vendor.path=schema_field"
            p, f = (x.strip() for x in v.split("=", 1))
            if p not in rest:
                return f"{p} is not an unmapped field"
            return None if f in mappable else f"{f} is not a mappable schema field ({', '.join(mappable)})"
        while True:
            ans = self.ask("Map one to a schema field? (vendor.path=schema_field, blank to finish)", "", ok)
            if not ans:
                return
            p, f = (x.strip() for x in ans.split("=", 1))
            self.knowledge.setdefault("field_hints", {}).setdefault(f, []).insert(0, p)
            self.hint_additions[f] = p

    def step_tagging(self) -> None:
        self.io.say("")
        self.io.say("== 4. Attack or routine? ==")
        _, parsed = self._plan_and_parsed()
        detections = self.knowledge["recommended_starter_detections"]
        fired = {i: [d["id"] for d in detections if self._safe_match(d, p)] for i, p in enumerate(parsed)}
        tags: dict[int, bool] = {}
        for i, p in enumerate(parsed):
            line = " ".join(f"{k}={p[k]}" for k in ("action", "status", "user_id", "src_ip") if k in p)
            self.io.say(f"  #{i} {line}  severity={p['severity']}")
            self.io.say(f"     detections firing: {', '.join(fired[i]) or 'none'}")
            ans = self.ask("     attack or routine? (a/r)", "a" if fired[i] else "r",
                           lambda v: None if v.lower() in ("a", "r") else "answer a or r")
            tags[i] = ans.lower() == "a"

        for i, attack in tags.items():
            if attack and not fired[i]:
                self.io.say(f"  Line #{i} is an attack but no starter detection fires on it.")
                if self.yes("  Create a detection for it?", True):
                    rule = self._new_rule(i, parsed, tags)
                    if rule:
                        fired = {j: ([rule["id"]] if self._safe_match(rule, parsed[j]) else []) + ids
                                 for j, ids in fired.items()}
        for i, attack in tags.items():
            if not attack and fired[i]:
                self.io.say(f"  ! Routine line #{i} triggers {', '.join(fired[i])}; "
                            "those rules will be rejected as false positives.")

        for i, e in enumerate(self.events):
            e["_fixture"] = {"safe": not tags[i], "expect": fired[i] if tags[i] else []}

    def _safe_match(self, det: dict, event: dict) -> bool:
        try:
            return matches(det["detection"], event)
        except Exception:
            return False

    def _new_rule(self, i: int, parsed: list[dict], tags: dict[int, bool]) -> dict | None:
        ev = parsed[i]
        selection = {k: ev[k] for k in ("action", "status") if k in ev}
        if "action" not in selection:
            self.io.say("  ! the event has no action field to build a rule on; skipped")
            return None
        detection = {"selection": selection, "condition": "selection"}
        noisy = [j for j, p in enumerate(parsed) if not tags[j] and matches(detection, p)]
        self.io.say(f"  Rule logic: {json.dumps(selection)}"
                    + (f"  (! also matches routine lines {noisy})" if noisy else ""))
        title = self.ask("  Rule title", f"{self.name}: {ev['action']}" + (f" {ev['status']}" if "status" in ev else ""))
        level = self.ask(f"  Level ({'/'.join(LEVELS)})", "medium",
                         lambda v: None if v in LEVELS else f"one of {', '.join(LEVELS)}")
        slug = re.sub(r"[^a-z0-9]+", "_", str(ev["action"]).lower()).strip("_")
        taken = {d["id"] for d in self.knowledge["recommended_starter_detections"]}
        rule_id, n = f"{self.name}_{slug}"[:60], 2
        while rule_id in taken:
            rule_id, n = f"{self.name}_{slug}_{n}"[:60], n + 1
        rule = {
            "id": rule_id,
            "title": title,
            "description": f"Created in the interactive wizard from sample line {i}. Review before enabling.",
            "level": level, "tags": [], "detection": detection,
            "falsepositives": ["Not yet reviewed"],
        }
        # New source-specific rules go first so the 4-rule starter cap keeps them.
        self.knowledge["recommended_starter_detections"].insert(0, rule)
        self.new_detections.append(rule)
        return rule

    def step_preview(self) -> bool:
        self.io.say("")
        self.io.say("== 5. Preview ==")
        try:
            with self._overlay():
                artefacts = orchestrator.preview(self.name)
        except IntakeRefusal as exc:
            self.io.say(f"  ! intake would refuse this source: {exc.reason}")
            return False
        except Exception as exc:
            self.io.say(f"  ! generation failed: {type(exc).__name__}: {exc}")
            return False
        r = artefacts["validation"]
        self.io.say(f"  Validation: {'PASS' if r.passed else 'FAIL'}  required-field coverage {r.required_coverage_pct}%")
        for d in r.detections:
            self.io.say(f"  detection {d['rule_id']}: fires on {d['positives'] or 'nothing'}, "
                        f"safe hits {d['safe_hits'] or 0}")
        if artefacts.get("wazuh"):
            ids = [str(x["id"]) for x in artefacts["wazuh"]["model"]["rules"]]
            self.io.say(f"  Wazuh rules: base {artefacts['wazuh']['model']['base']['id']}, detections {', '.join(ids) or 'none'}")
        if r.unmapped_fields:
            self.io.say(f"  Unmapped (review required): {', '.join(u['field'] for u in r.unmapped_fields)}")
        if r.unmapped_severities:
            self.io.say(f"  Unmapped severities (default applied): {', '.join(s['value'] for s in r.unmapped_severities)}")
        for f in r.failures:
            self.io.say(f"  ! {f}")
        return r.passed

    # ------------------------------------------------------------ proposal

    def proposal_files(self) -> dict[str, str]:
        dump = lambda d: yaml.safe_dump(d, sort_keys=False, default_flow_style=False, allow_unicode=True, width=1000)
        coverage = {t: {"owner": self.name, "status": "onboarding"} for t in self.entry["coverage_block"]
                    if t not in self.registry.get("coverage", {})}
        files = {
            "proposal/sources_registry.entry.yaml":
                "# Merge into config/sources_registry.yaml: add the coverage tags to `coverage`, and add\n"
                "# (or replace) the entry under `sources`.\n" + dump({"coverage": coverage, "sources": [self.entry]}),
            "proposal/env_catalog.entry.yaml":
                "# Merge into config/env_catalog.yaml under `sources`. No secrets.\n" + dump({"sources": {self.name: self.env_entry}}),
            f"proposal/{self._fixture_path()}": self._fixture_text(),
        }
        if self.severity_block:
            files["proposal/severity_mapping.entry.yaml"] = (
                "# Merge into config/severity_mapping.yaml under `by_source`.\n"
                + dump({"by_source": {self.name: self.severity_block}}))
        patch: dict[str, Any] = {}
        if self.format_adopted:
            patch["raw_format"] = self.format_adopted
        if self.hint_additions:
            patch["field_hints_prepend"] = dict(sorted(self.hint_additions.items()))
        if self.status_fields_added:
            patch["status_rules_vendor_field_candidates_prepend"] = self.status_fields_added
        if self.new_detections:
            patch["recommended_starter_detections_add_first"] = self.new_detections
        family = self.entry["family"]
        catalog_backed = bool(self.knowledge.get("catalog_id")) and self.product is not None
        target = (f"the `{family}` entry in {self.product['_file']} (field_hints -> key_fields, "
                  "detections -> starter_detections)" if catalog_backed else f"knowledge/{family}.yaml")
        patch_path = f"proposal/knowledge/catalog/{family}.patch.yaml" if catalog_backed \
            else f"proposal/knowledge/{family}.patch.yaml"
        if patch:
            files[patch_path] = (
                f"# Apply by hand to {target} (keeps its comments). Added by the\n"
                f"# interactive wizard for {self.name}; detections are new and unreviewed.\n" + dump(patch))
        steps = [
            f"1. Copy `proposal/{self._fixture_path()}` to `{self._fixture_path()}`.",
            "2. Merge `proposal/sources_registry.entry.yaml` into `config/sources_registry.yaml`.",
            "3. Merge `proposal/env_catalog.entry.yaml` into `config/env_catalog.yaml`.",
        ]
        if self.severity_block:
            steps.append(f"{len(steps) + 1}. Merge `proposal/severity_mapping.entry.yaml` into `config/severity_mapping.yaml`.")
        if patch:
            steps.append(f"{len(steps) + 1}. Apply `{patch_path}` to {target}.")
        steps.append(f"{len(steps) + 1}. Run `python cli.py onboard --source {self.name}`: the output must match this "
                     "directory (minus proposal/), then delete proposal/ from the PR.")
        files["proposal/APPLY.md"] = (
            f"# Apply the wizard's config changes for `{self.name}`\n\n"
            "The interactive wizard never edits config/, fixtures/ or knowledge/. It onboarded this source from the\n"
            "in-memory proposal below. Apply it in the same PR:\n\n" + "\n".join(steps) + "\n")
        return files

    # ------------------------------------------------------------ main loop

    def run(self):
        self.io.say("gray-siem-onboard interactive wizard. Type 'quit' at any prompt to stop; nothing is written until the end.")
        self.step_solution()
        self.step_samples()
        self.step_mapping()
        self.step_tagging()
        while not self.step_preview():
            self.io.say("What next?")
            choice = self.choose("Fix", [("mapping", "revisit field mapping"), ("tagging", "re-tag lines / add rules"),
                                         ("samples", "paste a new set of samples"), ("quit", "stop without writing")],
                                 "tagging")
            if choice == "quit":
                raise Aborted("stopped at preview")
            if choice == "samples":
                self.step_samples()
                self.step_mapping()
            elif choice == "mapping":
                self._skipped = set()
                self.step_mapping()
            self.step_tagging()

        if not self.yes("Write the integration and proposal now?", True):
            raise Aborted("not written")
        with self._overlay():
            result = orchestrator.run(self.name, output_root=self.output_root, audit_path=self.audit_path,
                                      proposal_files=self.proposal_files())
        self.io.say("")
        if result.status != "completed":
            self.io.say(f"  ! {result.status}: {result.reason}")
            return result
        self.io.say(f"Done: {result.output_dir}")
        self.io.say("  Review PR_DESCRIPTION.md, then apply proposal/APPLY.md in the same PR.")
        self.io.say("  INTEGRATION_GUIDE.md has the step-by-step setup (source side, network, collector, Wazuh).")
        self.io.say(f"  Once the proposal is applied, walk it with: python cli.py setup --source {self.name}")
        return result


def run_wizard(io: IO | None = None, *, output_root=None, audit_path=None):
    """Returns the orchestrator RunResult, or None if the user stopped."""
    io = io or ConsoleIO()
    try:
        return Wizard(io, output_root=output_root, audit_path=audit_path).run()
    except (Aborted, KeyboardInterrupt) as exc:
        io.say("")
        io.say(f"Stopped ({exc or 'interrupted'}). Nothing was written.")
        return None
