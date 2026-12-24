# CLAUDE.md — gray-siem-onboard

AI-assisted log-onboarding agent for the Gray SIEM. Given a source name it
produces a PR-ready directory under `output/integrations/<source>/`: parser,
field mapping, severity mapping, starter Sigma detections, validation report,
runbook, health spec and `PR_DESCRIPTION.md`.

**The agent produces PRs, not deployments.** It never touches production SIEM,
never merges, never creates the branch. A human reviews the directory and does
the git step.

## The 8-stage flow (`agent/orchestrator.py`)

Each stage appends one line to `data/audit.jsonl`. Any validation failure halts the run.

1. **intake** (`intake.py`) — load the `SourceEntry` from `config/sources_registry.yaml`; refuse per invariant 5.
2. **discover** (`discover.py`) — read `knowledge/<family>.yaml`; fall back to `generic_jsonl` and set `degraded_discovery: true` if missing.
3. **generate parser + field mapping + severity mapping** (`parser_gen.py`, `mapping_gen.py`, `severity_gen.py`).
4. **generate detections** (`detection_gen.py`) — 2–4 Sigma starter rules from the knowledge file.
5. **validate** (`validate.py`) — parse every fixture, check required fields, list unmapped fields/severities, run every detection positive + negative. Fail → halt.
6. **runbook** (`runbook_gen.py`).
7. **health spec** (`health_spec_gen.py`).
8. **PR_DESCRIPTION.md** — every artefact listed; includes `fixture_only: true|false`.

## The 8 invariants (non-negotiable)

1. **No durable credentials.** None stored, read from disk/env, or accepted as args. Live pull uses a short-lived run-time token only; otherwise use the fixture and mark `fixture_only: true`.
2. **Output allowlist.** Write only under `output/integrations/<source>/` (plus the append-only `data/audit.jsonl`). Nothing else is modified.
3. **Zero-test output is a build failure.** Every parser, mapping and detection is validated against at least one fixture event.
4. **Nothing lands silently.** Every generated artefact has an entry in `PR_DESCRIPTION.md`.
5. **Refusals.** Refuse when the source is not in the registry, duplicates existing coverage (`coverage` block), or has no fixture and no live-pull authorisation. Each refusal is logged to `data/audit.jsonl` with a reason.
6. **Schema alignment.** Mapped field names come from `config/gray_schema.yaml` only. Everything else goes under `unmapped.*` and is listed as "unmapped fields — review required".
7. **Severity alignment.** Use `config/severity_mapping.yaml`. Vendor values with no mapping are listed as "unmapped severity — default applied".
8. **No network egress** except the source's documented transport on an authorised live pull. Fixture mode makes zero network calls (asserted in tests).

Also: output is deterministic — same inputs, byte-identical files.

## Where knowledge lives, and why it is the moat

- `knowledge/<family>.yaml` — one file per source family (cloudflare, aws, kubernetes, generic_jsonl, identity_okta_entra, payment_providers, web_app_security). Each holds transport options, auth methods with **human provisioning steps**, expected event types, vendor sample schema, `field_hints` (Gray field → vendor paths), status rules, ≥3 known gotchas, ≥2 starter detections, and health defaults.
- `knowledge/catalog/` — the source catalogue (~90 products: fingerprints, vendor setup steps, key fields, gotchas), `_transports.yaml` (transport playbooks: auth, network, collector, verify, Vector source or Wazuh snippet), `_formats.yaml` and `_categories.yaml` (defaults). A registry source whose `family` is a catalogue id gets knowledge synthesised from it (`agent/catalog.py`). Catalogue entries are DRAFT unless backed by a curated file.
- `config/` — the contracts: `gray_schema.yaml` (field names), `severity_mapping.yaml`, `sources_registry.yaml` (catalogue + coverage), `env_catalog.yaml` (locations and SIEM index names, **never secrets**).
- `templates/` — pinned, reviewed Jinja templates; the generator's source of truth. No free-form LLM parser output.

The generator logic is generic; the knowledge is not. Transport quirks, auth steps
and gotchas (e.g. CloudTrail console failures having no `errorCode`, k8s audit
`level` not being severity) are what make the output correct rather than
plausible. Knowledge is curated by the team, reviewed, and treated as first-class.

## Layout

```
cli.py  config/  knowledge/  agent/  templates/  fixtures/  tests/  docs/
output/integrations/<source>/   (generated; gitignored until PR)
data/audit.jsonl                (gitignored)
```

Also: `agent/events.py` (dotted-path and fixture helpers shared
by the generators) and `templates/validation/validation_report.md.j2`.

Fixture events carry a `_fixture` tag (`safe`, `expect`) — see `fixtures/README.md`.

## How the parser is checked

`parser_gen.build_plan()` produces a parse plan. `parser.vrl` is *rendered* from
it; `parser_gen.run_parser()` *executes* it in Python and is what validation
uses. Any change to VRL semantics in `templates/parsers/vector_vrl.j2` must be
mirrored in `run_parser()` (and vice versa). Tests do not run Vector.

## Wazuh target

`config/env_catalog.yaml` `siem.platform: wazuh` makes `agent/wazuh_gen.py` add a `wazuh/`
directory to every integration: rules XML translated from the Sigma detections (DNF ->
one Wazuh rule per conjunction, pcre2 fields, negate="yes"), an ossec.conf `<localfile>`,
a Vector pipeline and wazuh-logtest inputs. Sigma stays canonical. Validation parses the
rendered XML back and requires it to fire on exactly the fixture events Sigma fires on.
Rule ids: one block of 100 per source, `sources.<name>.wazuh.rule_id_base`.

## Any source: formats, catalogue, guide

- `agent/formats.py` detects and decodes wire formats (JSON, CEF, LEEF, syslog and syslog-wrapped variants, key=value), mirroring the VRL decoders in `formats.VRL_DECODERS` that `wazuh/vector.toml` uses. Change one, change the other. Non-JSON fixtures are `{"_raw": line, "_fixture": ...}`.
- `agent/catalog.py`: `search()`, `identify(lines)` (auto-detect), `synthesize(id)`.
- `agent/guide_gen.py` builds `INTEGRATION_GUIDE.md` (7 owned phases; native vs normalised path); `agent/setup_walk.py` walks it (`cli.py setup`), recording progress as `setup` audit lines. The agent never runs a step.
- Severity for catalogue sources: `config/severity_mapping.yaml` `by_format`.

## Interactive wizard

`python cli.py interactive` (`agent/wizard.py`) builds a source by conversation. It never
writes config/, fixtures/ or knowledge/: answers are layered in memory with
`agent.overlay(...)` (honoured by `load_config`, `discover.load_knowledge` and
`events.read_fixture_text`), previewed with `orchestrator.preview()` (no audit, no
files), then onboarded with `orchestrator.run(..., proposal_files=...)`, which writes the
changes as `proposal/` inside the integration for a human to apply. Any new code that
reads config, knowledge or fixtures must go through those functions, or the wizard's
preview will silently use stale data. The wizard talks through an IO object (`say`/`ask`);
tests script it.

## Docs

`docs/how_it_works.md` (stages, invariants, refusals, implemented vs deferred),
`docs/source_onboarding_guide.md` (cloudflare_waf walkthrough, adding sources,
live-pull design).

## Dev commands

```bash
pytest -q
python cli.py list
python cli.py onboard --source <name>
python cli.py validate --source <name>
python cli.py audit
python cli.py catalog [--search <q>]
python cli.py detect --file <samples> | --name <product>
python cli.py guide --product <id> | --file <samples> | --source <name>
python cli.py setup --source <name>
```

## Working rules

- Build in the order of the workflow steps; no step moves forward with failing tests.
- Changing `config/gray_schema.yaml` rewrites everything downstream — needs security review.
- Never add secrets to any file. `env_catalog.yaml` holds locations and placeholders only.
- Tests must not make network calls; fixture mode is the only mode in this build.
