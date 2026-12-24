# How gray-siem-onboard works

gray-siem-onboard turns a source name into a PR-shaped directory under
`output/integrations/<source>/`. It never deploys anything. It makes no
production connections and holds no credentials. Each integration ends as a
directory a human reviews and commits.

```
python cli.py onboard --source cloudflare_waf
```

```
config/  knowledge/  fixtures/            (inputs: contracts, curated knowledge, sample events)
        │
        ▼
 1 intake ─▶ 2 discover ─▶ 3 generate ─▶ 4 detections ─▶ 5 validate ─▶ 6 runbook ─▶ 7 health_spec ─▶ 8 PR_DESCRIPTION
        │                                                    │
        └── refusal ─▶ data/audit.jsonl                      └── FAIL ─▶ validation_report.md only, run halts
        │
        ▼
output/integrations/<source>/   (written once, at the end, by one allowlisted writer)
```

## The 8 stages

Every stage appends one line to `data/audit.jsonl` with the same keys:
`ts, run_id, stage, source, outcome (ok | refused | failed), reason, details`.

| # | Stage | Module | What it does | Can stop the run |
|---|---|---|---|---|
| 1 | intake | `agent/intake.py` | Loads the `SourceEntry` from `config/sources_registry.yaml`. | Refuses: unknown source, duplicate coverage, no fixture and no live-pull authorisation |
| 2 | discover | `agent/discover.py` | Reads `knowledge/<family>.yaml` and picks the transport and auth method, with their human steps. If there is no file but the family is a catalogue product id, it synthesises the knowledge from `knowledge/catalog/` (`knowledge_source: catalog`). Otherwise it falls back to `generic_jsonl` and sets `degraded_discovery: true`. | A malformed knowledge file fails the run. It does not fall back, because that would hide the broken file. |
| 3 | generate | `parser_gen.py`, `mapping_gen.py`, `severity_gen.py` | Builds a **parse plan**, then renders `parser.vrl` (or `parser.sigma`), `field_mapping.yaml` and `severity_mapping.yaml` from it. | A field name that is not in the schema (`SchemaViolation`), or an invalid severity level |
| 4 | detections | `detection_gen.py` | Tests each starter rule from the knowledge file against the parsed fixtures. Accepts 2–4 rules and records the rejected ones with a reason. | No. Stage 5 judges the result. |
| 5 | validate | `validate.py` | Re-parses every fixture and re-runs every detection independently, then renders `validation_report.md`. | **Any failed check halts the run.** Only the report is written. |
| 6 | runbook | `runbook_gen.py` | Writes the SOC runbook: index/stream, field dictionary, detections with example alerts, and how to spot silence. | No |
| 7 | health_spec | `health_spec_gen.py` | Writes the expected rate, silence window, health alerts and rate queries (SPL, ES\|QL, KQL). | No |
| 8 | pr_description | `orchestrator.py` | Writes `PR_DESCRIPTION.md`, which lists every file. | Fails if any artefact is missing from it (invariant 4) |

Two more lines follow: `integration_guide` (Wazuh target only; it records the
product, path and transport of `INTEGRATION_GUIDE.md`) and `write_output`, which
records the files written.

### The parse plan and the reference executor

The parser is not free-form generated text. `parser_gen.build_plan()` combines
four inputs:
- the knowledge file's `field_hints` (Gray field → candidate vendor paths);
- the severity block from `config/severity_mapping.yaml`;
- the knowledge file's status rules;
- fixed per-source values from `config/env_catalog.yaml`, such as the cluster name used as host for Kubernetes.

The result is a plan. For each Gray field it records which vendor paths feed it
(only paths seen in the fixtures are kept), how the value is converted, and
which vendor paths are used up. Everything left over passes through under
`unmapped`.

The plan is used twice:

1. **It is rendered** through the pinned template
   `templates/parsers/vector_vrl.j2` into `parser.vrl`.
2. **It is executed** by `parser_gen.run_parser()`, a Python reference
   implementation with the same semantics. Validation uses it to "parse every
   fixture with the generated parser" without needing a Vector binary.

The VRL is checked structurally in tests but not executed. The PR reviewer
checklist therefore requires running `vector vrl` before merge.

### Detections

Starter rules live in the knowledge file, written against Gray field names. A
rule is accepted only if all of these hold:
- every field it references is in the schema and produced by this source's parser;
- it fires on at least one fixture event;
- it fires on **zero** events tagged `_fixture.safe: true`.

At most four rules are accepted, in knowledge-file order. Rejected rules are
listed in the validation report and the PR description with their reason.

The matcher in `detection_gen.py` implements the Sigma subset the knowledge base
uses. Anything outside that subset becomes a rejection, not a crash.

## Wazuh target

With `siem.platform: wazuh` in `config/env_catalog.yaml` (the current setting),
stage 4 also runs `agent/wazuh_gen.py` and every integration gets a `wazuh/`
directory:

```
source log ─▶ Vector (parser.vrl) ─▶ /var/log/gray/normalized/<source>.jsonl ─▶ Wazuh agent (log_format json) ─▶ manager rules
```

| File | Purpose |
|---|---|
| `wazuh/<source>_rules.xml` | One `<group>`: a base rule (level 3, `<decoded_as>json</decoded_as>`, `source` = this source) plus child rules translated from each Sigma detection |
| `wazuh/ossec_localfile.xml` | `<localfile>` with `log_format json` pointing at the normalised file |
| `wazuh/vector.toml` | File source, then JSON decode, then `parser.vrl`, then a file sink. Non-file transports get a loud placeholder source. |
| `wazuh/logtest_events.jsonl` + `wazuh/README.md` | Normalised fixture events to paste into `wazuh-logtest`, and the rule ids each must fire |

**Translation.** Sigma remains the canonical rule. Each detection is converted to
disjunctive normal form, and each conjunction becomes one Wazuh child rule
(`<if_sid>` = base). Sigma operations map like this:
- equality, wildcards, `contains`, `startswith` and `endswith` become anchored, case-insensitive `type="pcre2"` patterns;
- `not` becomes `negate="yes"`;
- `or` becomes sibling rules.

Three things cannot be expressed in Wazuh, and they become translation errors
that fail validation:
- `null` ("field absent") values;
- two conditions on the same field in one conjunction;
- more than 10 conjunctions.

Levels come from `siem.wazuh.level_map` (low 5, medium 8, high 12, critical 14).
Rule ids come from a block of 100 per source
(`sources.<name>.wazuh.rule_id_base`). Duplicate or out-of-range blocks are
rejected.

**Verification.** Validation parses the rendered XML back and evaluates it
against the normalised fixtures, using the same semantics Wazuh applies to these
constructs. It then requires:
- the base rule matches every event (so silence is measurable from `wazuh-alerts-*`);
- for each detection, the Wazuh rules fire on exactly the events the Sigma rule fires on.

A negated condition on a field the event lacks is treated as not matching, which
is conservative: any divergence shows up as a failure rather than an assumption.
Confirm on a real manager with `wazuh-logtest`.

**Health.** The `wazuh` dialect is an indexer `_count` request filtered on
`data.source` and `timestamp` (`query_snippets.wazuh_dql` is the Discover
filter). Wazuh does not alert on missing data, so `wazuh/README.md` says to wire
the count into an OpenSearch Alerting monitor.

## Any source: catalogue, auto-detect and the integration guide

Curated knowledge files cover a handful of families. To handle "any source a SIEM can
take", the agent has three more layers. All are local data: nothing calls out to a
vendor or a model.

**Wire formats** (`agent/formats.py`). Most security products do not write JSON.
`detect_format()` classifies sample lines, and `decode()` turns one line into fields:

- Onboardable (parsed end to end): JSON, CEF, LEEF 1.0/2.0, syslog (RFC 3164/5424),
  syslog carrying CEF/LEEF/key=value/JSON, and key=value.
- Detect only: Windows event XML, Apache/Nginx access logs, IIS W3C, CSV. These usually
  have native Wazuh decoders, and the guide says so.

Each decoder mirrors the VRL function the generated `wazuh/vector.toml` uses:
`parse_cef` with `translate_custom_fields`, `parse_syslog` and `parse_key_value`. So
the Python reference parser sees the structure Vector produces. Non-JSON fixtures
store each raw line as `{"_raw": ..., "_fixture": ...}`.

**The source catalogue** (`knowledge/catalog/`, `agent/catalog.py`). About 90 products
across firewalls, network, DNS, endpoint/EDR, identity, PAM, cloud, SaaS, servers, email
and infrastructure. Each entry has:

- vendor, product and aliases;
- fingerprints (CEF/LEEF vendor and product, syslog app name, JSON key sets, raw-line
  signatures such as `%ASA-6-`);
- supported transports and the recommended one;
- vendor-side setup steps;
- key fields (Gray field -> vendor paths);
- gotchas, and optional Sigma starter detections.

Shared files hold the rest:

- `_transports.yaml`: 22 transport playbooks (syslog TLS/TCP/UDP, file tail, vendor
  connector, HTTPS push, API poll, S3+SQS, Event Hub, Pub/Sub, Kafka, Kubernetes, and
  native Wazuh collection: eventchannel, logfile, remote syslog, and the AWS, M365,
  GitHub, GCP, Azure, Docker and osquery modules). Each has auth (where any credential
  lives), network, collector and verify steps, a Vector source block or a Wazuh
  snippet, and gotchas.
- `_formats.yaml`: field hints, status maps and gotchas per format.
- `_categories.yaml`: health defaults and generic starter detections per category.

`catalog.identify(lines)` detects the format, decodes the lines and scores every
product's fingerprints. A hit on vendor/product, a raw signature or a key set outweighs
a bare format match. `catalog.synthesize(id)` builds a knowledge dict in the curated
shape:

- field hints: the entry's key fields, then the format's;
- status rules: the entry's, else the format's;
- gotchas: entry, then format, then transport;
- detections: the entry's starter rules, then the category's;
- health defaults: the category's.

So a registry source with `family: <catalogue id>` runs through every stage unchanged
(`cyberark_vault` does). Severity for these sources comes from
`config/severity_mapping.yaml` `by_format` (CEF 0-10, syslog PRI names, ...) unless a
`by_source` block overrides it. Catalogue entries are **draft** knowledge unless backed
by a curated file. The PR says so, and the guide asks the source admin to confirm each
vendor step against the docs for their version.

**The integration guide** (`agent/guide_gen.py`, `templates/guide/INTEGRATION_GUIDE.md.j2`).
Seven phases, each with an owner:

1. scope and decisions
2. source-side setup
3. network
4. collector
5. Wazuh install
6. verify (with the wazuh-logtest expectations)
7. go live

Placeholders such as `{collector}` and `{port}` come from the playbook defaults,
the catalogue entry and `env_catalog.yaml` `sources.<name>.transport_params`. Unfilled
ones show as `<name>` and are listed as "to decide". A product whose recommended
transport is native Wazuh gets the native path as the recommendation. The PR always
contains the normalised path, with the native snippet as an alternative.

- `INTEGRATION_GUIDE.md` is in every Wazuh integration and is listed in the PR.
- `cli.py guide` prints a guide without writing anything.
- `cli.py setup --source X` walks the steps one at a time. It records each answer as a
  `setup` audit line, resumes from them, and can check pasted wazuh-logtest rule ids
  against the expectations. The agent runs none of the commands.

## The 8 invariants and where each is enforced

| # | Invariant | Enforced by | Tested by |
|---|---|---|---|
| 1 | No durable credentials | `SourceEntry` has no credential fields. The CLI has no token/key/password options. `--live-pull` is always refused in this build. `env_catalog.yaml` holds placeholders only. | `test_entry_has_no_credential_fields`, `test_cli_accepts_no_credential_arguments` |
| 2 | Output only under `output/integrations/<source>/` | `orchestrator._write_outputs()` is the single writer. It resolves every path and refuses anything outside the source directory. Source names must match `^[a-z0-9][a-z0-9_]*$`. | `test_nothing_outside_output_dir_is_modified` (before/after snapshots of the whole repo), `test_write_outputs_refuses_paths_outside_source_dir` |
| 3 | Zero-test output is a build failure | `validate.py` fails with no fixture events. Every detection needs a fixture positive. | `test_fails_with_zero_fixture_events`, `test_detection_that_never_fires_fails` |
| 4 | Every artefact listed in `PR_DESCRIPTION.md` | The orchestrator checks the PR text names every file before writing anything. | `test_full_run_produces_complete_output_dir` |
| 5 | Refusals, each audited with a reason | `intake.load()` | `test_intake.py`, `test_refusal_logged_to_audit_and_nothing_written` |
| 6 | Field names come from `config/gray_schema.yaml`; everything else goes under `unmapped.*` | `SchemaViolation` in `parser_gen`/`mapping_gen`; validation type checks | `test_no_vendor_field_is_silently_dropped`, `test_hint_outside_schema_is_schema_violation` |
| 7 | Severities via `config/severity_mapping.yaml`; unmapped values listed | `severity_gen.gen_severity_mapping()`. Events with no severity at all are recorded as `<missing>`. | `test_severity_gen.py` |
| 8 | No network egress in fixture mode | No stage imports a network client. Live pull is not built. | `test_fixture_run_makes_zero_network_calls` (sockets and DNS monkeypatched to fail) |

Also: **output is deterministic.** The same inputs give byte-identical files: no
timestamps or run IDs in artefacts, sorted keys, and UUIDv5 rule IDs. This is
tested by `test_output_is_byte_identical_across_runs`.

## Refusal behaviour

Intake checks in this order and stops at the first match:

| Order | Condition | Refusal | Demo source |
|---|---|---|---|
| 1 | Name not in `config/sources_registry.yaml` | `UnknownSource` | any made-up name |
| 2 | Every one of the source's `coverage_block` tags is already owned by a *different* source in the registry's `coverage` block. A source with no tags is refused too: it adds no visibility. | `DuplicateCoverage` | `marketing_dashboard` (its traffic already goes through Cloudflare) |
| 3 | No fixture file on disk and `live_pull_authorised: false` | `NoFixtureNoAuth` | `paystack_webhooks` |

Coverage is checked before data availability. A source that adds no visibility
is refused even if someone later captures a fixture for it.

Each refusal writes one `refused` audit line that includes the reason and a
`code`, and nothing else. `--live-pull` runs intake and discovery, then
writes a `live_pull` refused line. The CLI prints the knowledge file's human
provisioning steps.

`python cli.py list` previews every source's intake status without writing to
the audit log.

## Validation report

`validation_report.md` is the checkable artefact. It contains:
- PASS/FAIL;
- required-field coverage, which must be 100%;
- the share of vendor fields mapped to the schema;
- the checks table;
- coverage of the security-relevant fields;
- **"unmapped fields — review required"**;
- **"unmapped severity — default applied"**;
- detections with the events they fired on and their safe-subset hits;
- per-event results;
- warnings.

`python cli.py validate --source <name>` re-runs stages 1–5 in memory. It
reports **drift** if the report on disk no longer matches a fresh run, for
example after a knowledge or config change. It writes only the audit line.

## Inputs

| Path | What | Who changes it |
|---|---|---|
| `config/gray_schema.yaml` | The field contract | Security review only |
| `config/severity_mapping.yaml` | Vendor → Gray severity | Detection engineering |
| `config/sources_registry.yaml` | Source catalogue, coverage ownership, `live_pull_authorised` | Security engineering (via PR) |
| `config/env_catalog.yaml` | Locations, SIEM index names, fixed per-source values, query dialect. **No secrets.** | Platform |
| `knowledge/<family>.yaml` | Transports, auth plus human steps, gotchas, field hints, status rules, starter detections, health defaults | Knowledge curator rota |
| `knowledge/catalog/*.yaml` | Product catalogue (fingerprints, setup steps, key fields, gotchas), transport playbooks, format and category defaults | Knowledge curator rota; promote proven entries to curated files |
| `fixtures/*.jsonl` | Sanitised sample events with `_fixture` tags (`safe`, `expect`) | Whoever onboards the source |
| `templates/**/*.j2` | Pinned output templates | Reviewed changes only |

## Handover: implemented vs documented-only

**Implemented and tested** (`pytest -q`: 426 tests):
- all 8 stages, the orchestrator, and the CLI (`list`, `onboard`, `validate`, `audit`);
- seven knowledge families and seven fixture sources, which onboard end-to-end;
- the interactive wizard (`python cli.py interactive`): conversational onboarding with live validation; config changes emitted as `proposal/`, never written to `config/`. It identifies the product by name or by auto-detection from pasted lines;
- the source catalogue (90 products, 22 transport playbooks), wire-format detection and decoding (JSON, CEF, LEEF, syslog variants, key=value), and catalogue-backed sources (`cyberark_vault`);
- the integration guide in every integration, `cli.py catalog`, `detect`, `guide` and the `setup` walk-through;
- the Wazuh target: rules XML, `<localfile>`, Vector pipeline and logtest expectations, checked against Sigma on every fixture event;
- three refusal paths, live-pull refusal, and degraded discovery;
- the output allowlist, the zero-network guarantee, and deterministic output;
- Vector VRL and pySigma-pipeline parser templates.

**Documented, not built:**

| Item | Where documented | Why deferred |
|---|---|---|
| Live-pull authorisation flow (short-lived run-time token) | `docs/source_onboarding_guide.md` §6 | Out of scope this build; no production connections allowed |
| Automatic branch and PR creation | `docs/source_onboarding_guide.md` §3 | The reviewer does the git step; the agent produces PRs, not deployments |
| Auto-merge | none | Explicit non-goal |
| Running `parser.vrl` in Vector in CI | PR reviewer checklist | No Vector binary in this environment; the reference executor stands in |
| Free-form, model-generated parsers | none | Templates plus plan only, for reviewability and determinism |
| Detection tuning against real SIEM data | PR reviewer checklist | Needs production data |
| Curated knowledge files for catalogue products | `knowledge/catalog/` headers | Catalogue entries are draft until a source is onboarded and reviewed |
| Parsing CSV, CLF, W3C and Windows XML in the normalised path | guide (native path) | Native Wazuh decoders cover them; convert in Vector if Gray normalisation is needed |
| Onboarding a source with no fixture and no live pull | `docs/source_onboarding_guide.md` §5 | A human workflow, not agent-built |

**Known limitations**
- The Wazuh XML has been checked by the built-in evaluator, not loaded into a real Wazuh manager. Run `wazuh-logtest` on `wazuh/logtest_events.jsonl` before enabling. In particular, check that Gray field names such as `action` and `status` decode as ordinary JSON fields on your Wazuh version.
- The `admin_portal` fixture is a placeholder modelled on a typical admin audit log, and the `cyberark_vault` fixture is a placeholder modelled on CyberArk's ArcSight CEF translator. Replace both with sanitised real events and re-run.
- Catalogue setup steps and fingerprints are draft knowledge written from vendor documentation conventions, not verified against every product version. Message codes, menu paths and CEF field labels in particular must be confirmed by the source admin; the guide says so in phase 1.
- The VRL decoders (`parse_cef`, `parse_syslog`, `parse_key_value`, the LEEF regex) have not been run in Vector. The Python decoders mirror their documented behaviour. RFC 3164 syslog has no year: the reference parser assumes 2026, Vector uses the current year.
- Expected event rates are per-family defaults, not measurements. Tune them after one week of production volume.
- `siem.query_dialect` in `env_catalog.yaml` is a placeholder (`spl`) until the SIEM backend is confirmed.
- Parse-plan candidates are pruned to paths seen in the fixtures, so a vendor field that never appears in a fixture is not mapped. Keep fixtures representative.
- When a list is read by index (e.g. `sourceIPs.0`), the whole list is also kept under `unmapped`, so nothing past the first element is lost.
