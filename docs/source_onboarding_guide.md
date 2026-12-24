# Source onboarding guide

This is the real-world workflow, walked through with `cloudflare_waf`. The agent
does the generation. People do the decisions, the connectivity and the git
step.

## 0. Don't know what it needs? Ask the agent

For any product, start with the catalogue and the integration guide:

```bash
python cli.py detect --name "cyberark"                 # or: --file samples.log (raw lines, any format)
python cli.py guide --product cyberark_pam_self_hosted
```

`detect --file` reads the lines locally and sends them nowhere. It reports the wire format
(JSON, CEF, LEEF, syslog, key=value, or detect-only formats such as Windows XML and Apache
access logs) and the best-matching products, with the evidence. `guide` prints the
step-by-step integration, with an owner for each phase. It writes nothing. If the product
has native Wazuh support (Windows eventchannel, remote syslog with built-in decoders, the
AWS, Microsoft 365, GitHub and GCP modules), the guide recommends that and gives the
`ossec.conf` snippet. Otherwise it gives the normalised path: Vector + `parser.vrl` ->
Gray schema -> Wazuh agent -> generated rules.

To build the integration PR, use the wizard (§4a): type the product, or `detect` and paste
the lines. Or register it by hand with `family: <catalogue id>` (§4).

### Example: CyberArk PAM to Wazuh

`cyberark_vault` is registered as a catalogue-backed source. Its family is the catalogue id
`cyberark_pam_self_hosted`, so it has no curated knowledge file. Its fixture holds raw CEF
lines.

```bash
python cli.py onboard --source cyberark_vault
python cli.py setup --source cyberark_vault
```

The integration includes `INTEGRATION_GUIDE.md`:

- **Source admin**: copy the Vault's ArcSight CEF translator and set
  `SyslogServerIP/Port/Protocol`, `SyslogTranslatorFile` and `SyslogMessageCodeFilter` in
  the Vault's `dbparm.ini`. Then restart the PrivateArk Server service.
- **Platform**: issue the collector's TLS certificate.
- **Network**: allow TCP 6514 from the Vault.
- **Platform**: deploy `wazuh/vector.toml`, a TLS socket listener with `parse_cef`.
- **SIEM admin**: install the rules and confirm each logtest line fires the listed ids.
- **SOC**: enable the four detections: Vault logon failure, safe member added, Vault user
  created, password retrieved.

`setup` asks done/skip/back/quit for each step and records answers in the audit log, so you
can stop and resume. At the logtest step you can paste the rule ids Wazuh reported, and it
checks them. Set the collector host in `config/env_catalog.yaml`
`sources.cyberark_vault.transport_params.collector` and re-run `onboard`, and the guide and
`vector.toml` fill it in everywhere.

## 1. Check the source is in the catalogue

```bash
python cli.py list
```

```
source               family               fixture  live pull  intake
cloudflare_waf       cloudflare           yes      no         ready
...
paystack_webhooks    payment_providers    no       no         refused (no_fixture_no_auth): no fixture and live pull not authorised
marketing_dashboard  generic_jsonl        no       no         refused (duplicate_coverage): all coverage tags already owned by other sources: edge_http_access (owned by cloudflare_waf)
```

`ready` means intake will accept the source. Anything refused is explained on
the same line. `list` never writes to the audit log.

If your source is missing, add it first (§4).

## 2. Generate the integration

```bash
python cli.py onboard --source cloudflare_waf
```

```
stages:  intake -> discover -> generate -> detections -> validate -> runbook -> health_spec -> pr_description -> write_output
result:  completed (validation PASS, fixture_only: true)
output:  .../output/integrations/cloudflare_waf
  PR_DESCRIPTION.md
  detections/cf_admin_path_challenged.yml
  detections/cf_attack_logged_not_blocked.yml
  detections/cf_waf_sqli_blocked.yml
  field_mapping.yaml
  health_spec.yaml
  parser.vrl
  runbook.md
  sample_events.jsonl
  severity_mapping.yaml
  validation_report.md
```

Exit codes: `0` completed, `1` validation or generation failed, `2` refused.

If validation fails, only `validation_report.md` is written. Its **Failures**
section names the event and field, for example
`event 1: missing required field(s) ['timestamp']`. Fix the fixture, knowledge
file or config, then re-run. Re-running replaces the directory, so no stale
files remain.

## 3. Review, then raise the PR

Read in this order:

1. **`PR_DESCRIPTION.md`**: the summary, the human provisioning steps, the files, and the reviewer checklist.
2. **`validation_report.md`**: confirm PASS and 100% required-field coverage. For `cloudflare_waf`, two vendor actions (`jschallenge`, `skip`) are listed under *unmapped severity — default applied* and got `medium`. Decide whether that is right, or add them to `config/severity_mapping.yaml` and regenerate.
3. **`unmapped.*` fields**: anything carrying PII or financial data must be masked at ingest before merge.
4. **`parser.vrl`**: run it in Vector. The agent's tests use a Python reference executor, not Vector.
   ```bash
   vector vrl --input sample_events.jsonl --program parser.vrl --print-object
   ```
5. **`detections/*.yml`**: check thresholds and false positives. Each rule's header says which fixture events it fired on.
6. **`runbook.md`** (SOC analyst): check the field dictionary, the example alerts and the silence section.

The agent never creates branches, commits or PRs. `output/` is gitignored so
stray runs never land; add the one integration explicitly:

```bash
git checkout -b onboard/cloudflare_waf
git add -f output/integrations/cloudflare_waf/
git commit -m "Onboard cloudflare_waf into SIEM (generated, reviewed)"
git push -u origin onboard/cloudflare_waf
```

Open the PR using `PR_DESCRIPTION.md` as the body. After merge, platform carries
out the provisioning steps it lists, and the SOC enables the detections and
health alerts.

To check later whether a merged integration still matches current config and
knowledge:

```bash
python cli.py validate --source cloudflare_waf
```

`drift:` tells you whether the on-disk report differs from a fresh run.

## 3a. Deploying to Wazuh

With `siem.platform: wazuh` (the current setting), each integration includes a
`wazuh/` directory, and `PR_DESCRIPTION.md` has a **Wazuh deployment** section.
After merge:

1. **Vector host**: copy `parser.vrl` and `wazuh/vector.toml` to `/etc/vector/gray/<source>/` and reload Vector. Sources that aren't a local file tail (S3, CloudWatch, APIs) get a placeholder source block that you must fill in.
2. **Wazuh agent** on the same host: add `wazuh/ossec_localfile.xml` inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`, then run `systemctl restart wazuh-agent`.
3. **Wazuh manager**: copy `wazuh/<source>_rules.xml` to `/var/ossec/etc/rules/`, then run `systemctl restart wazuh-manager`. This needs Wazuh 4.3+.
4. **Verify**: run `/var/ossec/bin/wazuh-logtest`, paste each line of `wazuh/logtest_events.jsonl`, and compare the result with the expected rule ids in `wazuh/README.md`.
5. **Silence**: create an OpenSearch Alerting monitor from `health_spec.yaml` `query_snippets.wazuh`, triggering on count 0 over the silence window.

Rule ids: each source owns a block of 100, set in `config/env_catalog.yaml`
(`sources.<name>.wazuh.rule_id_base`). Give every new source its own block.

### Example: the admin portal

`admin_portal` (family `web_app_security`) onboards today from a **placeholder**
fixture. To make it yours:

1. Replace `fixtures/admin_portal_sample.jsonl` with 5+ sanitised real events. Tag the attacks with `_fixture.expect` and the routine events with `safe: true`.
2. If your field names differ from the placeholder (`event.action`, `event.outcome`, `actor.id`, `client.ip`), add them to `field_hints` in `knowledge/web_app_security.yaml`.
3. Set the real log path in `config/env_catalog.yaml` (`sources.admin_portal.location`).
4. Run `python cli.py onboard --source admin_portal` and iterate until validation passes.

## 4a. Adding a new source interactively (recommended)

```bash
python cli.py interactive
```

The wizard walks through five steps and shows the consequences as you go:

1. **The solution**: name; the product, typed (searched in the catalogue) or auto-detected from pasted raw lines; transport (and, for syslog/HTTPS, the collector host and port); log location; owning team; description; and coverage tags. Press Enter at the product prompt to pick a knowledge family by hand instead. Tags already owned by another source are rejected at the prompt, because intake would refuse the source.
2. **Sample events**: paste 5+ lines in the product's format (JSON, CEF, LEEF, syslog, key=value), then a blank line. Lines pasted for detection can be reused. Invalid lines are ignored with a reason. Fields that look like secrets (passwords, tokens, session ids, `Bearer ...`, AWS keys) must be masked to `REDACTED` before you can continue.
3. **Field mapping**: the knowledge file's hints are applied first. For anything still missing, you pick a detected field by number or path, or give a fixed value (`=admin-portal-1`). This covers `host`, then `src_ip`, `user_id` and `action` (optional). You're also asked for the outcome and severity fields if none were found, and for a Gray severity for any vendor level the config doesn't know. Then you can map leftover fields (`vendor.path=schema_field`).
4. **Attack or routine**: for each line the wizard shows the normalised `action`, `status`, `user_id`, `src_ip` and severity, plus which starter detections fire. You answer `a` or `r`. For an attack nothing catches, it offers to create a rule from that event's `action` and `status`, and warns you if that rule would also match routine lines.
5. **Preview**: full validation and Wazuh rule checks run in memory. On FAIL, you choose to revisit the mapping, re-tag, paste new samples, or quit. On PASS, it asks before writing.

The result is a normal integration directory plus `proposal/`:

| File | Apply to |
|---|---|
| `proposal/fixtures/<name>_sample.jsonl` | `fixtures/` |
| `proposal/sources_registry.entry.yaml` | `config/sources_registry.yaml` (entry and coverage tags) |
| `proposal/env_catalog.entry.yaml` | `config/env_catalog.yaml` (location, fixed values, Wazuh rule block) |
| `proposal/severity_mapping.entry.yaml` | `config/severity_mapping.yaml` (only if you set a severity field or levels) |
| `proposal/knowledge/<family>.patch.yaml` | `knowledge/<family>.yaml` by hand, so its comments survive (field hints and new rules) |
| `proposal/knowledge/catalog/<id>.patch.yaml` | the product's entry in `knowledge/catalog/` (catalogue-backed sources only) |
| `proposal/APPLY.md` | the step-by-step instructions |

Apply them in the same PR, re-run `python cli.py onboard --source <name>`, and confirm
the output matches (the test suite checks that it does), then drop `proposal/`. The wizard
writes nothing until the final confirmation, and `quit` at any prompt stops cleanly.

To refresh an existing source (for example, to replace `admin_portal`'s placeholder
samples with real ones), run the wizard with the same name. Its current settings become
the defaults, and you paste the new samples.

## 4. Adding a new source by hand

1. **Registry entry** in `config/sources_registry.yaml`. Fill in every field.
   `name` must be lowercase letters, digits and underscores (it becomes a directory name).
   For a catalogue product with no curated knowledge file, set `family` (and `catalog_id`)
   to the catalogue id, `transport` to one of its transports, and `auth_method` to that
   transport's auth name (`python cli.py guide --product <id>` shows both).
   ```yaml
   - name: entra_signin
     family: identity_okta_entra
     transport: [entra_diagnostic_settings_eventhub]
     auth_method: entra_eventhub_managed_identity
     emits: [signin]
     fixtures: [fixtures/entra_signin_sample.jsonl]
     coverage_block: [workforce_identity_entra]
     live_pull_authorised: false
     parser_template: vector_vrl
     notes: Entra ID sign-in logs via Event Hub.
   ```
2. **Coverage**: add each new tag to the top-level `coverage` block with this source
   as `owner`. If every tag is already owned by another source, intake refuses
   the source as duplicate coverage. That is deliberate: ask whether it adds
   visibility.
3. **Fixture**: at least 5 sanitised events, one per line. Non-JSON lines are kept raw
   as `{"_raw": "<line>", "_fixture": {...}}` (see `fixtures/README.md`). Use RFC 5737 IPs and
   placeholder IDs, and include no secrets or real PII. Tag every event:
   ```json
   "_fixture": {"safe": false, "expect": ["okta_mfa_factor_deactivated"]}
   ```
   Include at least one positive for every starter detection, and at least two
   `safe: true` events that no detection should fire on.
4. **env_catalog**: add `siem_index`, `location`, `account_hint` and `owner_team`. Add
   `static_fields.host` if the events carry no host. **Never add secrets.**
5. **Knowledge**: if the family has no `knowledge/<family>.yaml`, the run still
   works with `degraded_discovery: true`, but mapping and detections will be
   generic. Curating the file is the real work (see §7).
6. Run `python cli.py onboard --source <name>` and iterate until validation passes.

## 5. Sources with no fixture and no live pull

The agent refuses these (`no_fixture_no_auth`), as with `paystack_webhooks`
today. This is a human workflow:

1. The source owner captures 5+ events from a test or sandbox mode (for Paystack, test-mode webhooks).
2. Security sanitises them (mask card data, emails and references) and adds the `_fixture` tags.
3. Add the file to `fixtures/` and its path to the registry entry, via a reviewed PR.
4. Onboard as normal. The output is marked `fixture_only: true`.

## 6. Live pull: documented, not built

`--live-pull` is refused in this build, even for sources with
`live_pull_authorised: true`:

```bash
python cli.py onboard --source cloudflare_waf --live-pull
```

```
REFUSED: live pull not authorised for this source (sources_registry.yaml live_pull_authorised: false)

Live pull needs connectivity provisioned by humans first. Route to provisioning:
  1. Platform-edge creates a scoped API token (Logs:Edit, Zone:Read) for the target zone, valid for 1 hour.
  ...
```

The intended flow for a future build:

1. Platform completes the knowledge file's human steps for the source's auth method.
2. A reviewed PR sets `live_pull_authorised: true` in the registry. This is a policy flag, not a credential.
3. At run time, the operator obtains a **short-lived** token from the approved issuer (for example STS or an Okta OAuth service app) and passes it through a mechanism that is never written to disk, config, shell history or the audit log.
4. The agent pulls a bounded sample over the source's documented transport only, then generates and validates exactly as in fixture mode, with `fixture_only: false`.
5. The token expires on its own. Nothing is persisted.

## 7. Curating knowledge (the moat)

A knowledge file is what turns generic output into correct output. Each
`knowledge/<family>.yaml` needs:

| Key | Requirement |
|---|---|
| `transport_options` | At least one, with `preferred` set |
| `auth_methods` | Each with `human_steps`. These become the PR's provisioning section. |
| `expected_event_types` | The vendor event types |
| `field_hints` | Gray field → ordered vendor paths. `static:<key>` means "take it from `env_catalog` `static_fields`". |
| `status_rules` | Either a value map or ordered rules (`equals`, `in`, `gte`, `exists`) |
| `known_gotchas` | At least 3. Quote any item containing `: `, or YAML parses it as a mapping and discovery rejects it. |
| `recommended_starter_detections` | At least 2 Sigma rules against **Gray** field names |
| `health_defaults` | `expected_events_per_min` and `silence_window_min` |

Good gotchas are specific and actionable, for example: "Console sign-in
failures have NO errorCode; the outcome is in `responseElements.ConsoleLogin`."
