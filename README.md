# Gray SIEM onboarding agent

An agent that turns a log source into a **tested, ready-to-review SIEM integration** for
Wazuh. Give it a product name or a few raw log lines. It identifies the source, plans the
integration step by step, and generates the parser, mappings, detections, Wazuh rules and
runbook as a pull-request-shaped folder.

It never deploys anything, never connects to your SIEM, and never holds credentials.
A person reviews the output and switches it on.

- **Any source:** a catalogue of 90 products (firewalls, EDR, identity, PAM, cloud, SaaS,
  servers, email, DNS), plus generic support for JSON, CEF, LEEF, syslog and key=value logs.
- **Tested output:** every detection must fire on its attack samples and stay silent on
  routine ones, and every Wazuh rule must match its Sigma rule on every sample event.
- **Offline and repeatable:** no network calls and no AI model calls when it runs. The same
  inputs give byte-identical files.

## Screenshots

Detect a product from raw log lines, and search the catalogue:

![Detect and catalogue](docs/screenshots/detect.png)

Generate an integration, see a duplicate source refused, and re-check the result:

![Onboard and validate](docs/screenshots/onboard.png)

The integration guide generated for each source, with an owner for each phase:

![Integration guide](docs/screenshots/guide.png)

<details>
<summary>The interactive wizard (long screenshot)</summary>

![Interactive wizard](docs/screenshots/wizard.png)

</details>

## Set up

Requirements: Python 3.10 or newer, and Git.

```bash
git clone https://github.com/dmike360/gray-siem-onboard.git
cd gray-siem-onboard
python -m venv .venv
.venv\Scripts\activate            # Windows
# source .venv/bin/activate       # macOS / Linux
pip install -e ".[dev]"
python -m pytest                  # 426 tests; takes a few minutes
```

The dependencies are PyYAML and Jinja2 (pytest for the tests). You do not need Wazuh or
Vector to run the agent, only to deploy what it generates.

## Use

Run everything from the project root.

### Try it with the bundled samples

```bash
python cli.py list                                # sources and whether they can be onboarded
python cli.py onboard --source cyberark_vault     # writes output/integrations/cyberark_vault/
python cli.py validate --source cyberark_vault    # re-check, and report drift from the files on disk
python cli.py audit --tail 20                     # what the agent did, and why it refused things
```

### Find out how to integrate a product

```bash
python cli.py catalog --search firewall           # what it knows
python cli.py detect --file samples.log           # identify the format and product from raw lines
python cli.py guide --product fortinet_fortigate  # print the step-by-step plan (writes nothing)
python cli.py guide --file samples.log            # detect, then print the plan
```

If Wazuh can collect the product natively (Windows events, Cisco ASA, Microsoft 365, AWS),
the guide recommends that path and gives the `ossec.conf` block.

### Onboard your own source

```bash
python cli.py interactive
```

The wizard asks what you are onboarding (type a name, or `detect` and paste lines), masks
anything that looks like a secret, proposes the field mapping, and asks which lines are
attacks. It previews the result and writes nothing until you confirm. Your config changes
are written to a `proposal/` folder with an `APPLY.md`, for you to review and apply.

### Walk the integration with your team

```bash
python cli.py setup --source cyberark_vault       # one step at a time; progress is saved
```

## What you get

```
output/integrations/<source>/
  PR_DESCRIPTION.md       summary, human steps, reviewer checklist
  INTEGRATION_GUIDE.md    seven phases with owners: source side, network, collector, Wazuh, verify
  parser.vrl              Vector parser: vendor event -> common schema
  field_mapping.yaml      severity_mapping.yaml
  detections/*.yml        2 to 4 tested Sigma rules
  validation_report.md    pass or fail, coverage, unmapped fields and severities
  runbook.md              for SOC analysts
  health_spec.yaml        expected rate and the "has this source gone quiet?" alert
  sample_events.jsonl
  wazuh/                  rules XML, agent <localfile> block, Vector pipeline, logtest inputs
```

## Bundled sources

| Source | Result |
|---|---|
| cloudflare_waf, aws_cloudtrail, kubernetes_audit, okta_system_log | onboards |
| gray_custom_service, admin_portal | onboards (in-house JSON services) |
| cyberark_vault | onboards from catalogue knowledge (CEF over syslog) |
| paystack_webhooks | refused on purpose: no sample data |
| marketing_dashboard | refused on purpose: duplicates Cloudflare coverage |

All sample events are made up. Company names, hosts and account ids are placeholders.

## Configure for your environment

| File | Set |
|---|---|
| `config/env_catalog.yaml` | log locations, collector host and port, owners, Wazuh rule-id blocks. **Never secrets.** |
| `config/sources_registry.yaml` | your sources, and which source owns which coverage |
| `config/severity_mapping.yaml` | vendor severity to common severity |
| `config/gray_schema.yaml` | the common field names every parser must use |
| `knowledge/` | per-product knowledge: transports, setup steps, gotchas, starter detections |

## Safety rules, enforced in code

1. No credentials are stored, read or accepted.
2. It writes only to `output/integrations/<source>/` and the audit log.
3. Anything untested fails the run.
4. Every generated file is listed in the PR description.
5. Unknown, duplicate or sample-less sources are refused, with a logged reason.
6. Unknown fields are kept and flagged, never dropped.
7. Unknown severities get a visible default.
8. No network calls.

## Limits

- The generated Vector config has not been run in Vector, and the Wazuh rules have not been
  loaded on a real manager. Run `vector vrl` and `wazuh-logtest` before enabling anything;
  the inputs and expected rule ids are in each `wazuh/` folder.
- Catalogue entries marked `draft` were written from general product knowledge. Confirm the
  setup steps against the vendor's documentation for your version.
- Expected event rates are defaults. Tune them after a week of real traffic.
- Live connection to sources is designed but not built.

## More

- [How it works](docs/how_it_works.md)
- [Source onboarding guide](docs/source_onboarding_guide.md)
- [Fixtures and tagging](fixtures/README.md)
