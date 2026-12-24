# Fixtures

Small, realistic, **non-secret** sample events, one JSON object per line. All IPs
are RFC 5737 documentation ranges or private ranges; all account ids, user ids
and domains are placeholders (`*.gray.example`, `111111111111`).

## Raw (non-JSON) fixtures

Sources that do not emit JSON (CEF, LEEF, syslog, key=value) keep each line exactly
as captured, wrapped so it can carry the tag:

```json
{"_raw": "<134>Nov  3 08:00:01 vault01 CEF:0|Cyber-Ark|Vault|...", "_fixture": {"safe": true, "expect": []}}
```

The loader decodes `_raw` with the source's `raw_format` (from its knowledge or
catalogue entry) before any stage sees it. `cyberark_vault_sample.jsonl` is the
example; it is a PLACEHOLDER modelled on CyberArk's ArcSight CEF translator.

## The `_fixture` tag

Every event carries a `_fixture` object. It is test metadata, not vendor data:
the parser strips it before mapping, and it never reaches generated output.

```json
"_fixture": {"safe": false, "expect": ["cf_waf_sqli_blocked"], "note": "..."}
```

| key      | meaning |
|----------|---------|
| `safe`   | `true` = part of the **safe subset**. Every generated detection must stay silent on it (zero false positives). |
| `expect` | Detection ids that must fire on this event. Each detection must have at least one positive. |
| `note`   | Why the event is here (e.g. a deliberate severity gap or unmapped field). |

## Deliberate gaps

| fixture | gap | exercises |
|---------|-----|-----------|
| `cloudflare_waf_sample.jsonl` | `Action` = `skip`, `jschallenge` | unmapped severity → default applied |
| `aws_cloudtrail_sample.jsonl` | `DescribeInstances`; ConsoleLogin failure without `errorCode` | source default severity; status derivation |
| `kubernetes_sample.jsonl` | verb `deletecollection`; no host field | unmapped severity; static host from env_catalog |
| `custom_service_sample.jsonl` | `ts` epoch ms, `lvl`, `uid`, `op`, `result`, `amount_kobo`… | generic aliasing, `unmapped.*` passthrough, `ERR`/`notice` severities |
| `okta_sample.jsonl` | no host field | static host from env_catalog |
| `admin_portal_sample.jsonl` | **PLACEHOLDER** modelled on a typical admin audit log; nested `event`/`actor`/`client`; level `notice` | web_app_security hints, unmapped severity; replace with sanitised real events |
