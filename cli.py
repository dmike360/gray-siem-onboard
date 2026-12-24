"""gray-siem-onboard CLI.

  python cli.py list                                   sources registry with intake status
  python cli.py onboard --source <name> [--live-pull]  generate output/integrations/<name>/
  python cli.py validate --source <name>               re-run validation, report drift
  python cli.py audit [--source <name>] [--tail N]     print the audit log
  python cli.py interactive                            guided onboarding: answer questions, paste samples
  python cli.py catalog [--search Q] [--category C]    products the agent knows how to integrate
  python cli.py detect --file F | --name Q             auto-detect a log source from samples or a name
  python cli.py guide --product ID | --file F | --source NAME [--path native|normalised]
                                                       step-by-step integration guide (prints, writes nothing)
  python cli.py setup --source NAME [--restart]        walk the guide step by step; progress in the audit log

There is deliberately no option for tokens, keys or passwords: the agent never
accepts credentials (invariant 1). --live-pull is refused in this build and
prints the provisioning route instead.

Exit codes: 0 success, 1 validation/generation failure, 2 refused or usage error.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from agent import audit, catalog, guide_gen, intake, orchestrator, setup_walk, wizard
from agent import formats as fmt

MAX_SAMPLE_LINES = 500


def _out(text: str = "") -> None:
    print(text)


def cmd_list(args, **paths) -> int:
    registry = intake.load_registry()
    rows = []
    for raw in registry["sources"]:
        name = raw["name"]
        try:
            entry = intake.load(name, audit_refusal=False)
            status = "ready"
            fixtures = "yes" if entry.fixtures else "no"
        except intake.IntakeRefusal as exc:
            status = f"refused ({exc.code}): {exc.reason}"
            fixtures = "yes" if raw.get("fixtures") else "no"
        rows.append((name, raw["family"], fixtures, "yes" if raw.get("live_pull_authorised") else "no", status))

    headers = ("source", "family", "fixture", "live pull", "intake")
    widths = [max(len(str(r[i])) for r in rows + [headers]) for i in range(4)]
    _out("  ".join(h.ljust(w) for h, w in zip(headers, widths)) + "  " + headers[4])
    for r in rows:
        _out("  ".join(str(c).ljust(w) for c, w in zip(r, widths)) + "  " + r[4])
    return 0


def cmd_onboard(args, output_root=None, audit_path=None) -> int:
    result = orchestrator.run(args.source, live_pull=args.live_pull, output_root=output_root, audit_path=audit_path)
    _out(f"source:  {result.source}")
    _out(f"run_id:  {result.run_id}")
    _out(f"stages:  {' -> '.join(result.stages) or '(none)'}")
    if result.status == "refused":
        _out(f"REFUSED: {result.reason}")
        if result.human_steps:
            _out("")
            _out("Live pull needs connectivity provisioned by humans first. Route to provisioning:")
            for i, step in enumerate(result.human_steps, 1):
                _out(f"  {i}. {step}")
            _out("")
            _out("Then set live_pull_authorised: true in config/sources_registry.yaml (reviewed PR).")
            _out("The token is supplied at run time only and is never stored. Until then, run without --live-pull.")
        return 2
    if result.status == "failed":
        _out(f"FAILED:  {result.reason}")
        if result.output_dir:
            _out(f"report:  {result.output_dir / 'validation_report.md'}")
        return 1
    _out(f"result:  completed (validation PASS, fixture_only: {str(result.fixture_only).lower()}"
         f"{', degraded_discovery: true' if result.degraded_discovery else ''})")
    _out(f"output:  {result.output_dir}")
    for f in result.files:
        _out(f"  {f}")
    _out("Next: review PR_DESCRIPTION.md, then raise the PR (the agent does not).")
    return 0


def cmd_validate(args, output_root=None, audit_path=None) -> int:
    outcome = orchestrator.revalidate(args.source, output_root=output_root, audit_path=audit_path)
    if outcome["status"] == "refused":
        _out(f"REFUSED: {outcome['reason']}")
        return 2
    report = outcome["report"]
    _out(f"source:  {args.source}")
    _out(f"result:  {'PASS' if report.passed else 'FAIL'}")
    _out(f"required-field coverage: {report.required_coverage_pct}%")
    for c in report.checks:
        _out(f"  [{'pass' if c.passed else 'FAIL'}] {c.name}: {c.detail}")
    for f in report.failures:
        _out(f"  failure: {f}")
    _out(f"unmapped fields: {len(report.unmapped_fields)}; unmapped severities: {len(report.unmapped_severities)}")
    _out(f"drift:   {outcome['drift'] or 'none (on-disk report matches a fresh run)'}")
    return 0 if report.passed else 1


def cmd_audit(args, output_root=None, audit_path=None) -> int:
    records = audit.read_all(audit_path)
    if args.source:
        records = [r for r in records if r["source"] == args.source]
    if args.tail:
        records = records[-args.tail:]
    if not records:
        _out("audit log is empty")
        return 0
    for r in records:
        line = f"{r['ts']}  {str(r['run_id'] or '-'):12}  {r['source']:22} {r['stage']:15} {r['outcome']:8}"
        if r["reason"]:
            line += f" {r['reason']}"
        _out(line)
    return 0


def cmd_interactive(args, output_root=None, audit_path=None) -> int:
    result = wizard.run_wizard(output_root=output_root, audit_path=audit_path)
    if result is None:
        return 2
    return 0 if result.status == "completed" else 1


def _read_samples(path: str) -> list[str]:
    """Sample lines from a local file the user names. Read only; never sent anywhere."""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return [l for l in text.splitlines() if l.strip()][:MAX_SAMPLE_LINES]


def cmd_catalog(args, output_root=None, audit_path=None) -> int:
    if args.search:
        rows = [s["product"] for s in catalog.search(args.search, limit=50)]
    else:
        rows = sorted(catalog.products().values(), key=lambda p: (p["category"], p["id"]))
    if args.category:
        rows = [p for p in rows if p["category"] == args.category]
    if not rows:
        _out("no matching products. Unknown products still work: python cli.py detect --file <samples>")
        return 1
    width = max(len(p["id"]) for p in rows)
    for p in rows:
        native = "native" if (catalog.transport(p["recommended_transport"]) or {}).get("kind") == "native" else "vector"
        _out(f"{p['id'].ljust(width)}  {p['category']:14} {native:7} {p.get('curation', 'draft'):8} "
             f"{p['vendor']} {p['product']}")
    _out("")
    _out(f"{len(rows)} product(s). Columns: id, category, recommended path, curation, name.")
    return 0


def _print_identification(result: dict) -> None:
    f = result["format"]
    _out(f"format:     {f['format']} ({f.get('description', f['format'])}), {int(f['confidence'] * 100)}% of lines"
         + ("" if f["onboardable"] else "  [detect only: use the native Wazuh path or convert first]"))
    if not result["candidates"]:
        _out("product:    not recognised by the catalogue (generic guidance by format is still available)")
        return
    for i, c in enumerate(result["candidates"], 1):
        p, ev = c["product"], c["evidence"]
        how = ", ".join(f"{k}={v}" for k, v in ev["fingerprint"].items() if k not in ("weight", "format"))
        _out(f"{'product:' if i == 1 else '':11} {i}. {p['id']}  {p['vendor']} {p['product']}  "
             f"[{c['confidence']}, {c['score']}]  matched {ev['lines_matched']}/{ev['lines']} lines on {how}")


def cmd_detect(args, output_root=None, audit_path=None) -> int:
    if args.name:
        hits = catalog.search(args.name)
        if not hits:
            _out(f"no product matches {args.name!r}. Paste sample lines to a file and run: python cli.py detect --file <file>")
            return 1
        for h in hits:
            p = h["product"]
            _out(f"{p['id']:32} {p['vendor']} {p['product']}  (match {h['score']})")
        top = hits[0]["product"]["id"]
    else:
        result = catalog.identify(_read_samples(args.file))
        _print_identification(result)
        top = result["candidates"][0]["product"]["id"] if result["candidates"] else None
    _out("")
    if top:
        _out(f"next:  python cli.py guide --product {top}      (step-by-step integration)")
        _out("       python cli.py interactive                 (generate parser, rules and PR)")
    else:
        _out("next:  python cli.py guide --file <file>          (generic steps for the detected format)")
    return 0


def cmd_guide(args, output_root=None, audit_path=None) -> int:
    try:
        if args.source:
            model = setup_walk.build_model(args.source)
        else:
            product, raw_format = None, None
            if args.product:
                product = catalog.get(args.product)
                if product is None:
                    hits = catalog.search(args.product)
                    if not hits:
                        _out(f"unknown product {args.product!r}; see python cli.py catalog")
                        return 2
                    product = hits[0]["product"]
            else:
                result = catalog.identify(_read_samples(args.file))
                _print_identification(result)
                _out("")
                product = result["candidates"][0]["product"] if result["candidates"] else None
                raw_format = result["format"]["format"] if result["format"]["onboardable"] else None
            model = guide_gen.build(product=product, path=args.path, transport_id=args.transport,
                                    raw_format=raw_format)
    except (guide_gen.GuideError, ValueError) as exc:
        _out(f"cannot build the guide: {exc}")
        return 1
    except intake.IntakeRefusal as exc:
        _out(f"REFUSED: {exc.reason}")
        return 2
    _out(guide_gen.render(model).rstrip("\n"))
    return 0


def cmd_setup(args, output_root=None, audit_path=None) -> int:
    counts = setup_walk.run_setup(args.source, audit_path=audit_path, restart=args.restart)
    if counts is None:
        return 2
    return 1 if counts["failed"] else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cli.py", description="gray-siem-onboard: PR-shaped SIEM integrations")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="show the sources registry and intake status")

    p = sub.add_parser("onboard", help="generate output/integrations/<source>/")
    p.add_argument("--source", required=True)
    p.add_argument("--live-pull", action="store_true",
                   help="request a live pull (refused in this build; prints the provisioning route)")

    p = sub.add_parser("validate", help="re-run validation for a source and report drift")
    p.add_argument("--source", required=True)

    p = sub.add_parser("audit", help="print the audit log")
    p.add_argument("--source")
    p.add_argument("--tail", type=int)

    sub.add_parser("interactive", help="guided onboarding: describe the solution, paste samples, review live")

    p = sub.add_parser("catalog", help="list the products the agent knows how to integrate")
    p.add_argument("--search")
    p.add_argument("--category")

    p = sub.add_parser("detect", help="auto-detect a log source from sample lines or a product name")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--file", help="local file with raw sample lines")
    g.add_argument("--name", help="vendor or product name")

    p = sub.add_parser("guide", help="print a step-by-step integration guide (writes nothing)")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--product", help="catalogue product id or name")
    g.add_argument("--file", help="local file with raw sample lines (auto-detects the product)")
    g.add_argument("--source", help="registered source: guide for its generated integration")
    p.add_argument("--path", choices=["native", "normalised"])
    p.add_argument("--transport", help="transport playbook id (see knowledge/catalog/_transports.yaml)")

    p = sub.add_parser("setup", help="walk a source's integration guide step by step")
    p.add_argument("--source", required=True)
    p.add_argument("--restart", action="store_true", help="ignore earlier progress in the audit log")
    return parser


COMMANDS = {"list": cmd_list, "onboard": cmd_onboard, "validate": cmd_validate, "audit": cmd_audit,
            "interactive": cmd_interactive, "catalog": cmd_catalog, "detect": cmd_detect, "guide": cmd_guide,
            "setup": cmd_setup}


def main(argv=None, *, output_root: Path | None = None, audit_path: Path | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    return COMMANDS[args.command](args, output_root=output_root, audit_path=audit_path)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
