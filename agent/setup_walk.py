"""Interactive integration walk-through: `python cli.py setup --source <name>`.

Walks the integration guide (agent/guide_gen.py) one step at a time: what to do, who
owns it, the exact commands. You answer done, skip, back or quit. Progress is recorded
in the audit log (stage `setup`, one line per answered step), the only file the agent may
write outside the integration directory, so a later run resumes where you stopped.

For the wazuh-logtest step it can check results: paste the rule ids wazuh-logtest
reported for each line, and it compares them with the ids the generator's own rule check
expects.

The agent runs nothing itself. Commands are printed for the owners of each system to run.
"""
from __future__ import annotations

import hashlib
import uuid
from typing import Any

from agent import audit, guide_gen, intake, orchestrator
from agent.wizard import Aborted, ConsoleIO, IO


def _key(step: dict) -> str:
    return hashlib.sha256(step["text"].encode("utf-8")).hexdigest()[:12]


def progress(source_name: str, audit_path=None) -> dict[str, str]:
    """{step_id: outcome} from earlier walk-throughs, for steps whose text is unchanged."""
    out: dict[str, str] = {}
    for r in audit.read_all(audit_path):
        if r["stage"] == "setup" and r["source"] == source_name and r["details"].get("step"):
            out[f"{r['details']['step']}:{r['details'].get('key')}"] = r["details"].get("result", "done")
    return out


def build_model(source_name: str) -> dict[str, Any]:
    """Guide model from an in-memory preview (writes nothing, audits nothing)."""
    artefacts = orchestrator.preview(source_name)
    if not artefacts["validation"].passed:
        raise ValueError(f"{source_name}: validation fails ({artefacts['validation'].failures[0]}); "
                         f"fix it with `python cli.py onboard --source {source_name}` first")
    if not artefacts.get("wazuh"):
        raise ValueError("the integration guide needs siem.platform: wazuh in config/env_catalog.yaml")
    entry, disc = artefacts["source"], artefacts["discovery"]
    return guide_gen.build(product=orchestrator.product_for(entry, disc), source=entry, discovery=disc,
                           artefacts=artefacts)


class Walk:
    def __init__(self, io: IO, source_name: str, *, audit_path=None, restart: bool = False):
        self.io, self.name, self.audit_path, self.restart = io, source_name, audit_path, restart
        self.run_id = uuid.uuid4().hex[:12]

    def log(self, step: dict, result: str, **extra: Any) -> None:
        outcome = "failed" if result == "failed" else "ok"
        audit.log_event("setup", self.name, outcome,
                        extra.pop("reason", None) if outcome == "failed" else None,
                        {"step": step["id"], "key": _key(step), "result": result, "owner": step["owner"], **extra},
                        run_id=self.run_id, path=self.audit_path)

    def ask(self, prompt: str, choices: tuple[str, ...]) -> str:
        while True:
            ans = self.io.ask(prompt).strip().lower()
            if ans in ("quit", "exit"):
                return "q"
            if ans[:1] in choices and ans:
                return ans[:1]
            self.io.say(f"  ! answer one of: {', '.join(choices)}")

    def check_logtest(self, step: dict) -> bool:
        ok = True
        self.io.say("  For each line, paste the rule id(s) wazuh-logtest reported (comma-separated), or blank to skip.")
        for e in step["expectations"]:
            raw = self.io.ask(f"  line {e['index']} ({e['action']}), expected {', '.join(map(str, e['rule_ids']))}: ").strip()
            if raw.lower() in ("quit", "exit"):
                raise Aborted("quit")
            if not raw:
                continue
            got = {int(x) for x in raw.replace(" ", ",").split(",") if x.strip().isdigit()}
            want = set(e["rule_ids"])
            if got == want:
                self.io.say("    match")
            else:
                ok = False
                missing, extra = sorted(want - got), sorted(got - want)
                self.io.say(f"    MISMATCH: missing {missing or '-'}, unexpected {extra or '-'}")
                if len(want) > 1 and got == {min(want)}:
                    self.io.say("    Only the base rule fired: check phase 2 of logtest decoded the Gray field names "
                                "(action, status, ...), and that the rules file is loaded.")
        return ok

    def run(self) -> dict[str, int]:
        model = build_model(self.name)
        steps = guide_gen.steps(model)
        prior = {} if self.restart else progress(self.name, self.audit_path)
        self.io.say(f"Integration walk-through: {self.name} ({model['product_label']})")
        self.io.say(f"Path: {model['path']} via {model['transport']['title']}. "
                    f"{len(steps)} steps in {len(model['phases'])} phases. The agent runs nothing; you do each step.")
        if model["unresolved"]:
            self.io.say(f"Still to decide: {', '.join(model['unresolved'])} (shown as <name>).")
        already = [s for s in steps if prior.get(f"{s['id']}:{_key(s)}") in ("done", "skipped")]
        if already:
            self.io.say(f"Resuming: {len(already)} step(s) already answered in an earlier session "
                        "(use --restart to go through all of them again).")
        self.io.say("Answer d = done, s = skip, b = back, q = quit.")

        counts = {"done": 0, "skipped": 0, "failed": 0}
        i, phase = 0, None
        while i < len(steps):
            st = steps[i]
            if prior.get(f"{st['id']}:{_key(st)}") in ("done", "skipped") and not self.restart:
                i += 1
                continue
            if st["phase"] != phase:
                phase = st["phase"]
                self.io.say("")
                self.io.say(f"== Phase {st['phase']}: {st['phase_title']} (owner: {st['owner']}) ==")
            self.io.say(f"[{i + 1}/{len(steps)}] {st['id']} {st['text']}")
            for c in st["commands"]:
                for line in c.split("\n"):
                    self.io.say(f"      {line}")
            ans = self.ask("  d/s/b/q: ", ("d", "s", "b", "q"))
            if ans == "q":
                break
            if ans == "b":
                i = max(0, i - 1)
                prior.pop(f"{steps[i]['id']}:{_key(steps[i])}", None)
                phase = None
                continue
            result = "done" if ans == "d" else "skipped"
            if ans == "d" and st["kind"] == "logtest":
                check = self.ask("  Check the logtest results now? (y/n): ", ("y", "n"))
                if check == "y" and not self.check_logtest(st):
                    result = "failed"
                    self.io.say("  Recorded as failed. Fix the mismatch, then re-run setup to retry this step.")
            self.log(st, result, **({"reason": "wazuh-logtest results differ from the expected rule ids"}
                                    if result == "failed" else {}))
            prior[f"{st['id']}:{_key(st)}"] = result
            counts[result] += 1
            i += 1

        still_open = sum(1 for s in steps if prior.get(f"{s['id']}:{_key(s)}") not in ("done", "skipped"))
        self.io.say("")
        self.io.say(f"This session: {counts['done']} done, {counts['skipped']} skipped, {counts['failed']} failed. "
                    f"{still_open} step(s) still open.")
        counts["open"] = still_open
        if sum(counts.values()) - still_open:
            self.io.say(f"Progress is in the audit log: python cli.py audit --source {self.name}")
        return counts


def run_setup(source_name: str, io: IO | None = None, *, audit_path=None, restart: bool = False):
    io = io or ConsoleIO()
    try:
        return Walk(io, source_name, audit_path=audit_path, restart=restart).run()
    except intake.IntakeRefusal as exc:
        io.say(f"REFUSED: {exc.reason}")
        return None
    except ValueError as exc:
        io.say(f"Cannot build the guide: {exc}")
        return None
    except (Aborted, KeyboardInterrupt):
        io.say("")
        io.say("Stopped. Answered steps are saved in the audit log.")
        return None
