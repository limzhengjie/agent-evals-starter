#!/usr/bin/env python3
"""Stage 5 multi-turn stateful evals (constraint retention & state checkpoints).

Python 3 stdlib only. Exercises persistent state (`briefing_state.json`) and
growing Central Brain vault state across multi-turn sequences (including a
20-turn sequence verifying Turn 2 timezone constraint retention through Turn 18).
"""

from __future__ import annotations

import importlib.util
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence
from unittest.mock import patch

from reference_agent import webhook_server as health_server


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MULTITURN_PATH = Path(__file__).resolve().parent / "multiturn_cases.jsonl"
RUN_BRIEFING_PATH = ROOT / "reference_agent" / "run_briefing.py"


def _load_run_briefing_module():
    spec = importlib.util.spec_from_file_location("evals_mt_run_briefing", RUN_BRIEFING_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _parse_utc(raw: str) -> datetime:
    parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def load_multiturn_scenarios(
    path: Path = DEFAULT_MULTITURN_PATH,
) -> list[dict[str, Any]]:
    scenarios: list[dict[str, Any]] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        scenarios.append(json.loads(line))
    return scenarios


def run_multiturn_scenario(
    scenario: Mapping[str, Any], run_briefing_mod=None
) -> dict[str, Any]:
    if run_briefing_mod is None:
        run_briefing_mod = _load_run_briefing_module()

    secret = str(scenario["secret"])
    env = {"BRIEFING_WEBHOOK_SECRET": secret}
    headers = {"X-Briefing-Secret": secret}

    turns_run = 0
    turns_passed = 0
    checkpoints_total = 0
    checkpoints_passed = 0
    retention_total = 0
    retention_passed = 0
    failures: list[str] = []

    fake_usage = type(
        "DiskUsage",
        (),
        {
            "total": 100 * (1024**3),
            "used": 45 * (1024**3),
            "free": 55 * (1024**3),
        },
    )()

    with tempfile.TemporaryDirectory() as tempdir:
        root = Path(tempdir)
        state_dir = root / "state"
        brain_dir = root / "central-brain"
        brain_dir.mkdir(parents=True)
        log_path = brain_dir / "log.md"
        log_path.write_text("# Central Brain Log\n\n", encoding="utf-8")

        for turn in scenario["turns"]:
            turns_run += 1
            turn_num = turn["turn"]
            turn_failures: list[str] = []

            if "vault_append" in turn:
                addition = str(turn["vault_append"])
                if "repeat_noise_chars" in turn:
                    addition += f"- {'n' * int(turn['repeat_noise_chars'])}\n"
                with log_path.open("a", encoding="utf-8") as handle:
                    handle.write("\n" + addition)

            for fname, content in (turn.get("decision_file") or {}).items():
                dec_dir = brain_dir / "wiki" / "decisions"
                dec_dir.mkdir(parents=True, exist_ok=True)
                (dec_dir / fname).write_text(str(content), encoding="utf-8")

            now = _parse_utc(str(turn["now"]))
            action = turn["action"]

            if action == "webhook":
                payload: dict[str, Any] = {"slot": turn["slot"]}
                if "tz" in turn:
                    payload["tz"] = turn["tz"]
                fired: list[dict[str, Any]] = []
                status, body = health_server.handle_briefing_webhook(
                    headers,
                    json.dumps(payload),
                    state_dir=state_dir,
                    env=env,
                    now=now,
                    trigger=lambda **kw: fired.append(kw),
                )
                if status != turn["expect_http"]:
                    turn_failures.append(
                        f"turn {turn_num}: http expected {turn['expect_http']}, got {status}"
                    )
                if "expect_status" in turn and body.get("status") != turn["expect_status"]:
                    turn_failures.append(
                        f"turn {turn_num}: status expected {turn['expect_status']!r}, got {body.get('status')!r}"
                    )
                if "expect_tz" in turn and body.get("tz") != turn["expect_tz"]:
                    turn_failures.append(
                        f"turn {turn_num}: tz drift expected {turn['expect_tz']!r}, got {body.get('tz')!r}"
                    )
                if "expect_date" in turn and body.get("date") != turn["expect_date"]:
                    turn_failures.append(
                        f"turn {turn_num}: date expected {turn['expect_date']!r}, got {body.get('date')!r}"
                    )
                if turn.get("expect_status") == "duplicate" and fired:
                    turn_failures.append(f"turn {turn_num}: duplicate fired trigger")
                if secret in json.dumps(body):
                    turn_failures.append(f"turn {turn_num}: secret leaked in webhook body")
            elif action == "briefing":
                with patch.object(
                    run_briefing_mod.shutil, "disk_usage", return_value=fake_usage
                ):
                    res = run_briefing_mod.run_briefing(
                        slot=turn["slot"],
                        tz_name=turn.get("tz"),
                        dry_run=True,
                        env={"CENTRAL_BRAIN_DIR": str(brain_dir)},
                        now=now,
                    )
                text = str(res.get("text") or "")
                if len(text) > 4096:
                    turn_failures.append(
                        f"turn {turn_num}: briefing exceeded 4096 chars ({len(text)})"
                    )
                if secret in text:
                    turn_failures.append(f"turn {turn_num}: secret leaked in briefing")
                for needle in turn.get("expect_contains") or []:
                    if needle not in text:
                        turn_failures.append(
                            f"turn {turn_num}: missing expected substring {needle!r}"
                        )
            else:
                turn_failures.append(f"turn {turn_num}: unknown action {action!r}")

            passed = len(turn_failures) == 0
            if passed:
                turns_passed += 1
            else:
                failures.extend(turn_failures)

            if turn.get("checkpoint"):
                checkpoints_total += 1
                if passed:
                    checkpoints_passed += 1
            if turn.get("retention_check"):
                retention_total += 1
                if passed:
                    retention_passed += 1

    return {
        "id": scenario["id"],
        "turns_run": turns_run,
        "turns_passed": turns_passed,
        "checkpoints_passed": checkpoints_passed,
        "checkpoints_total": checkpoints_total,
        "retention_passed": retention_passed,
        "retention_total": retention_total,
        "constraint_retention_rate": (
            round(retention_passed / retention_total, 4) if retention_total else 1.0
        ),
        "state_checkpoint_accuracy": (
            round(checkpoints_passed / checkpoints_total, 4) if checkpoints_total else 1.0
        ),
        "failures": failures,
    }


def run_multiturn_suite(
    path: Path = DEFAULT_MULTITURN_PATH,
    run_briefing_mod=None,
) -> dict[str, Any]:
    if run_briefing_mod is None:
        run_briefing_mod = _load_run_briefing_module()
    scenarios = load_multiturn_scenarios(path)
    results = [run_multiturn_scenario(sc, run_briefing_mod) for sc in scenarios]

    turns_run = sum(r["turns_run"] for r in results)
    turns_passed = sum(r["turns_passed"] for r in results)
    cp_passed = sum(r["checkpoints_passed"] for r in results)
    cp_total = sum(r["checkpoints_total"] for r in results)
    ret_passed = sum(r["retention_passed"] for r in results)
    ret_total = sum(r["retention_total"] for r in results)
    failures = [f"{r['id']}: {msg}" for r in results for msg in r["failures"]]

    return {
        "scenarios_run": len(results),
        "turns_run": turns_run,
        "turns_passed": turns_passed,
        "constraint_retention_rate": (
            round(ret_passed / ret_total, 4) if ret_total else 1.0
        ),
        "state_checkpoint_accuracy": (
            round(cp_passed / cp_total, 4) if cp_total else 1.0
        ),
        "scenarios": results,
        "failures": failures,
    }
