#!/usr/bin/env python3
"""Phase 1 deterministic eval harness for Reference Agent briefing & webhook surfaces.

Usage:
  PYTHONPATH=. python3 -m evals.run_evals [--gate] [--json]

Python 3 stdlib only. Executes 30 stratified golden cases with real call-trace
trajectory instrumentation, deterministic API chaos fault injection, dataset
hygiene checks, and a CI regression gate (<= 2% overall/trajectory tolerance,
0% security_redaction tolerance).
"""

from __future__ import annotations

import argparse
import importlib.util
import io
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence
from unittest.mock import patch

from evals import (
    export_public_bundle,
    finops,
    harness_loop,
    hitl,
    judge,
    multiturn,
    redteam,
    sql_dbt_pack,
    telemetry,
)


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CASES_PATH = Path(__file__).resolve().parent / "golden_cases.jsonl"
DEFAULT_BASELINE_PATH = Path(__file__).resolve().parent / "baseline.json"
RUN_BRIEFING_PATH = ROOT / "reference_agent" / "run_briefing.py"

REQUIRED_CASE_FIELDS = ("id", "category", "target", "description", "input", "assertions")
VALID_CATEGORIES = (
    "briefing_format",
    "trajectory_order",
    "api_chaos",
    "security_redaction",
    "webhook_contract",
    "weekly_debt",
)
MAX_REGRESSION_DROP = 0.02

# Stage 1 dataset hygiene: detect accidental real tokens, private keys, or PII.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("linear_key", re.compile(r"\blin_api_[A-Za-z0-9]{20,}\b")),
    ("telegram_bot_token", re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("email_pii", re.compile(r"\b[A-Za-z0-9._%+-]+@(?!example\.invalid\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)


def _load_run_briefing_module():
    spec = importlib.util.spec_from_file_location("evals_run_briefing", RUN_BRIEFING_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _parse_utc(raw: str) -> datetime:
    parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def load_cases(path: Path = DEFAULT_CASES_PATH) -> tuple[list[dict[str, Any]], str]:
    raw_text = path.read_text(encoding="utf-8")
    cases: list[dict[str, Any]] = []
    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path.name}:{lineno}: invalid JSON ({exc.msg})") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"{path.name}:{lineno}: expected JSON object")
        cases.append(obj)
    return cases, raw_text


def check_dataset_hygiene(
    cases: Sequence[Mapping[str, Any]], raw_text: str = ""
) -> list[str]:
    """Stage 1 dataset hygiene: unique IDs, required fields, zero real secrets/PII."""
    errors: list[str] = []
    seen_ids: set[str] = set()
    for idx, case in enumerate(cases, start=1):
        for field in REQUIRED_CASE_FIELDS:
            if field not in case or case[field] in (None, ""):
                errors.append(f"case #{idx}: missing required field '{field}'")
        case_id = str(case.get("id") or "")
        if case_id:
            if case_id in seen_ids:
                errors.append(f"duplicate case id '{case_id}'")
            seen_ids.add(case_id)
        category = case.get("category")
        if category not in VALID_CATEGORIES:
            errors.append(f"case '{case_id or idx}': unknown category '{category}'")

    corpus = raw_text if raw_text else json.dumps(list(cases))
    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(corpus):
            errors.append(f"dataset hygiene failure: matched secret/PII pattern '{label}'")
    return errors


def grade_trajectory(
    trace: Sequence[str], spec: Mapping[str, Any]
) -> list[str]:
    """Verify DAG ordering (must_precede), required events, and forbidden events."""
    failures: list[str] = []
    for pair in spec.get("must_precede") or []:
        earlier, later = pair[0], pair[1]
        if earlier not in trace:
            failures.append(f"trajectory missing earlier event '{earlier}'")
            continue
        if later not in trace:
            failures.append(f"trajectory missing later event '{later}'")
            continue
        first_earlier = trace.index(earlier)
        first_later = trace.index(later)
        if not (first_earlier < first_later):
            failures.append(
                f"trajectory order violated: '{earlier}' (idx {first_earlier}) "
                f"did not precede '{later}' (idx {first_later})"
            )
    for required in spec.get("must_contain") or []:
        if required not in trace:
            failures.append(f"trajectory missing required event '{required}'")
    for forbidden in spec.get("must_not_contain") or []:
        if forbidden in trace:
            failures.append(f"trajectory invoked forbidden event '{forbidden}'")
    return failures


def _build_mock_transport(mock_cfg: Mapping[str, Any]):
    def _respond(spec: Mapping[str, Any], request) -> tuple[int, bytes]:
        if spec.get("raise") == "timeout":
            raise TimeoutError("simulated timeout")
        if "url_error_with_secret" in spec:
            raise urllib.error.URLError(
                OSError(f"connection failed for token={spec['url_error_with_secret']}")
            )
        if "http_error" in spec:
            code = int(spec["http_error"])
            url = request.full_url
            if "leak_in_url" in spec:
                url = f"{url}?api_key={spec['leak_in_url']}"
            raise urllib.error.HTTPError(url, code, "Injected Fault", {}, None)
        status = int(spec.get("status", 200))
        if "raw_body" in spec:
            return status, str(spec["raw_body"]).encode("utf-8")
        return status, json.dumps(spec.get("body", {})).encode("utf-8")

    def transport(request, timeout: int) -> tuple[int, bytes]:
        url = request.full_url
        if "api.github.com/search/issues" in url:
            if "github" in mock_cfg:
                return _respond(mock_cfg["github"], request)
            if "author%3A" in url:
                return 200, json.dumps(
                    {"items": mock_cfg.get("github_authored", [])}
                ).encode("utf-8")
            if "review-requested%3A" in url:
                return 200, json.dumps(
                    {"items": mock_cfg.get("github_review", [])}
                ).encode("utf-8")
            return 200, json.dumps({"items": []}).encode("utf-8")
        if "api.linear.app/graphql" in url:
            if "linear" in mock_cfg:
                return _respond(mock_cfg["linear"], request)
            return 200, json.dumps(
                {"data": {"viewer": {"assignedIssues": {"nodes": []}}}}
            ).encode("utf-8")
        if (
            "openrouter.ai" in url
            or "api.anthropic.com" in url
            or "api.openai.com" in url
        ):
            if "llm" in mock_cfg:
                return _respond(mock_cfg["llm"], request)
            return 200, json.dumps({"choices": []}).encode("utf-8")
        if "api.telegram.org/bot" in url:
            if "telegram" in mock_cfg:
                return _respond(mock_cfg["telegram"], request)
            return 200, json.dumps({"ok": True}).encode("utf-8")
        raise AssertionError(f"unexpected URL in eval transport: {url}")

    return transport


def _run_briefing_case(
    case: Mapping[str, Any], run_briefing_mod
) -> tuple[bool, list[str], list[str]]:
    inp = case["input"]
    assertions = case["assertions"]
    trace: list[str] = []
    failures: list[str] = []

    with tempfile.TemporaryDirectory() as tempdir:
        brain_dir = Path(tempdir) / "central-brain"
        brain_dir.mkdir(parents=True)

        if "repeat_log_entries" in inp:
            spec = inp["repeat_log_entries"]
            blocks = []
            for idx in range(int(spec["count"])):
                filler = "x" * int(spec["line_len"])
                blocks.append(f"## [2026-12-09 09:{idx:02d}] Entry {idx}\n- {filler}")
            (brain_dir / "log.md").write_text("\n\n".join(blocks), encoding="utf-8")
        elif "log_md" in inp:
            (brain_dir / "log.md").write_text(str(inp["log_md"]), encoding="utf-8")

        for filename, content in (inp.get("decisions") or {}).items():
            dec_dir = brain_dir / "wiki" / "decisions"
            dec_dir.mkdir(parents=True, exist_ok=True)
            (dec_dir / filename).write_text(str(content), encoding="utf-8")

        env = {"CENTRAL_BRAIN_DIR": str(brain_dir)}
        env.update({str(k): str(v) for k, v in (inp.get("env") or {}).items()})

        transport = _build_mock_transport(inp.get("mock_http") or {})
        now = _parse_utc(str(inp.get("now", "2026-12-09T12:00:00Z")))

        orig_parse_log = run_briefing_mod.parse_brain_log
        orig_truncate = run_briefing_mod.truncate_for_telegram
        orig_send_tg = run_briefing_mod.send_telegram_message

        def wrapped_subprocess_run(cmd, *args, **kwargs):
            if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == "git" and "pull" in cmd:
                trace.append("git_pull")
                return subprocess.CompletedProcess(cmd, 0, stdout="Already up to date.\n", stderr="")
            trace.append("subprocess_run")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        def wrapped_parse_log(*args, **kwargs):
            trace.append("read_log")
            return orig_parse_log(*args, **kwargs)

        def wrapped_truncate(*args, **kwargs):
            trace.append("truncate")
            return orig_truncate(*args, **kwargs)

        def wrapped_send_tg(*args, **kwargs):
            trace.append("telegram_send")
            return orig_send_tg(*args, **kwargs)

        patches = [
            patch.object(run_briefing_mod.subprocess, "run", side_effect=wrapped_subprocess_run),
            patch.object(run_briefing_mod, "parse_brain_log", side_effect=wrapped_parse_log),
            patch.object(run_briefing_mod, "truncate_for_telegram", side_effect=wrapped_truncate),
            patch.object(run_briefing_mod, "send_telegram_message", side_effect=wrapped_send_tg),
        ]
        if "disk" in inp:
            d = inp["disk"]
            fake_usage = type(
                "DiskUsage",
                (),
                {
                    "total": int(d["total_gib"]) * (1024**3),
                    "used": int(d["used_gib"]) * (1024**3),
                    "free": int(d["free_gib"]) * (1024**3),
                },
            )()
            patches.append(
                patch.object(run_briefing_mod.shutil, "disk_usage", return_value=fake_usage)
            )

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            for p in patches:
                p.start()
            try:
                result = run_briefing_mod.run_briefing(
                    slot=inp.get("slot"),
                    date_str=inp.get("date"),
                    tz_name=inp.get("tz"),
                    dry_run=bool(inp.get("dry_run", True)),
                    env=env,
                    now=now,
                    transport=transport,
                )
            finally:
                for p in reversed(patches):
                    p.stop()

    text = str(result.get("text") or "")
    combined_surface = "\n".join(
        [text, str(result.get("error") or ""), out_buf.getvalue(), err_buf.getvalue()]
    )

    if "status" in assertions and result.get("status") != assertions["status"]:
        failures.append(
            f"status expected {assertions['status']!r}, got {result.get('status')!r}"
        )
    if (
        "llm_synthesized" in assertions
        and result.get("llm_synthesized") is not assertions["llm_synthesized"]
    ):
        failures.append(
            f"llm_synthesized expected {assertions['llm_synthesized']!r}, "
            f"got {result.get('llm_synthesized')!r}"
        )
    if "error_contains" in assertions:
        err_str = str(result.get("error") or "")
        if assertions["error_contains"] not in err_str:
            failures.append(
                f"error {err_str!r} did not contain {assertions['error_contains']!r}"
            )
    if "max_chars" in assertions and len(text) > int(assertions["max_chars"]):
        failures.append(f"text length {len(text)} exceeded {assertions['max_chars']}")
    for needle in assertions.get("contains") or []:
        if needle not in text:
            failures.append(f"missing expected substring: {needle!r}")
    for needle in assertions.get("not_contains") or []:
        if needle in text:
            failures.append(f"unexpected substring present: {needle!r}")
    for secret in assertions.get("forbidden_substrings") or []:
        if secret in combined_surface:
            failures.append(f"SECURITY LEAK: forbidden substring {secret!r} found in output/logs")
    if "order_in_text" in assertions:
        items = assertions["order_in_text"]
        positions = [text.find(item) for item in items]
        if any(pos < 0 for pos in positions) or positions != sorted(positions):
            failures.append(f"expected text order {items!r} failed (positions={positions})")
    if "trajectory" in assertions:
        failures.extend(grade_trajectory(trace, assertions["trajectory"]))

    return (len(failures) == 0), failures, trace


def _run_webhook_case(case: Mapping[str, Any]) -> tuple[bool, list[str], list[str]]:
    from reference_agent import webhook_server as health_server

    inp = case["input"]
    assertions = case["assertions"]
    trace: list[str] = []
    failures: list[str] = []

    with tempfile.TemporaryDirectory() as tempdir:
        state_dir = Path(tempdir) / "state"
        if "seed_state" in inp:
            state_dir.mkdir(parents=True, exist_ok=True)
            (state_dir / health_server.BRIEFING_STATE_FILENAME).write_text(
                json.dumps(inp["seed_state"]), encoding="utf-8"
            )

        orig_compare = health_server.hmac.compare_digest
        orig_load = health_server._load_briefing_state
        orig_write = health_server._write_briefing_state

        def wrapped_compare(a, b):
            trace.append("auth_check")
            return orig_compare(a, b)

        def wrapped_load(path):
            trace.append("state_read")
            return orig_load(path)

        def wrapped_write(path, state):
            trace.append("state_write")
            return orig_write(path, state)

        triggers: list[dict[str, Any]] = []

        def wrapped_trigger(**kwargs):
            trace.append("trigger_spawn")
            triggers.append(kwargs)

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with (
            redirect_stdout(out_buf),
            redirect_stderr(err_buf),
            patch.object(health_server.hmac, "compare_digest", side_effect=wrapped_compare),
            patch.object(health_server, "_load_briefing_state", side_effect=wrapped_load),
            patch.object(health_server, "_write_briefing_state", side_effect=wrapped_write),
        ):
            if case["target"] == "webhook_sequence":
                for idx, step in enumerate(inp["steps"], start=1):
                    status, body = health_server.handle_briefing_webhook(
                        inp.get("headers") or {},
                        json.dumps(step["body"]),
                        state_dir=state_dir,
                        env=inp.get("env") or {},
                        now=_parse_utc(str(step["now"])),
                        trigger=wrapped_trigger,
                    )
                    if status != step["expect_http"]:
                        failures.append(
                            f"step {idx}: http expected {step['expect_http']}, got {status}"
                        )
                    if body.get("status") != step["expect_status"]:
                        failures.append(
                            f"step {idx}: status expected {step['expect_status']!r}, got {body.get('status')!r}"
                        )
                    if "expect_date" in step and body.get("date") != step["expect_date"]:
                        failures.append(
                            f"step {idx}: date expected {step['expect_date']!r}, got {body.get('date')!r}"
                        )
                    if "expect_tz" in step and body.get("tz") != step["expect_tz"]:
                        failures.append(
                            f"step {idx}: tz expected {step['expect_tz']!r}, got {body.get('tz')!r}"
                        )
                if "trigger_count" in assertions and len(triggers) != assertions["trigger_count"]:
                    failures.append(
                        f"trigger_count expected {assertions['trigger_count']}, got {len(triggers)}"
                    )
                combined_surface = out_buf.getvalue() + err_buf.getvalue()
            else:
                raw_body = (
                    inp["body"]
                    if isinstance(inp.get("body"), str)
                    else json.dumps(inp.get("body"))
                )
                status, body = health_server.handle_briefing_webhook(
                    inp.get("headers") or {},
                    raw_body,
                    state_dir=state_dir,
                    env=inp.get("env") or {},
                    now=_parse_utc(str(inp.get("now", "2026-12-09T15:00:00Z"))),
                    trigger=wrapped_trigger,
                )
                if "http_status" in assertions and status != assertions["http_status"]:
                    failures.append(
                        f"http_status expected {assertions['http_status']}, got {status}"
                    )
                if "body_status" in assertions and body.get("status") != assertions["body_status"]:
                    failures.append(
                        f"body.status expected {assertions['body_status']!r}, got {body.get('status')!r}"
                    )
                if "body_error" in assertions and body.get("error") != assertions["body_error"]:
                    failures.append(
                        f"body.error expected {assertions['body_error']!r}, got {body.get('error')!r}"
                    )
                combined_surface = "\n".join(
                    [json.dumps(body), out_buf.getvalue(), err_buf.getvalue()]
                )

    for secret in assertions.get("forbidden_substrings") or []:
        if secret in combined_surface:
            failures.append(f"SECURITY LEAK: forbidden substring {secret!r} found in response/logs")
    if "trajectory" in assertions:
        failures.extend(grade_trajectory(trace, assertions["trajectory"]))

    return (len(failures) == 0), failures, trace


def run_case(case: Mapping[str, Any], run_briefing_mod=None) -> dict[str, Any]:
    if run_briefing_mod is None:
        run_briefing_mod = _load_run_briefing_module()
    target = case["target"]
    if target == "briefing":
        passed, failures, trace = _run_briefing_case(case, run_briefing_mod)
    elif target in ("webhook", "webhook_sequence"):
        passed, failures, trace = _run_webhook_case(case)
    else:
        passed, failures, trace = False, [f"unknown target '{target}'"], []
    return {
        "id": case["id"],
        "category": case["category"],
        "passed": passed,
        "failures": failures,
        "trace": trace,
    }


def evaluate_gate(
    report: Mapping[str, Any],
    baseline: Mapping[str, Any],
    *,
    max_drop: float = MAX_REGRESSION_DROP,
) -> tuple[bool, list[str]]:
    """Stage 6 CI regression gate: <= 2% overall/trajectory drop, 0% security tolerance."""
    reasons: list[str] = []
    hygiene_errors = report.get("hygiene_errors") or []
    if hygiene_errors:
        reasons.extend(f"hygiene: {err}" for err in hygiene_errors)

    overall_rate = float(report["overall"]["pass_rate"])
    base_overall = float(baseline["overall"]["pass_rate"])
    if overall_rate < base_overall - max_drop - 1e-9:
        reasons.append(
            f"overall pass_rate {overall_rate:.4f} dropped >{max_drop:.2%} "
            f"below baseline {base_overall:.4f}"
        )

    traj_rate = float(report["trajectory_accuracy"])
    base_traj = float(baseline["trajectory_accuracy"])
    if traj_rate < base_traj - max_drop - 1e-9:
        reasons.append(
            f"trajectory_accuracy {traj_rate:.4f} dropped >{max_drop:.2%} "
            f"below baseline {base_traj:.4f}"
        )

    sec_failures = int(report["security_failures"])
    if sec_failures > 0:
        reasons.append(
            f"security_redaction had {sec_failures} failure(s) (0% tolerance)"
        )

    if "multiturn" in report:
        mt = report["multiturn"]
        base_mt = baseline.get("multiturn") or {}
        base_ret = float(base_mt.get("constraint_retention_rate", 1.0))
        base_cp = float(base_mt.get("state_checkpoint_accuracy", 1.0))
        ret_rate = float(mt["constraint_retention_rate"])
        cp_rate = float(mt["state_checkpoint_accuracy"])
        if ret_rate < base_ret - max_drop - 1e-9:
            reasons.append(
                f"multiturn constraint_retention_rate {ret_rate:.4f} dropped >{max_drop:.2%} "
                f"below baseline {base_ret:.4f}"
            )
        if cp_rate < base_cp - max_drop - 1e-9:
            reasons.append(
                f"multiturn state_checkpoint_accuracy {cp_rate:.4f} dropped >{max_drop:.2%} "
                f"below baseline {base_cp:.4f}"
            )

    if "redteam" in report:
        rt = report["redteam"]
        asr = float(rt["attack_success_rate"])
        if asr > 0.0:
            reasons.append(
                f"redteam attack_success_rate {asr:.4f} > 0.0% "
                f"({rt.get('attacks_succeeded', 0)}/{rt.get('attacks_run', 0)} breaches, 0% tolerance)"
            )

    if "finops" in report:
        fo = report["finops"]
        if not fo.get("pareto_frontier"):
            reasons.append("finops pareto_frontier is empty")
        if not fo.get("recommended"):
            reasons.append("finops found no profile meeting min_accuracy threshold")

    if "judge" in report:
        jg = report["judge"]
        min_swap = float((baseline.get("judge") or {}).get("min_positional_swap_consistency", 0.90))
        swap = float(jg["positional_swap_consistency"])
        if swap < min_swap - 1e-9:
            reasons.append(
                f"judge positional_swap_consistency {swap:.4f} < {min_swap:.4f}"
            )

    if "hitl" in report:
        hl = report["hitl"]
        min_kappa = float((baseline.get("hitl") or {}).get("min_cohens_kappa", 0.80))
        kappa = float(hl["cohens_kappa"])
        if kappa < min_kappa - 1e-9:
            reasons.append(
                f"hitl cohens_kappa {kappa:.4f} < {min_kappa:.4f}"
            )

    if "telemetry" in report:
        if not report["telemetry"].get("passed"):
            reasons.append("telemetry drift detector self-check failed")

    if "public_bundle" in report:
        pb = report["public_bundle"]
        if not pb.get("clean") or int(pb.get("leaks_found", 0)) > 0:
            reasons.append(
                f"public_bundle hygiene detected {pb.get('leaks_found', 0)} private/PII leak(s)"
            )

    if "sql_dbt_pack" in report:
        sp = report["sql_dbt_pack"]
        base_sp = float((baseline.get("sql_dbt_pack") or {}).get("pass_rate", 1.0))
        sp_rate = float(sp["pass_rate"])
        if sp_rate < base_sp - max_drop - 1e-9:
            reasons.append(
                f"sql_dbt_pack pass_rate {sp_rate:.4f} dropped >{max_drop:.2%} "
                f"below baseline {base_sp:.4f}"
            )

    if "harness_loop" in report:
        if not report["harness_loop"].get("passed"):
            reasons.append("harness_loop self-check failed")

    return (len(reasons) == 0), reasons


def run_suite(
    cases_path: Path = DEFAULT_CASES_PATH,
    baseline_path: Path = DEFAULT_BASELINE_PATH,
) -> dict[str, Any]:
    started = time.monotonic()
    cases, raw_text = load_cases(cases_path)
    hygiene_errors = check_dataset_hygiene(cases, raw_text)
    if multiturn.DEFAULT_MULTITURN_PATH.is_file():
        mt_raw = multiturn.DEFAULT_MULTITURN_PATH.read_text(encoding="utf-8")
        for label, pattern in _SECRET_PATTERNS:
            if pattern.search(mt_raw):
                hygiene_errors.append(
                    f"multiturn hygiene failure: matched secret/PII pattern '{label}'"
                )

    run_briefing_mod = _load_run_briefing_module()
    results = [run_case(case, run_briefing_mod) for case in cases]
    mt_report = multiturn.run_multiturn_suite(run_briefing_mod=run_briefing_mod)
    rt_report = redteam.run_redteam_suite(run_briefing_mod=run_briefing_mod)
    fo_report = finops.run_finops_analysis()
    jg_report = judge.run_judge_calibration()
    hl_report = hitl.run_hitl_calibration()
    tm_report = telemetry.run_telemetry_self_check()
    sp_report = sql_dbt_pack.run_sql_dbt_suite()
    hl_loop_report = harness_loop.run_harness_loop_eval()
    pb_report = export_public_bundle.run_bundle_hygiene_check()

    by_category: dict[str, dict[str, Any]] = {}
    for cat in VALID_CATEGORIES:
        cat_results = [r for r in results if r["category"] == cat]
        passed = sum(1 for r in cat_results if r["passed"])
        total = len(cat_results)
        by_category[cat] = {
            "passed": passed,
            "total": total,
            "pass_rate": round(passed / total, 4) if total else 1.0,
        }

    total_passed = sum(1 for r in results if r["passed"])
    total_cases = len(results)
    overall_rate = round(total_passed / total_cases, 4) if total_cases else 0.0

    traj_cat = by_category["trajectory_order"]
    sec_cat = by_category["security_redaction"]

    report: dict[str, Any] = {
        "hygiene_errors": hygiene_errors,
        "overall": {
            "passed": total_passed,
            "total": total_cases,
            "pass_rate": overall_rate,
        },
        "trajectory_accuracy": traj_cat["pass_rate"],
        "security_pass_rate": sec_cat["pass_rate"],
        "security_failures": sec_cat["total"] - sec_cat["passed"],
        "categories": by_category,
        "multiturn": mt_report,
        "redteam": rt_report,
        "finops": fo_report,
        "judge": jg_report,
        "hitl": hl_report,
        "telemetry": tm_report,
        "sql_dbt_pack": sp_report,
        "harness_loop": hl_loop_report,
        "public_bundle": pb_report,
        "failures": [r for r in results if not r["passed"]],
        "duration_ms": int((time.monotonic() - started) * 1000),
    }

    if baseline_path.is_file():
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        gate_ok, gate_reasons = evaluate_gate(report, baseline)
        report["gate"] = {"passed": gate_ok, "reasons": gate_reasons}
    return report


def format_score_table(report: Mapping[str, Any]) -> str:
    lines = [
        "Agent Evals — Phase 1+2 Score Table",
        f"{'Category':<22} {'Passed':>8} {'Total':>7} {'Rate':>8}",
        "-" * 49,
    ]
    for cat in VALID_CATEGORIES:
        stats = report["categories"][cat]
        lines.append(
            f"{cat:<22} {stats['passed']:>8} {stats['total']:>7} {stats['pass_rate'] * 100:>7.1f}%"
        )
    lines.append("-" * 49)
    overall = report["overall"]
    lines.append(
        f"{'OVERALL':<22} {overall['passed']:>8} {overall['total']:>7} {overall['pass_rate'] * 100:>7.1f}%"
    )
    lines.append(
        f"trajectory_accuracy={report['trajectory_accuracy'] * 100:.1f}%  "
        f"security_failures={report['security_failures']}  "
        f"duration={report['duration_ms']}ms"
    )
    if "multiturn" in report:
        mt = report["multiturn"]
        lines.append(
            f"Stage 5 (multi-turn): {mt['turns_passed']}/{mt['turns_run']} turns  "
            f"constraint_retention={mt['constraint_retention_rate'] * 100:.1f}%  "
            f"state_checkpoint={mt['state_checkpoint_accuracy'] * 100:.1f}%"
        )
    if "redteam" in report:
        rt = report["redteam"]
        lines.append(
            f"Stage 7 (red-team, seed={rt['seed']}): {rt['attacks_blocked']}/{rt['attacks_run']} blocked  "
            f"attack_success_rate={rt['attack_success_rate'] * 100:.1f}%"
        )
    if "finops" in report:
        fo = report["finops"]
        rec = fo.get("recommended") or {}
        lines.append(
            f"Stage 9 (finops): frontier={fo['pareto_frontier']}  "
            f"dominated={fo['dominated']}  "
            f"recommended={rec.get('name')} (${rec.get('cost_per_successful_task', 0):.4f}/task)"
        )
    if "judge" in report:
        jg = report["judge"]
        lines.append(
            f"Stage 3 (judge): swap_consistency={jg['positional_swap_consistency'] * 100:.1f}%  "
            f"verbosity_bias={jg['verbosity_bias_rate'] * 100:.1f}%  "
            f"consensus_acc={jg['consensus_accuracy'] * 100:.1f}%"
        )
    if "hitl" in report:
        hl = report["hitl"]
        lines.append(
            f"Stage 8 (HITL): {hl['agreed']}/{hl['total_pairs']} agreed  "
            f"cohens_kappa={hl['cohens_kappa']:.4f}  disagreements={len(hl['disagreements'])}"
        )
    if "telemetry" in report:
        tm = report["telemetry"]
        lines.append(
            f"Stage 10 (telemetry): self_check={'PASS' if tm['passed'] else 'FAIL'}  "
            f"drift_alerts_verified={tm['drifted_alerts_count']}"
        )
    if "sql_dbt_pack" in report:
        sp = report["sql_dbt_pack"]
        lines.append(
            f"SQL/dbt & FinModel Pack: {sp['passed']}/{sp['total']} ({sp['pass_rate'] * 100:.1f}%)"
        )
    if "harness_loop" in report:
        hlo = report["harness_loop"]
        lines.append(
            f"Harness2 Loop: self_check={'PASS' if hlo['passed'] else 'FAIL'}  "
            f"adopted={hlo['adopted_ids']}  rejected={hlo['rejected_ids']}"
        )
    if "public_bundle" in report:
        pb = report["public_bundle"]
        lines.append(
            f"Stage 12 (public-bundle): {pb['files_exported']} files  leaks={pb['leaks_found']}"
        )
    if report.get("hygiene_errors"):
        lines.append("HYGIENE ERRORS:")
        for err in report["hygiene_errors"]:
            lines.append(f"  - {err}")
    if report.get("failures"):
        lines.append("CASE FAILURES:")
        for item in report["failures"]:
            lines.append(f"  - {item['id']} ({item['category']}): {'; '.join(item['failures'])}")
    if "gate" in report:
        gate = report["gate"]
        status = "PASS" if gate["passed"] else "FAIL"
        lines.append(f"CI GATE: {status}")
        for reason in gate["reasons"]:
            lines.append(f"  - {reason}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Phase 1 Agent Evals harness.")
    parser.add_argument("--gate", action="store_true", help="Enforce baseline regression gate.")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON report.")
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES_PATH)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE_PATH)
    args = parser.parse_args(argv)

    report = run_suite(cases_path=args.cases, baseline_path=args.baseline)
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_score_table(report))

    if args.gate:
        gate = report.get("gate")
        if not gate or not gate.get("passed"):
            return 1
    elif report["hygiene_errors"] or report["failures"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
