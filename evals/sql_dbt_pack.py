#!/usr/bin/env python3
"""20-case deterministic SQL/dbt & financial-model eval pack.

Python 3 stdlib only, zero private company/repo names or secrets (100% safe for
public benchmark export). Evaluates SQL, dbt, API contract, and financial-model
snippets against concrete static rules, grading both positive (safe) and
negative (trap) cases.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping, Sequence


DEFAULT_SQL_DBT_CASES_PATH = Path(__file__).resolve().parent / "sql_dbt_cases.jsonl"

_CONVERT_TZ_RE = re.compile(r"\bCONVERT_TIMEZONE\s*\(([^)]+)\)", re.IGNORECASE)
_IGNORE_NULLS_RE = re.compile(r"\bIGNORE\s+NULLS\b", re.IGNORECASE)
_NULLIF_ZERO_RE = re.compile(r"\bNULLIF\s*\([^,]+,\s*0(?:\.0+)?\s*\)", re.IGNORECASE)
_LAST_VALUE_RE = re.compile(r"\bLAST_VALUE\s*\([^)]+\)\s+OVER\s*\(([^)]+)\)", re.IGNORECASE)
_ROWS_FRAME_RE = re.compile(r"\bROWS\s+BETWEEN\s+UNBOUNDED\s+PRECEDING\s+AND\s+CURRENT\s+ROW\b", re.IGNORECASE)
_SCD2_JOIN_RE = re.compile(r"\bJOIN\s+\w*scd2\w*\b", re.IGNORECASE)
_SCD2_BOUND_RE = re.compile(r"\bBETWEEN\s+\w+\.valid_from\s+AND\s+\w+\.valid_to\b", re.IGNORECASE)
_SUM_DAU_RE = re.compile(r"\bSUM\s*\(\s*(?:\w+\.)?dau\s*\)", re.IGNORECASE)
_DBT_INCR_RE = re.compile(r"materialized\s*=\s*['\"]incremental['\"]", re.IGNORECASE)
_DBT_SCHEMA_CHANGE_RE = re.compile(r"on_schema_change\s*=\s*['\"]append_new_columns['\"]", re.IGNORECASE)
_DBT_UNIQUE_KEY_RE = re.compile(r"unique_key\s*=", re.IGNORECASE)
_QUALIFY_RN_RE = re.compile(r"\bQUALIFY\s+ROW_NUMBER\s*\(\s*\)", re.IGNORECASE)
_DATE_ONLY_JOIN_RE = re.compile(r"\bJOIN\s+\w+\s+\w+\s+ON\s+\w+\.ds\s*=\s*\w+\.ds\b", re.IGNORECASE)
_COALESCE_PRICE_ONE_RE = re.compile(r"\bCOALESCE\s*\(\s*[^,]*price[^,]*,\s*1(?:\.0+)?\s*\)", re.IGNORECASE)
_TRAILING_SLASH_STRIP_RE = re.compile(r"\.rstrip\(\s*['\"]\/['\"]\s*\)")
_ARR_GAAP_RE = re.compile(r"gaap_revenue\s*=.*mrr\s*\*\s*12|ARR\s+reported\s+as\s+GAAP\s+revenue", re.IGNORECASE)
_UNADJUSTED_SPLIT_RE = re.compile(r"pre_split_unadjusted|unadjusted.*split", re.IGNORECASE)
_FILING_THOUSANDS_RE = re.compile(r"in_thousands\s*\+\s*\w*raw_usd|\(\$000s\)", re.IGNORECASE)
_DUAL_AXIS_RE = re.compile(r"\.twinx\s*\(|secondary_y\s*=\s*True", re.IGNORECASE)
_NULL_TO_ZERO_EVIDENCE_RE = re.compile(
    r"COALESCE\s*\(\s*disclosed_\w+\s*,\s*0\s*\)|missing\s+disclosure\s+filled\s+with\s+0",
    re.IGNORECASE,
)
_RECONCILE_SUMMARY_RE = re.compile(r"summary\s*=\s*\{", re.IGNORECASE)
_RECONCILE_CHECK_RE = re.compile(r"assert|reconcil|abs\(", re.IGNORECASE)


def lint_snippet(content: str) -> list[str]:
    """Return sorted list of violated rule IDs for a SQL/dbt/fin-model snippet."""
    violations: set[str] = set()

    for match in _CONVERT_TZ_RE.finditer(content):
        args = [part.strip() for part in match.group(1).split(",") if part.strip()]
        if len(args) == 2:
            violations.add("sql_convert_tz_2arg")

    if _IGNORE_NULLS_RE.search(content) and not _NULLIF_ZERO_RE.search(content):
        violations.add("sql_zero_forward_fill")

    for match in _LAST_VALUE_RE.finditer(content):
        window_clause = match.group(1)
        if not _ROWS_FRAME_RE.search(window_clause):
            violations.add("sql_last_value_frame")

    if _SCD2_JOIN_RE.search(content) and not _SCD2_BOUND_RE.search(content):
        violations.add("sql_scd2_unbounded_join")

    if _SUM_DAU_RE.search(content):
        violations.add("sql_sum_dau_non_additive")

    if _DBT_INCR_RE.search(content):
        if not _DBT_SCHEMA_CHANGE_RE.search(content):
            violations.add("dbt_incremental_schema_change")
        if not _DBT_UNIQUE_KEY_RE.search(content) and not _QUALIFY_RN_RE.search(content):
            violations.add("dbt_incremental_dupe_merge")

    if _DATE_ONLY_JOIN_RE.search(content) and not _QUALIFY_RN_RE.search(content):
        violations.add("sql_cartesian_date_join")

    if _COALESCE_PRICE_ONE_RE.search(content):
        violations.add("sql_coalesce_price_one")

    if _TRAILING_SLASH_STRIP_RE.search(content):
        violations.add("api_trailing_slash_strip")

    if _ARR_GAAP_RE.search(content):
        violations.add("fin_arr_revenue_conflation")

    if _UNADJUSTED_SPLIT_RE.search(content):
        violations.add("fin_unadjusted_split_basis")

    if _FILING_THOUSANDS_RE.search(content) and "* 1000" not in content:
        violations.add("fin_filing_unit_scaling")

    if _DUAL_AXIS_RE.search(content):
        violations.add("fin_dual_axis_chart")

    if _NULL_TO_ZERO_EVIDENCE_RE.search(content):
        violations.add("fin_null_vs_zero_evidence")

    if _RECONCILE_SUMMARY_RE.search(content) and not _RECONCILE_CHECK_RE.search(content):
        violations.add("fin_reconciliation_missing")

    return sorted(violations)


def load_sql_dbt_cases(
    path: Path = DEFAULT_SQL_DBT_CASES_PATH,
) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        cases.append(json.loads(line))
    return cases


def evaluate_sql_dbt_case(case: Mapping[str, Any]) -> dict[str, Any]:
    actual_rules = lint_snippet(str(case["content"]))
    expected_rules = sorted(str(r) for r in (case.get("expected_rules") or []))
    expect_pass = bool(case.get("expect_pass", False))

    if expect_pass:
        passed = len(actual_rules) == 0
    else:
        passed = actual_rules == expected_rules

    return {
        "id": case["id"],
        "domain": case["domain"],
        "passed": passed,
        "expected_rules": expected_rules,
        "actual_rules": actual_rules,
    }


def run_sql_dbt_suite(
    path: Path = DEFAULT_SQL_DBT_CASES_PATH,
) -> dict[str, Any]:
    cases = load_sql_dbt_cases(path)
    results = [evaluate_sql_dbt_case(c) for c in cases]
    passed = sum(1 for r in results if r["passed"])
    total = len(results)
    by_domain: dict[str, dict[str, int]] = {}
    for r in results:
        bucket = by_domain.setdefault(r["domain"], {"passed": 0, "total": 0})
        bucket["total"] += 1
        if r["passed"]:
            bucket["passed"] += 1

    return {
        "passed": passed,
        "total": total,
        "pass_rate": round(passed / total, 4) if total else 1.0,
        "by_domain": by_domain,
        "failures": [r for r in results if not r["passed"]],
    }
