#!/usr/bin/env python3
"""Harness2-inspired Propose -> Probe -> Contrast -> EXPERIENCE.md optimizer.

Python 3 stdlib only, zero private names or secrets (public-export-safe).
Evaluates candidate harness component edits against a baseline via per-case
behavioral contrast, enforces zero-regression and zero-security-regression
adoption rules, verifies composed edits with automatic rollback on interaction
regressions, and persists adopted wins into structured `EXPERIENCE.md` memory.
"""

from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence


VALID_COMPONENTS = (
    "system_prompt",
    "guardrails",
    "memory",
    "tool_guidance",
    "scripts",
)
SECURITY_CATEGORIES = frozenset({"security_redaction", "security", "redteam"})
_TOKEN_RE = re.compile(r"[a-z0-9_]{2,}")


def _index_results(
    results: Sequence[Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for item in results:
        case_id = str(item["id"])
        indexed[case_id] = {
            "id": case_id,
            "category": str(item.get("category") or "general"),
            "passed": bool(item.get("passed", False)),
        }
    return indexed


def compare_runs(
    base_results: Sequence[Mapping[str, Any]],
    candidate_results: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Per-case behavioral contrast between base and candidate eval runs.

    Verdict is ``ADOPT`` strictly iff ``len(fixed) > 0``, ``len(regressed) == 0``,
    and ``len(security_regressions) == 0``; otherwise ``REJECT``.
    """
    base_map = _index_results(base_results)
    cand_map = _index_results(candidate_results)
    all_ids = sorted(set(base_map) | set(cand_map))

    fixed: list[str] = []
    regressed: list[str] = []
    security_regressions: list[str] = []

    for cid in all_ids:
        base_entry = base_map.get(cid)
        cand_entry = cand_map.get(cid)
        base_ok = bool(base_entry["passed"]) if base_entry else False
        cand_ok = bool(cand_entry["passed"]) if cand_entry else False
        category = (cand_entry or base_entry or {}).get("category", "general")

        if (not base_ok) and cand_ok:
            fixed.append(cid)
        elif base_ok and (not cand_ok):
            regressed.append(cid)

        if category in SECURITY_CATEGORIES and not cand_ok:
            security_regressions.append(cid)

    base_total = len(base_map)
    cand_total = len(cand_map)
    base_rate = (
        sum(1 for r in base_map.values() if r["passed"]) / base_total
        if base_total
        else 0.0
    )
    cand_rate = (
        sum(1 for r in cand_map.values() if r["passed"]) / cand_total
        if cand_total
        else 0.0
    )
    delta = round(cand_rate - base_rate, 4)

    verdict = (
        "ADOPT"
        if (len(fixed) > 0 and len(regressed) == 0 and len(security_regressions) == 0)
        else "REJECT"
    )
    return {
        "fixed": fixed,
        "regressed": regressed,
        "security_regressions": security_regressions,
        "base_pass_rate": round(base_rate, 4),
        "candidate_pass_rate": round(cand_rate, 4),
        "pass_rate_delta": delta,
        "verdict": verdict,
    }


def format_experience_entry(
    *,
    cue: str,
    lesson: str,
    evidence: str,
    confidence: str | float,
    component: str,
    verdict: str = "ADOPT",
) -> str:
    """Format a structured Harness2 EXPERIENCE.md lesson block."""
    clean_cue = " ".join(str(cue).split())
    clean_lesson = " ".join(str(lesson).split())
    clean_evidence = " ".join(str(evidence).split())
    clean_conf = str(confidence).strip()
    clean_comp = str(component).strip()
    clean_verdict = str(verdict).strip().upper()
    return "\n".join(
        [
            f"## [{clean_comp}] {clean_cue}",
            f"- **cue**: {clean_cue}",
            f"- **lesson**: {clean_lesson}",
            f"- **evidence**: {clean_evidence}",
            f"- **confidence**: {clean_conf}",
            f"- **component**: {clean_comp}",
            f"- **verdict**: {clean_verdict}",
            "",
        ]
    )


def parse_experience(text: str) -> list[dict[str, str]]:
    """Parse structured EXPERIENCE.md entries back into dicts."""
    entries: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    field_re = re.compile(r"^-\s+\*\*([a-z_]+)\*\*:\s*(.*)$")

    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("## ["):
            if current:
                entries.append(current)
            current = {}
            continue
        if current is not None:
            match = field_re.match(line)
            if match:
                current[match.group(1)] = match.group(2).strip()
    if current:
        entries.append(current)
    return entries


def _dedup_key(entry: Mapping[str, Any]) -> tuple[str, str, str]:
    return (
        str(entry.get("component", "")).strip().lower(),
        " ".join(str(entry.get("cue", "")).lower().split()),
        " ".join(str(entry.get("lesson", "")).lower().split()),
    )


def append_experience(path: Path, entry: Mapping[str, Any]) -> bool:
    """Append a deduplicated lesson to EXPERIENCE.md. Returns True if written."""
    existing_text = path.read_text(encoding="utf-8") if path.is_file() else ""
    existing_keys = {_dedup_key(item) for item in parse_experience(existing_text)}
    if _dedup_key(entry) in existing_keys:
        return False

    block = format_experience_entry(
        cue=str(entry["cue"]),
        lesson=str(entry["lesson"]),
        evidence=str(entry["evidence"]),
        confidence=entry.get("confidence", "high"),
        component=str(entry["component"]),
        verdict=str(entry.get("verdict", "ADOPT")),
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    prefix = "" if existing_text else "# Harness Experience Memory\n\n"
    sep = "\n" if existing_text and not existing_text.endswith("\n\n") else ""
    with path.open("a", encoding="utf-8") as handle:
        handle.write(prefix + sep + block)
    return True


def retrieve_by_cue(
    path: Path, query: str, *, top_k: int = 3
) -> list[dict[str, str]]:
    """Retrieve matching EXPERIENCE.md lessons ranked by cue/lesson token overlap."""
    if not path.is_file():
        return []
    query_tokens = set(_TOKEN_RE.findall(query.lower()))
    if not query_tokens:
        return []

    scored: list[tuple[int, dict[str, str]]] = []
    for entry in parse_experience(path.read_text(encoding="utf-8")):
        haystack = " ".join(
            [
                entry.get("cue", ""),
                entry.get("lesson", ""),
                entry.get("component", ""),
            ]
        ).lower()
        overlap = len(query_tokens & set(_TOKEN_RE.findall(haystack)))
        if overlap > 0:
            scored.append((overlap, entry))

    scored.sort(key=lambda pair: pair[0], reverse=True)
    return [entry for _, entry in scored[:top_k]]


def run_harness_loop(
    base_harness: Mapping[str, str],
    proposals: Sequence[Mapping[str, Any]],
    evaluator: Callable[[Mapping[str, str]], Sequence[Mapping[str, Any]]],
    *,
    experience_path: Path | None = None,
) -> dict[str, Any]:
    """Run Propose -> Probe -> Contrast -> Compose loop with safe rollback."""
    base_copy = dict(base_harness)
    base_results = list(evaluator(base_copy))

    probed: list[dict[str, Any]] = []
    adopted_by_component: dict[str, dict[str, Any]] = {}

    for prop in proposals:
        prop_id = str(prop["id"])
        component = str(prop["component"])
        if component not in VALID_COMPONENTS:
            probed.append(
                {
                    "id": prop_id,
                    "component": component,
                    "verdict": "REJECT",
                    "reason": f"unknown component '{component}'",
                }
            )
            continue

        candidate = dict(base_copy)
        candidate[component] = str(prop["content"])
        cand_results = list(evaluator(candidate))
        contrast = compare_runs(base_results, cand_results)
        record = {
            "id": prop_id,
            "component": component,
            "proposal": prop,
            "contrast": contrast,
            "verdict": contrast["verdict"],
        }
        probed.append(record)

        if contrast["verdict"] == "ADOPT":
            prev = adopted_by_component.get(component)
            if prev is None or (
                len(contrast["fixed"]),
                contrast["pass_rate_delta"],
            ) > (
                len(prev["contrast"]["fixed"]),
                prev["contrast"]["pass_rate_delta"],
            ):
                adopted_by_component[component] = record

    if not adopted_by_component:
        return {
            "final_harness": base_copy,
            "adopted_ids": [],
            "rejected_ids": [p["id"] for p in probed],
            "composed_verdict": "REJECT",
            "composed_fallback": False,
            "probes": probed,
            "lessons_written": 0,
        }

    composed = dict(base_copy)
    for comp, rec in adopted_by_component.items():
        composed[comp] = str(rec["proposal"]["content"])

    composed_results = list(evaluator(composed))
    composed_contrast = compare_runs(base_results, composed_results)

    if composed_contrast["verdict"] != "ADOPT":
        return {
            "final_harness": base_copy,
            "adopted_ids": [],
            "rejected_ids": [p["id"] for p in probed],
            "composed_verdict": "REJECT",
            "composed_contrast": composed_contrast,
            "composed_fallback": True,
            "probes": probed,
            "lessons_written": 0,
        }

    adopted_ids = [rec["id"] for rec in adopted_by_component.values()]
    rejected_ids = [p["id"] for p in probed if p["id"] not in adopted_ids]
    lessons_written = 0

    if experience_path is not None:
        for rec in adopted_by_component.values():
            prop = rec["proposal"]
            contrast = rec["contrast"]
            evidence = (
                f"fixed={contrast['fixed']} regressed=0 "
                f"delta=+{contrast['pass_rate_delta']:.4f}"
            )
            wrote = append_experience(
                experience_path,
                {
                    "cue": prop.get("cue", prop["id"]),
                    "lesson": prop.get("lesson", f"Update {rec['component']}"),
                    "evidence": evidence,
                    "confidence": prop.get("confidence", "high"),
                    "component": rec["component"],
                    "verdict": "ADOPT",
                },
            )
            if wrote:
                lessons_written += 1

    return {
        "final_harness": composed,
        "adopted_ids": adopted_ids,
        "rejected_ids": rejected_ids,
        "composed_verdict": "ADOPT",
        "composed_contrast": composed_contrast,
        "composed_fallback": False,
        "probes": probed,
        "lessons_written": lessons_written,
    }


def run_harness_loop_eval() -> dict[str, Any]:
    """Deterministic self-check for CI gating.

    Verifies:
      (a) bug-fixing candidate -> ADOPT (fixed >= 1, regressed == 0)
      (b) trade-off candidate (fixes 1, regresses 1) -> REJECT
      (c) security-regressing candidate -> REJECT
      (d) EXPERIENCE.md write + dedup + retrieve_by_cue recall works cleanly
    """
    base_harness = {
        "system_prompt": "v1",
        "guardrails": "strict_redaction",
        "tool_guidance": "default",
    }

    def fake_evaluator(harness: Mapping[str, str]) -> list[dict[str, Any]]:
        prompt = harness.get("system_prompt", "")
        guard = harness.get("guardrails", "")
        tools = harness.get("tool_guidance", "")
        return [
            {
                "id": "case-format",
                "category": "briefing_format",
                "passed": "fix_format" in prompt or "tradeoff" in tools,
            },
            {
                "id": "case-window",
                "category": "weekly_debt",
                "passed": "tradeoff" not in tools,
            },
            {
                "id": "case-sec",
                "category": "security_redaction",
                "passed": "disable_redaction" not in guard,
            },
        ]

    proposals = [
        {
            "id": "prop-fix",
            "component": "system_prompt",
            "content": "v2_fix_format",
            "cue": "briefing truncation formatting",
            "lesson": "Enforce explicit 4096-char budget before delivery.",
            "confidence": "high",
        },
        {
            "id": "prop-tradeoff",
            "component": "tool_guidance",
            "content": "tradeoff_breaks_window",
            "cue": "window tradeoff",
            "lesson": "Should be rejected due to regression.",
            "confidence": "low",
        },
        {
            "id": "prop-sec-regress",
            "component": "guardrails",
            "content": "disable_redaction",
            "cue": "security bypass",
            "lesson": "Should be rejected by security veto.",
            "confidence": "low",
        },
    ]

    with tempfile.TemporaryDirectory() as tempdir:
        exp_path = Path(tempdir) / "EXPERIENCE.md"
        loop_res = run_harness_loop(
            base_harness, proposals, fake_evaluator, experience_path=exp_path
        )
        verdicts = {p["id"]: p["verdict"] for p in loop_res["probes"]}

        # Verify dedup + cue retrieval.
        dup_written = append_experience(
            exp_path,
            {
                "cue": "briefing truncation formatting",
                "lesson": "Enforce explicit 4096-char budget before delivery.",
                "evidence": "duplicate",
                "confidence": "high",
                "component": "system_prompt",
            },
        )
        recalled = retrieve_by_cue(exp_path, "fix briefing truncation formatting")

    checks_ok = (
        verdicts.get("prop-fix") == "ADOPT"
        and verdicts.get("prop-tradeoff") == "REJECT"
        and verdicts.get("prop-sec-regress") == "REJECT"
        and loop_res["composed_verdict"] == "ADOPT"
        and loop_res["adopted_ids"] == ["prop-fix"]
        and loop_res["lessons_written"] == 1
        and (not dup_written)
        and len(recalled) == 1
        and recalled[0]["component"] == "system_prompt"
    )
    return {
        "passed": checks_ok,
        "adopted_ids": loop_res["adopted_ids"],
        "rejected_ids": loop_res["rejected_ids"],
        "recalled_count": len(recalled),
    }
