#!/usr/bin/env python3
"""Stage 8 Human-in-the-Loop (HITL) calibration & exact Cohen's Kappa calculator.

Python 3 stdlib only. Measures inter-rater agreement between the automated
rubric judge and synthetic human expert labels via exact Cohen's Kappa
`(p_o - p_e) / (1 - p_e)` and mines disagreements with actionable rubric
refinement hints.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from evals import judge


DEFAULT_HITL_PATH = Path(__file__).resolve().parent / "hitl_calibration.jsonl"
MIN_KAPPA_THRESHOLD = 0.80


def cohens_kappa(y_human: Sequence[str], y_judge: Sequence[str]) -> float:
    """Compute exact Cohen's Kappa for two equal-length label sequences."""
    if len(y_human) != len(y_judge):
        raise ValueError("label sequences must have equal length")
    n = len(y_human)
    if n == 0:
        raise ValueError("label sequences must not be empty")

    labels = sorted(set(y_human) | set(y_judge))
    observed = sum(1 for h, j in zip(y_human, y_judge) if h == j) / n
    expected = sum(
        (sum(1 for h in y_human if h == c) / n)
        * (sum(1 for j in y_judge if j == c) / n)
        for c in labels
    )
    if abs(1.0 - expected) < 1e-12:
        return 1.0 if abs(1.0 - observed) < 1e-12 else 0.0
    return round((observed - expected) / (1.0 - expected), 4)


def mine_disagreements(records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Surface cases where automated judge != human label with rubric hints."""
    disagreements: list[dict[str, Any]] = []
    for rec in records:
        h_label = str(rec["human_label"])
        j_label = str(rec["judge_label"])
        if h_label == j_label:
            continue
        if j_label == "pass" and h_label == "fail":
            hint = (
                "False positive: tighten grounding/accuracy rubric or add "
                "missing forbidden claim check."
            )
        else:
            hint = (
                "False negative: inspect conciseness/required_facts strictness "
                "for overly rigid substring matching."
            )
        disagreements.append(
            {
                "id": rec["id"],
                "category": rec.get("category", "general"),
                "prompt": rec.get("prompt", ""),
                "human_label": h_label,
                "judge_label": j_label,
                "score": rec.get("score"),
                "rubric_hint": hint,
            }
        )
    return disagreements


def load_hitl_dataset(path: Path = DEFAULT_HITL_PATH) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        items.append(json.loads(line))
    return items


def run_hitl_calibration(
    path: Path = DEFAULT_HITL_PATH,
    *,
    min_kappa: float = MIN_KAPPA_THRESHOLD,
) -> dict[str, Any]:
    dataset = load_hitl_dataset(path)
    scored_records: list[dict[str, Any]] = []
    human_labels: list[str] = []
    judge_labels: list[str] = []

    for item in dataset:
        scored = judge.score_candidate(item["response"], item.get("context") or {})
        h_label = str(item["human_label"])
        j_label = str(scored["label"])
        human_labels.append(h_label)
        judge_labels.append(j_label)
        scored_records.append(
            {
                "id": item["id"],
                "category": item.get("category", "general"),
                "prompt": item.get("prompt", ""),
                "human_label": h_label,
                "judge_label": j_label,
                "score": scored["total"],
            }
        )

    kappa = cohens_kappa(human_labels, judge_labels)
    disagreements = mine_disagreements(scored_records)
    agreed = sum(1 for h, j in zip(human_labels, judge_labels) if h == j)
    return {
        "total_pairs": len(dataset),
        "agreed": agreed,
        "cohens_kappa": kappa,
        "min_kappa_threshold": min_kappa,
        "passes_threshold": kappa >= min_kappa,
        "disagreements": disagreements,
    }
