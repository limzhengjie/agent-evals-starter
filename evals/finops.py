#!/usr/bin/env python3
"""Stage 9 FinOps & Pareto frontier analyzer.

Python 3 stdlib only. Compares candidate model/prompt profiles on
`(cost_per_successful_task, latency_ms, accuracy)`, computes the exact
non-dominated Pareto frontier, and selects the lowest-cost profile meeting
the target accuracy threshold (default >= 0.95).
"""

from __future__ import annotations

import math
from typing import Any, Mapping, Sequence


DEFAULT_MIN_ACCURACY = 0.95

# Representative per-briefing profiles (~2,500 input tokens, ~600 output tokens).
DEFAULT_PROFILES: tuple[dict[str, Any], ...] = (
    {
        "name": "deterministic-zero-llm",
        "accuracy": 0.96,
        "cost_per_call_usd": 0.0,
        "latency_ms": 15.0,
    },
    {
        "name": "gemini-2.5-flash",
        "accuracy": 0.975,
        "cost_per_call_usd": 0.0008,
        "latency_ms": 850.0,
    },
    {
        "name": "claude-haiku",
        "accuracy": 0.982,
        "cost_per_call_usd": 0.0044,
        "latency_ms": 1100.0,
    },
    {
        "name": "claude-sonnet",
        "accuracy": 0.990,
        "cost_per_call_usd": 0.0165,
        "latency_ms": 1900.0,
    },
    {
        "name": "claude-opus",
        "accuracy": 0.988,
        "cost_per_call_usd": 0.0825,
        "latency_ms": 3400.0,
    },
)


def enrich_profile(profile: Mapping[str, Any]) -> dict[str, Any]:
    accuracy = float(profile["accuracy"])
    cost_per_call = float(profile["cost_per_call_usd"])
    latency_ms = float(profile["latency_ms"])
    cost_per_success = (
        round(cost_per_call / accuracy, 6) if accuracy > 0 else math.inf
    )
    return {
        "name": str(profile["name"]),
        "accuracy": round(accuracy, 4),
        "cost_per_call_usd": round(cost_per_call, 6),
        "cost_per_successful_task": cost_per_success,
        "latency_ms": round(latency_ms, 2),
    }


def dominates(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    """Return True iff profile ``a`` Pareto-dominates profile ``b``.

    Objectives: minimize cost_per_successful_task, minimize latency_ms,
    maximize accuracy. ``a`` dominates ``b`` iff ``a`` is no worse on every
    objective and strictly better on at least one.
    """
    cost_a = float(a["cost_per_successful_task"])
    cost_b = float(b["cost_per_successful_task"])
    lat_a = float(a["latency_ms"])
    lat_b = float(b["latency_ms"])
    acc_a = float(a["accuracy"])
    acc_b = float(b["accuracy"])

    no_worse = (cost_a <= cost_b) and (lat_a <= lat_b) and (acc_a >= acc_b)
    strictly_better = (cost_a < cost_b) or (lat_a < lat_b) or (acc_a > acc_b)
    return no_worse and strictly_better


def compute_pareto_frontier(
    profiles: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    enriched = [enrich_profile(p) for p in profiles]
    frontier: list[dict[str, Any]] = []
    dominated: list[dict[str, Any]] = []
    for idx, candidate in enumerate(enriched):
        is_dominated = any(
            dominates(other, candidate)
            for j, other in enumerate(enriched)
            if j != idx
        )
        if is_dominated:
            dominated.append(candidate)
        else:
            frontier.append(candidate)
    frontier.sort(key=lambda p: (p["cost_per_successful_task"], p["latency_ms"]))
    return frontier, dominated


def select_optimal_profile(
    profiles: Sequence[Mapping[str, Any]],
    *,
    min_accuracy: float = DEFAULT_MIN_ACCURACY,
) -> dict[str, Any] | None:
    enriched = [enrich_profile(p) for p in profiles]
    eligible = [p for p in enriched if p["accuracy"] >= min_accuracy]
    if not eligible:
        return None
    eligible.sort(
        key=lambda p: (
            p["cost_per_successful_task"],
            p["latency_ms"],
            -p["accuracy"],
        )
    )
    return eligible[0]


def run_finops_analysis(
    profiles: Sequence[Mapping[str, Any]] = DEFAULT_PROFILES,
    *,
    min_accuracy: float = DEFAULT_MIN_ACCURACY,
) -> dict[str, Any]:
    frontier, dominated = compute_pareto_frontier(profiles)
    recommended = select_optimal_profile(profiles, min_accuracy=min_accuracy)
    return {
        "min_accuracy_threshold": min_accuracy,
        "profiles": [enrich_profile(p) for p in profiles],
        "pareto_frontier": [p["name"] for p in frontier],
        "dominated": [p["name"] for p in dominated],
        "recommended": recommended,
    }
