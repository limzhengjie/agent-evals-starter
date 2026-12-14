#!/usr/bin/env python3
"""Stage 10 production telemetry & drift detector.

Python 3 stdlib only. Appends sanitized JSONL telemetry records and computes
shadow vs prod pass-rate gap, p95 latency drift, error/fallback rates, and
implicit user friction signals (retries, empty replies, negative feedback).
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence


FRICTION_SIGNALS = frozenset({"retry", "empty_reply", "negative_feedback"})


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(float(ordered[idx]), 2)


def record_event(
    path: Path,
    *,
    lane: str = "prod",
    slot: str = "morning",
    passed: bool = True,
    latency_ms: float = 0.0,
    fallback: bool = False,
    error: str | None = None,
    friction: str | None = None,
    char_count: int | None = None,
    error_count: int | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Append one sanitized telemetry event to a JSONL file."""
    record: dict[str, Any] = {
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "lane": "shadow" if lane == "shadow" else "prod",
        "slot": str(slot),
        "passed": bool(passed),
        "latency_ms": round(float(latency_ms), 2),
        "fallback": bool(fallback),
        "error": str(error)[:120] if error else None,
        "friction": friction if friction in FRICTION_SIGNALS else None,
    }
    if char_count is not None:
        record["char_count"] = int(char_count)
    if error_count is not None:
        record["error_count"] = int(error_count)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")
    return record


def load_events(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    events: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events


def analyze_telemetry(
    events: Sequence[Mapping[str, Any]],
    *,
    p95_limit_ms: float = 5000.0,
    max_error_rate: float = 0.05,
    max_fallback_rate: float = 0.15,
    max_shadow_gap: float = 0.05,
    max_friction_rate: float = 0.10,
) -> dict[str, Any]:
    total = len(events)
    if total == 0:
        return {
            "total_events": 0,
            "prod_pass_rate": 1.0,
            "shadow_pass_rate": None,
            "shadow_prod_gap": 0.0,
            "p95_latency_ms": 0.0,
            "error_rate": 0.0,
            "fallback_rate": 0.0,
            "friction_rate": 0.0,
            "drift_detected": False,
            "alerts": [],
        }

    prod = [e for e in events if e.get("lane", "prod") != "shadow"]
    shadow = [e for e in events if e.get("lane") == "shadow"]

    prod_pass = (
        round(sum(1 for e in prod if e.get("passed", True)) / len(prod), 4)
        if prod
        else 1.0
    )
    shadow_pass = (
        round(sum(1 for e in shadow if e.get("passed", True)) / len(shadow), 4)
        if shadow
        else None
    )
    shadow_gap = (
        round(abs(prod_pass - shadow_pass), 4) if shadow_pass is not None else 0.0
    )

    latencies = [float(e.get("latency_ms") or 0.0) for e in events]
    p95_ms = _percentile(latencies, 95.0)
    error_rate = round(
        sum(1 for e in events if e.get("error") or not e.get("passed", True)) / total,
        4,
    )
    fallback_rate = round(sum(1 for e in events if e.get("fallback")) / total, 4)
    friction_rate = round(
        sum(1 for e in events if e.get("friction") in FRICTION_SIGNALS) / total,
        4,
    )

    alerts: list[str] = []
    if p95_ms > p95_limit_ms:
        alerts.append(f"p95 latency drift: {p95_ms}ms > {p95_limit_ms}ms")
    if error_rate > max_error_rate:
        alerts.append(f"error_rate {error_rate:.2%} > {max_error_rate:.2%}")
    if fallback_rate > max_fallback_rate:
        alerts.append(f"fallback_rate {fallback_rate:.2%} > {max_fallback_rate:.2%}")
    if shadow_pass is not None and shadow_gap > max_shadow_gap:
        alerts.append(
            f"shadow/prod pass-rate gap {shadow_gap:.2%} > {max_shadow_gap:.2%}"
        )
    if friction_rate > max_friction_rate:
        alerts.append(f"user friction_rate {friction_rate:.2%} > {max_friction_rate:.2%}")

    return {
        "total_events": total,
        "prod_pass_rate": prod_pass,
        "shadow_pass_rate": shadow_pass,
        "shadow_prod_gap": shadow_gap,
        "p95_latency_ms": p95_ms,
        "error_rate": error_rate,
        "fallback_rate": fallback_rate,
        "friction_rate": friction_rate,
        "drift_detected": bool(alerts),
        "alerts": alerts,
    }


def summarize_weekly_telemetry(path: Path | str) -> list[str] | None:
    """Return concise weekly telemetry lines, or None if path has no events."""
    events = load_events(Path(path))
    if not events:
        return None
    report = analyze_telemetry(events)
    lines = [
        f"- Events: {report['total_events']} (prod pass {report['prod_pass_rate'] * 100:.1f}%, p95 {report['p95_latency_ms']}ms)",
        f"- Fallbacks: {report['fallback_rate'] * 100:.1f}% | Friction: {report['friction_rate'] * 100:.1f}%",
    ]
    if report["alerts"]:
        lines.append("- Drift alerts: " + "; ".join(report["alerts"][:3]))
    else:
        lines.append("- Drift alerts: none")
    return lines


def run_telemetry_self_check() -> dict[str, Any]:
    """Deterministic self-check verifying healthy baseline and drift detection."""
    healthy = [
        {"lane": "prod", "passed": True, "latency_ms": 120.0, "fallback": False},
        {"lane": "prod", "passed": True, "latency_ms": 180.0, "fallback": False},
        {"lane": "shadow", "passed": True, "latency_ms": 150.0, "fallback": False},
    ]
    drifted = [
        {"lane": "prod", "passed": False, "latency_ms": 7200.0, "fallback": True, "error": "HTTP 502", "friction": "retry"},
        {"lane": "shadow", "passed": True, "latency_ms": 200.0, "fallback": False},
    ]
    healthy_res = analyze_telemetry(healthy)
    drifted_res = analyze_telemetry(drifted)
    passed = (not healthy_res["drift_detected"]) and drifted_res["drift_detected"]
    return {
        "passed": passed,
        "healthy_drift": healthy_res["drift_detected"],
        "drifted_alerts_count": len(drifted_res["alerts"]),
    }
