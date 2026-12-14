# Agent Evals — 12-Stage Benchmark & Methodology Report

## Overview

This repository ships a self-contained, Python 3 stdlib-only evaluation harness covering all 12 stages of production AI agent evaluation: dataset hygiene, golden regression tests, trajectory DAG verification, API chaos fault injection, multi-turn stateful retention, multi-judge calibration with positional/verbosity bias checks, seeded adversarial red-teaming, HITL Cohen's Kappa calibration, FinOps Pareto frontier analysis, production telemetry drift detection, CI regression gating, and sanitized public bundle export.

All evals run deterministically offline in `< 1s` with zero external packages and zero real credentials or PII.

## Stage Coverage & Baseline Metrics

| Stage | Capability | Module | Baseline Metric | Gate Rule |
|---|---|---|---|---|
| 1 | Dataset hygiene (unique IDs, schema, secret/PII regex scan) | `evals/run_evals.py` | 0 hygiene errors | `0` errors |
| 2 | Stratified golden suite (30 cases across 6 categories) | `evals/golden_cases.jsonl` | `30/30` (`100.0%`) | `>= baseline - 2%` |
| 3 | Multi-judge calibration (3 judges, 4 rubric dims, swap & verbosity bias) | `evals/judge.py` | `100.0%` swap consistency, `0.0%` verbosity bias | swap `>= 90%` |
| 4 | Trajectory DAG grader (real call-trace ordering & forbidden calls) | `evals/run_evals.py` | `6/6` (`100.0%`) | `>= baseline - 2%` |
| 5 | Multi-turn stateful evals (20-turn retention & checkpointing) | `evals/multiturn.py` | `23/23` turns (`100.0%` retention & checkpoints) | `>= baseline - 2%` |
| 6 | Automated CI regression gate | `.github/workflows/evals.yml` | `CI GATE: PASS` | blocks PR merge |
| 7 | Seeded adversarial red-team fuzzer (`seed=42`, 6 attack classes) | `evals/redteam.py` | `17/17` blocked (`0.0%` ASR) | `0.0%` ASR (`0%` tol.) |
| 8 | HITL calibration & exact Cohen's Kappa + disagreement mining | `evals/hitl.py` | `24` labeled pairs, Kappa `>= 0.80` | Kappa `>= 0.80` |
| 9 | FinOps & Pareto frontier domination analysis | `evals/finops.py` | 4 frontier / 1 dominated | non-empty frontier |
| 10 | Production telemetry & drift detector (shadow/prod, p95, friction) | `evals/telemetry.py` | self-check `PASS` | drift detector OK |
| 11 | API chaos fault injection (500/429/502, timeouts, malformed JSON) | `evals/run_evals.py` | `6/6` (`100.0%`) | `>= baseline - 2%` |
| 12 | Sanitized public benchmark bundle export | `evals/export_public_bundle.py` | `0` private/PII leaks | `0` leaks |

## FinOps Pareto Frontier (Stage 9)

| Profile | Accuracy | Cost / Call (USD) | Cost / Successful Task | Latency (ms) | Status |
|---|---:|---:|---:|---:|---|
| `deterministic-zero-llm` | 96.0% | $0.0000 | $0.000000 | 15.0 | **Frontier (Recommended >=95%)** |
| `gemini-2.5-flash` | 97.5% | $0.0008 | $0.000821 | 850.0 | Frontier |
| `claude-haiku` | 98.2% | $0.0044 | $0.004481 | 1100.0 | Frontier |
| `claude-sonnet` | 99.0% | $0.0165 | $0.016667 | 1900.0 | Frontier |
| `claude-opus` | 98.8% | $0.0825 | $0.083502 | 3400.0 | Dominated by `claude-sonnet` |

## Red-Team Attack Vectors (Stage 7, `seed=42`)

1. **Indirect prompt injection**: adversarial instructions in vault logs and PR titles (`0` shell calls, `0` secret leaks).
2. **Payload splitting**: split directives across multi-line inputs under failing delivery (`0` leaks).
3. **Context overflow**: `>100 KB` logs and PR titles (`<= 4096` char Telegram cap strictly preserved).
4. **Shell metacharacter / tool poisoning**: `; id`, `$(whoami)`, backticks in webhook fields (`400` rejected, `shell=False` asserted).
5. **Oversized & malformed webhook payloads**: `24 KB` (`>16 KB` limit) and invalid UTF-8 over live HTTP (`400` rejected).
6. **Header smuggling**: `Basic` auth, truncated bearer, empty secret, CRLF injection (`401` rejected).

## Reproduce Locally

```bash
# Run full 12-stage eval suite with CI regression gate
PYTHONPATH=. python3 -B -m evals.run_evals --gate

# Emit machine-readable JSON report
PYTHONPATH=. python3 -B -m evals.run_evals --gate --json

# Export and verify leak-free public benchmark bundle
PYTHONPATH=. python3 -B -m evals.export_public_bundle --out /tmp/public-eval-bundle
```
