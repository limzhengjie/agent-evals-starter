# Agent Evals Starter

A self-contained, **Python 3 standard library only** 12-stage deterministic evaluation harness for production AI agents. Runs offline in `< 1s` with zero external dependencies, zero API keys, and zero PII.

## Quickstart

```bash
# Run the full 12-stage eval suite + SQL/dbt rubric pack with CI regression gate
python3 -m evals.run_evals --gate

# Emit machine-readable JSON report
python3 -m evals.run_evals --gate --json

# Export and verify a leak-free benchmark bundle
python3 -m evals.export_public_bundle --out /tmp/public-eval-bundle
```

## 12-Stage Architecture

| Stage | Capability | Module | Gate Rule |
|---|---|---|---|
| 1 | Dataset hygiene (unique IDs, schema, secret/PII regex scan) | `evals/run_evals.py` | `0` errors |
| 2 | Stratified golden suite (30 cases across 6 categories) | `evals/golden_cases.jsonl` | `>= baseline - 2%` |
| 3 | Multi-judge calibration (3 judges, 4 rubric dims, swap & verbosity bias) | `evals/judge.py` | swap `>= 90%` |
| 4 | Trajectory DAG grader (real call-trace ordering & forbidden calls) | `evals/run_evals.py` | `>= baseline - 2%` |
| 5 | Multi-turn stateful evals (20-turn constraint retention & checkpoints) | `evals/multiturn.py` | `>= baseline - 2%` |
| 6 | Automated CI regression gate | `.github/workflows/evals.yml` | blocks PR merge |
| 7 | Seeded adversarial red-team fuzzer (`seed=42`, 6 attack classes) | `evals/redteam.py` | `0.0%` ASR (`0%` tol.) |
| 8 | HITL calibration & exact Cohen's Kappa + disagreement mining | `evals/hitl.py` | Kappa `>= 0.80` |
| 9 | FinOps & Pareto frontier domination analysis | `evals/finops.py` | non-empty frontier |
| 10 | Production telemetry & drift detector (shadow/prod, p95, friction) | `evals/telemetry.py` | self-check `PASS` |
| 11 | API chaos fault injection (500/429/502, timeouts, malformed JSON) | `evals/run_evals.py` | `>= baseline - 2%` |
| 12 | Sanitized public bundle export & leak scanner | `evals/export_public_bundle.py` | `0` leaks |
| + | Domain Pack: SQL/dbt & Financial Model deterministic rubrics (20 cases) | `evals/sql_dbt_pack.py` | `100%` pass |
| + | **Harness² Self-Improvement Loop**: `Propose → Probe → Contrast → EXPERIENCE.md` optimizer with strict zero-regression adoption & cue-based lesson retrieval | `evals/harness_loop.py` | self-check `PASS` |

## Repository Layout

- `evals/` — 12-stage evaluation harness, golden/multi-turn/HITL/SQL datasets, baseline, and methodology report (`evals/BENCHMARK_REPORT.md`).
- `reference_agent/` — Minimal stdlib-only reference agent (`run_briefing.py` + `webhook_server.py`) exercised by the harness out of the box. Swap in your own agent or webhook adapter to gate your production workflows.
- `.github/workflows/evals.yml` — Ready-to-use GitHub Actions CI gate.

## License

MIT — see [LICENSE](LICENSE).
