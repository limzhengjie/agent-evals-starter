#!/usr/bin/env python3
"""Stage 12 sanitized public eval bundle exporter.

Python 3 stdlib only. Exports a self-contained, reproducible public eval bundle
to `--out <dir>` and scans every exported file against private, PII, and secret
patterns — failing with a non-zero exit code if any leak is detected.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Sequence


EVALS_DIR = Path(__file__).resolve().parent

PUBLIC_FILES: tuple[str, ...] = (
    "BENCHMARK_REPORT.md",
    "baseline.json",
    "golden_cases.jsonl",
    "multiturn_cases.jsonl",
    "hitl_calibration.jsonl",
    "sql_dbt_cases.jsonl",
    "sql_dbt_pack.py",
    "harness_loop.py",
    "finops.py",
    "judge.py",
    "hitl.py",
    "telemetry.py",
)

# Strictly forbidden in any publicly exported bundle.
PRIVATE_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_org", re.compile(r"\bacme_internal\b", re.IGNORECASE)),
    ("private_host", re.compile(r"\binternal_vps\b", re.IGNORECASE)),
    ("private_tailscale_ip", re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")),
    ("private_local_path", re.compile(r"/Users/[A-Za-z0-9._-]+")),
    ("private_handle", re.compile(r"\binternal_handle\b", re.IGNORECASE)),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("linear_key", re.compile(r"\blin_api_[A-Za-z0-9]{20,}\b")),
    ("telegram_bot_token", re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("email_pii", re.compile(r"\b[A-Za-z0-9._%+-]+@(?!example\.invalid\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)


def _anonymize_public_text(filename: str, content: str) -> str:
    """Anonymize repo-specific demo usernames in golden JSONL for public export."""
    if filename == "golden_cases.jsonl":
        return content.replace("internal-author", "demo-author")
    return content


def scan_directory_for_leaks(directory: Path) -> list[dict[str, str]]:
    """Scan every file in `directory` for forbidden private/PII/secret patterns."""
    leaks: list[dict[str, str]] = []
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = str(path.relative_to(directory))
        for label, pattern in PRIVATE_LEAK_PATTERNS:
            if pattern.search(text):
                leaks.append({"file": rel, "pattern": label})
    return leaks


def export_public_bundle(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    exported: list[str] = []
    for name in PUBLIC_FILES:
        src = EVALS_DIR / name
        if not src.is_file():
            raise FileNotFoundError(f"missing public bundle source file: {name}")
        raw = src.read_text(encoding="utf-8")
        cleaned = _anonymize_public_text(name, raw)
        dst = out_dir / name
        dst.write_text(cleaned, encoding="utf-8")
        exported.append(name)

    leaks = scan_directory_for_leaks(out_dir)
    manifest = {
        "files_exported": len(exported),
        "files": exported,
        "leaks_found": len(leaks),
        "leaks": leaks,
        "clean": len(leaks) == 0,
    }
    return manifest


def run_bundle_hygiene_check() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tempdir:
        return export_public_bundle(Path(tempdir) / "public-bundle")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export sanitized public eval bundle.")
    parser.add_argument("--out", type=Path, required=True, help="Output directory.")
    args = parser.parse_args(argv)

    result = export_public_bundle(args.out)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
