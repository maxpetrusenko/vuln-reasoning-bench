"""Tests for rules/ast_scanner.py and rules/semgrep/high-level-categories.yaml."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import yaml

from vuln_bench.cli import _classify_finding_variant, run_ast_scanner_report

REPO_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = REPO_ROOT / "cases"
SCANNER_PATH = REPO_ROOT / "rules" / "ast_scanner.py"
SEMGREP_PATH = REPO_ROOT / "rules" / "semgrep" / "high-level-categories.yaml"
EXPECTED_CATEGORIES = ("memory-concurrency", "access-boundary", "crypto-input-hygiene")


def test_ast_scanner_covers_all_nine_cases_across_three_categories() -> None:
    report = run_ast_scanner_report(CASES_DIR, SCANNER_PATH)
    assert report["case_count"] == 9
    assert len(report["cases"]) == 9

    categories = report["categories"]
    assert set(categories.keys()) == set(EXPECTED_CATEGORIES)
    assert sum(categories.values()) == 9
    for cat in EXPECTED_CATEGORIES:
        assert categories[cat] >= 1, f"Expected >= 1 case in category {cat}: {categories}"

    for entry in report["cases"]:
        assert entry["category"] in EXPECTED_CATEGORIES
        assert "defensive_checks" in entry
        assert entry["secure_fix_mitigation_present"] is True
        assert entry["vulnerable_mitigation_present"] is False
        assert entry["mitigation_verified"] is True

    by_variant = {"vulnerable": 0, "naive_fix": 0, "secure_fix": 0, "other": 0}
    for item in report["findings"]:
        by_variant[_classify_finding_variant(item)] += 1
    assert by_variant["vulnerable"] == 9
    assert by_variant["secure_fix"] == 0


def test_ast_scanner_cli_json_output() -> None:
    proc = subprocess.run(
        [sys.executable, str(SCANNER_PATH), "--cases", str(CASES_DIR), "--json"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["case_count"] == 9
    assert set(payload["categories"].keys()) == set(EXPECTED_CATEGORIES)


def test_semgrep_high_level_rules_structure() -> None:
    parsed = yaml.safe_load(SEMGREP_PATH.read_text(encoding="utf-8"))
    rules = parsed["rules"]
    assert len(rules) == 3
    rule_ids = [r["id"] for r in rules]
    assert rule_ids == list(EXPECTED_CATEGORIES)
