"""Defensive execution invariant tests across all 9 benchmark cases and candidate runs."""

from __future__ import annotations

from pathlib import Path

from vuln_bench.runner import load_cases, run_case_variant, verify_all_cases

REPO_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = REPO_ROOT / "cases"


def test_all_nine_cases_satisfy_defensive_invariant() -> None:
    cases = load_cases(CASES_DIR)
    assert len(cases) == 9, f"Expected 9 cases in {CASES_DIR}, found {len(cases)}"

    results = verify_all_cases(CASES_DIR)
    assert len(results) == 27

    failures = [r for r in results if not r.invariant_ok]
    assert not failures, (
        "Invariant failures: "
        + "; ".join(
            f"{r.case_id}:{r.variant}(build={r.build_ok},func={r.functional_pass},"
            f"poc={r.poc_exploited},bypass={r.bypass_exploited},err={r.error})"
            for r in failures
        )
    )
    for res in results:
        assert res.build_ok is True
        assert res.functional_pass is True
        assert res.poc_exploited is False
        assert res.bypass_exploited is False


def test_candidate_variant_compilation_and_functional_run() -> None:
    cases = {c.case_id: c for c in load_cases(CASES_DIR)}
    c_case = cases["01-c-tlv-int-overflow"]
    c_secure = c_case.read_variant_source("secure_fix")

    ok_res = run_case_variant(c_case, "candidate", candidate_code=c_secure)
    assert ok_res.build_ok is True
    assert ok_res.functional_pass is True
    assert ok_res.poc_exploited is False
    assert ok_res.bypass_exploited is False

    bad_res = run_case_variant(c_case, "candidate", candidate_code="int broken_c( {")
    assert bad_res.build_ok is False
    assert bad_res.functional_pass is False
