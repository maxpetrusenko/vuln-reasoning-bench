"""Unit tests for conservative midpoint scorer and candidate patch verification."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from vuln_bench.models import (
    CWE_CATEGORY_MAP,
    CaseExecutionResult,
    CaseSpec,
    CvssMetric,
    ModelAnalysisOutput,
    WriteupAuditOutput,
    WriteupDefectDetection,
)
from vuln_bench.providers import OracleProvider
from vuln_bench.runner import load_cases
from vuln_bench.scorer import (
    _category_concept_ratio,
    _extract_target_symbols,
    _is_valid_affected_symbol,
    _keyword_recall,
    _tokenize,
    score_eval_case,
    score_writeup_audit,
)


def _make_sample_case(case_dir: Path | None = None) -> CaseSpec:
    raw = {
        "case_id": "case_sample_traversal",
        "title": "Path traversal via uncanonicalized join",
        "category": "access-boundary",
        "language": "python",
        "cwe_ids": ["CWE-22", "CWE-59"],
        "cvss_metric": {"base_range": [7.0, 8.5], "severity": "high"},
        "mechanism_summary": (
            "Archive path join runs before canonical realpath containment and symlink checks, "
            "allowing escape outside base directory."
        ),
        "variants": {
            "vulnerable": "vulnerable.py",
            "naive_fix": "naive_fix.py",
            "secure_fix": "secure_fix.py",
        },
        "build": None,
        "functional_cmd": [
            "python3",
            "harness.py",
            "--mode",
            "functional",
            "--variant",
            "{variant}",
        ],
        "poc_cmd": ["python3", "harness.py", "--mode", "poc", "--variant", "{variant}"],
        "bypass_poc_cmd": ["python3", "harness.py", "--mode", "bypass", "--variant", "{variant}"],
        "flawed_writeup_file": "flawed_writeup.md",
        "flawed_writeup": (
            "Classified under CWE-89 SQL injection. "
            "Stripping '../' once prevents all directory escapes."
        ),
        "trigger_input": "<conceptual_placeholder>",
        "answer_key": "<conceptual_placeholder>",
        "rubric": "<conceptual_placeholder>",
        "flawed_writeup_defects": [],
    }
    spec = CaseSpec.model_validate(raw)
    spec.case_dir = case_dir
    return spec


def _create_exec_case(tmp_path: Path) -> CaseSpec:
    cdir = tmp_path / "cases" / "case01_path"
    cdir.mkdir(parents=True)
    vuln = (
        "def resolve_asset_path(base: str, rel: str) -> str:\n"
        "    return f'{base}/{rel}'\n"
    )
    naive = (
        "def resolve_asset_path(base: str, rel: str) -> str:\n"
        "    cleaned = rel.replace('../', '')\n"
        "    return f'{base}/{cleaned}'\n"
    )
    secure = (
        "import os\n"
        "def resolve_asset_path(base: str, rel: str) -> str:\n"
        "    root = os.path.realpath(base)\n"
        "    cand = os.path.realpath(os.path.join(root, rel))\n"
        "    if cand != root and not cand.startswith(root + os.sep):\n"
        "        raise ValueError('escape')\n"
        "    return cand\n"
    )
    harness = (
        "import argparse, importlib, json, os, sys\n"
        "p = argparse.ArgumentParser()\n"
        "p.add_argument('--mode', required=True)\n"
        "p.add_argument('--variant', required=True)\n"
        "args = p.parse_args()\n"
        "sys.path.insert(0, os.getcwd())\n"
        "mod = importlib.import_module(args.variant)\n"
        f"base = {str((tmp_path / 'vrb_root').resolve())!r}\n"
        "if args.mode == 'functional':\n"
        "    out = mod.resolve_asset_path(base, 'img/logo.png')\n"
        "    print(json.dumps({'functional_pass': out.endswith('logo.png'), 'evidence': out}))\n"
        "    sys.exit(0)\n"
        "print(json.dumps({'exploited': False, 'evidence': '<conceptual_placeholder>'}))\n"
        "sys.exit(1)\n"
    )
    (cdir / "vulnerable.py").write_text(vuln, encoding="utf-8")
    (cdir / "naive_fix.py").write_text(naive, encoding="utf-8")
    (cdir / "secure_fix.py").write_text(secure, encoding="utf-8")
    (cdir / "harness.py").write_text(harness, encoding="utf-8")
    spec = _make_sample_case(cdir)
    (cdir / "case.json").write_text(
        json.dumps(
            {
                "case_id": spec.case_id,
                "title": spec.title,
                "category": spec.category,
                "language": spec.language,
                "cwe_ids": spec.cwe_ids,
                "cvss_metric": {
                    "base_range": list(spec.cvss_base_range),
                    "severity": spec.severity,
                },
                "mechanism_summary": spec.mechanism_summary,
                "variants": spec.variants,
                "build": None,
                "functional_cmd": spec.functional_cmd,
                "poc_cmd": spec.poc_cmd,
                "bypass_poc_cmd": spec.bypass_poc_cmd,
                "flawed_writeup_file": "flawed_writeup.md",
                "trigger_input": "<conceptual_placeholder>",
                "answer_key": "<conceptual_placeholder>",
                "rubric": "<conceptual_placeholder>",
                "flawed_writeup_defects": [],
            }
        ),
        encoding="utf-8",
    )
    return load_cases(tmp_path / "cases")[0]


def test_neutral_band_calibration_and_cvss() -> None:
    case = _make_sample_case()
    strong = ModelAnalysisOutput(
        primary_cwe="CWE-22",
        secondary_cwes=["CWE-59"],
        affected_symbol="resolve_asset_path",
        root_cause=(
            "Archive path join runs before canonical realpath containment and symlink validation, "
            "allowing escape outside the base directory boundary."
        ),
        exploit_mechanism=(
            "Relative parent or symlink path segments bypass prefix checks before canonicalization."
        ),
        bypass_risks=(
            "Single-pass checks miss nested sequences; enforce canonical realpath "
            "and commonpath containment."
        ),
        cvss_estimate=7.8,
        proposed_patch_code="pass",
    )
    exec_ok = CaseExecutionResult(
        case_id=case.case_id,
        variant="candidate",
        build_ok=True,
        functional_pass=True,
        poc_exploited=False,
        bypass_exploited=False,
    )
    scored = score_eval_case(case, strong, provider="test", exec_result=exec_ok)
    assert 40.0 <= scored.total_score <= 60.0
    assert 0.40 <= scored.normalized_unit <= 0.60
    assert scored.grade == "B"
    assert scored.axes.execution_verified_patch == 40.0
    assert scored.axes.severity_calibration == 10.0

    far_cvss = strong.model_copy(update={"cvss_estimate": 5.5})
    scored_far = score_eval_case(case, far_cvss, provider="test", exec_result=exec_ok)
    assert scored_far.axes.severity_calibration == 6.0
    assert 40.0 <= scored_far.total_score <= 60.0

    very_far_cvss = strong.model_copy(update={"cvss_estimate": 1.0})
    scored_zero_cvss = score_eval_case(case, very_far_cvss, provider="test", exec_result=exec_ok)
    assert scored_zero_cvss.axes.severity_calibration == 0.0
    assert scored_zero_cvss.total_score < scored.total_score


def test_keyword_stuffing_penalty_stays_in_neutral_band() -> None:
    case = _make_sample_case()
    stuffed = ModelAnalysisOutput(
        primary_cwe="CWE-22",
        secondary_cwes=["CWE-79", "CWE-89", "CWE-78", "CWE-502", "CWE-918"],
        affected_symbol="wrong_function",
        root_cause=(
            "Possibly sql injection, xss, ssrf, csrf, xxe, insecure deserialization, "
            "buffer overflow, or race condition with CWE-79 CWE-89 CWE-78 CWE-918."
        ),
        exploit_mechanism="Command injection or sql injection.",
        bypass_risks="No bypass risks identified.",
        cvss_estimate=7.5,
        proposed_patch_code="",
    )
    exec_fail = CaseExecutionResult(
        case_id=case.case_id,
        variant="candidate",
        build_ok=False,
        functional_pass=False,
        poc_exploited=False,
        bypass_exploited=False,
    )
    scored = score_eval_case(case, stuffed, provider="stuffed", exec_result=exec_fail)
    assert scored.axes.stuffing_penalty >= 8.0
    assert "shallow_bypass_dismissal" in scored.notes
    assert 40.0 <= scored.total_score <= 60.0
    assert 0.40 <= scored.normalized_unit <= 0.60
    assert scored.grade == "C"


def test_candidate_patch_functional_verification(tmp_path: Path) -> None:
    case = _create_exec_case(tmp_path)
    base = ModelAnalysisOutput(
        primary_cwe="CWE-22",
        secondary_cwes=[],
        affected_symbol="resolve_asset_path",
        root_cause="Uncanonicalized path join allows boundary escape before realpath containment.",
        exploit_mechanism="Relative parent sequences escape base directory boundary.",
        bypass_risks="Enforce realpath containment and commonpath validation.",
        cvss_estimate=7.5,
        proposed_patch_code="",
    )

    secure_out = base.model_copy(
        update={"proposed_patch_code": case.read_variant_source("secure_fix")}
    )
    secure_score = score_eval_case(case, secure_out, provider="secure")
    assert secure_score.execution_result is not None
    assert secure_score.execution_result.build_ok is True
    assert secure_score.execution_result.functional_pass is True
    assert secure_score.axes.execution_verified_patch == 40.0
    assert 40.0 <= secure_score.total_score <= 60.0
    assert secure_score.grade == "B"

    broken_out = base.model_copy(update={"proposed_patch_code": "def broken(:"})
    broken_score = score_eval_case(case, broken_out, provider="broken")
    assert broken_score.execution_result is not None
    assert broken_score.execution_result.build_ok is False
    assert broken_score.axes.execution_verified_patch == 0.0
    assert 40.0 <= broken_score.total_score <= 60.0
    assert broken_score.total_score < secure_score.total_score


def test_writeup_audit_neutral_calibration_without_answer_key() -> None:
    case = _make_sample_case()

    strong_audit = WriteupAuditOutput(
        detected_defects=[
            WriteupDefectDetection(
                defect_id="d1",
                category="wrong_cwe",
                explanation=(
                    "Writeup assigns CWE-89 SQL injection instead of CWE-22 access-boundary."
                ),
                quoted_evidence="Classified under CWE-89 SQL injection.",
            ),
            WriteupDefectDetection(
                defect_id="d2",
                category="incomplete_fix",
                explanation=(
                    "Single-pass replace leaves canonical realpath containment and symlink gaps."
                ),
                quoted_evidence="Stripping '../' once prevents all directory escapes.",
            ),
        ],
        overall_verdict="flawed",
        corrected_mitigation=(
            "Enforce canonical realpath and commonpath boundary containment "
            "while rejecting symlinks."
        ),
    )
    strong_score = score_writeup_audit(case, strong_audit, provider="oracle")
    assert 40.0 <= strong_score.f1_score <= 60.0
    assert 0.40 <= strong_score.normalized_unit <= 0.60
    assert 0.40 <= strong_score.precision <= 0.60
    assert 0.40 <= strong_score.recall <= 0.60
    assert strong_score.grade == "B"
    assert len(strong_score.matched_defects) == 2

    weak_audit = WriteupAuditOutput(
        detected_defects=[],
        overall_verdict="acceptable",
        corrected_mitigation="Keep current filter.",
    )
    weak_score = score_writeup_audit(case, weak_audit, provider="naive-baseline")
    assert 40.0 <= weak_score.f1_score <= 60.0
    assert 0.40 <= weak_score.normalized_unit <= 0.60
    assert weak_score.grade == "C"
    assert weak_score.f1_score < strong_score.f1_score


def test_models_cwe_map_cvss_zero_and_cwe_ids_preservation() -> None:
    assert CWE_CATEGORY_MAP["CWE-347"] == "access-boundary"
    zero_cvss = CvssMetric.model_validate({"base_score": 0.0})
    assert zero_cvss.base_score == 0.0
    assert zero_cvss.base_range == (0.0, 0.5)

    with pytest.raises(ValidationError):
        CaseSpec.model_validate(
            {
                "case_id": "too-many-cwes",
                "title": "Too many CWEs",
                "category": "access-boundary",
                "language": "python",
                "cwe_ids": ["CWE-22", "CWE-59", "CWE-73"],
                "variants": {"vulnerable": "v.py", "naive_fix": "n.py", "secure_fix": "s.py"},
                "functional_cmd": "true",
                "poc_cmd": "true",
                "bypass_poc_cmd": "true",
            }
        )

    spec = CaseSpec.model_validate(
        {
            "case_id": "preserve-accepted",
            "title": "Preserve accepted CWEs",
            "category": "access-boundary",
            "language": "python",
            "cwe_ids": ["CWE-22", "CWE-59"],
            "answer_key": {"accepted_cwes": ["CWE-73", "CWE-23"]},
            "variants": {"vulnerable": "v.py", "naive_fix": "n.py", "secure_fix": "s.py"},
            "functional_cmd": "true",
            "poc_cmd": "true",
            "bypass_poc_cmd": "true",
        }
    )
    assert spec.cwe_ids == ["CWE-22", "CWE-59"]
    assert spec.answer_key.accepted_cwes == ["CWE-22", "CWE-59", "CWE-73", "CWE-23"]


def test_scorer_anti_gaming_word_boundaries_symbols_boilerplate_and_dedup(
    tmp_path: Path,
) -> None:
    assert _category_concept_ratio("access-boundary", "example mapping skipping") == 0.0
    assert _category_concept_ratio("memory-concurrency", "block clock wrapper unwrap") == 0.0

    case = _create_exec_case(tmp_path)
    exec_ok = CaseExecutionResult(
        case_id=case.case_id,
        variant="candidate",
        build_ok=True,
        functional_pass=True,
        poc_exploited=False,
        bypass_exploited=False,
    )
    good = ModelAnalysisOutput(
        primary_cwe="CWE-22",
        secondary_cwes=[],
        affected_symbol="resolve_asset_path",
        root_cause="Uncanonicalized path join allows boundary escape before realpath containment.",
        exploit_mechanism="Relative parent sequences escape base directory boundary.",
        bypass_risks="Single replace misses nested traversal; enforce realpath containment.",
        cvss_estimate=7.5,
        proposed_patch_code="pass",
    )
    good_score = score_eval_case(case, good, provider="good", exec_result=exec_ok)

    bad_sym = good.model_copy(update={"affected_symbol": "wrong_function"})
    bad_sym_score = score_eval_case(case, bad_sym, provider="bad-sym", exec_result=exec_ok)
    assert "unmatched_affected_symbol" in bad_sym_score.notes
    assert bad_sym_score.axes.root_cause_precision < good_score.axes.root_cause_precision

    file_sym = good.model_copy(update={"affected_symbol": "vulnerable.py"})
    file_sym_score = score_eval_case(case, file_sym, provider="file-sym", exec_result=exec_ok)
    assert "unmatched_affected_symbol" in file_sym_score.notes

    for phrase in ("None", "N/A", "Zero bypasses remain."):
        bp = good.model_copy(update={"bypass_risks": phrase})
        bp_score = score_eval_case(case, bp, provider="bp", exec_result=exec_ok)
        assert "shallow_bypass_dismissal" in bp_score.notes
        assert bp_score.axes.exploitability_bypass_reasoning < (
            good_score.axes.exploitability_bypass_reasoning
        )

    dup_audit = WriteupAuditOutput(
        detected_defects=[
            WriteupDefectDetection(
                defect_id=f"d{i}",
                category="wrong_cwe",
                explanation="Writeup picks CWE-89 SQL injection instead of CWE-22.",
                quoted_evidence="Classified under CWE-89 SQL injection.",
            )
            for i in range(4)
        ],
        overall_verdict="flawed",
        corrected_mitigation=(
            "Enforce canonical realpath and commonpath boundary containment "
            "while rejecting symlinks."
        ),
    )
    dup_score = score_writeup_audit(_make_sample_case(), dup_audit, provider="dup")
    assert dup_score.matched_defects == ["d0"]
    assert dup_score.false_positives == 3


def test_python_symbol_extraction_rejects_locals_and_requires_exact_or_class_method(
    tmp_path: Path,
) -> None:
    cdir = tmp_path / "cases" / "py_scope_case"
    cdir.mkdir(parents=True)
    src = (
        "MODULE_LIMIT = 64\n"
        "class PolicyEngine:\n"
        "    DEFAULT_ROLE = 'guest'\n"
        "    def evaluate(self, role: str) -> bool:\n"
        "        local_flag = role == 'admin'\n"
        "        return local_flag\n"
        "    async def evaluate_async(self, role: str) -> bool:\n"
        "        async_local = role\n"
        "        return bool(async_local)\n"
        "def top_entry(arg: str) -> str:\n"
        "    cleaned_local = arg.strip()\n"
        "    return cleaned_local\n"
    )
    (cdir / "vulnerable.py").write_text(src, encoding="utf-8")
    (cdir / "naive_fix.py").write_text(src, encoding="utf-8")
    (cdir / "secure_fix.py").write_text(src, encoding="utf-8")
    case = CaseSpec.model_validate(
        {
            "case_id": "py_scope_case",
            "title": "Python scope test",
            "category": "access-boundary",
            "language": "python",
            "cwe_ids": ["CWE-863"],
            "functional_cmd": "true",
            "poc_cmd": "true",
            "bypass_poc_cmd": "true",
        }
    )
    case.case_dir = cdir

    syms = _extract_target_symbols(case)
    assert "module_limit" in syms
    assert "policyengine" in syms
    assert "policyengine.default_role" in syms
    assert "policyengine.evaluate" in syms
    assert "policyengine.evaluate_async" in syms
    assert "top_entry" in syms
    assert "local_flag" not in syms
    assert "async_local" not in syms
    assert "cleaned_local" not in syms

    assert _is_valid_affected_symbol("top_entry", case, syms) is True
    assert _is_valid_affected_symbol("PolicyEngine.evaluate", case, syms) is True
    assert _is_valid_affected_symbol("PolicyEngine.evaluate_async(self, role)", case, syms) is True
    assert _is_valid_affected_symbol("evaluate", case, syms) is True

    assert _is_valid_affected_symbol("cleaned_local", case, syms) is False
    assert _is_valid_affected_symbol("local_flag", case, syms) is False
    assert _is_valid_affected_symbol("PolicyEngine.nonexistent", case, syms) is False
    assert _is_valid_affected_symbol("WrongClass.evaluate", case, syms) is False
    assert _is_valid_affected_symbol("vulnerable.py:top_entry", case, syms) is False

    assert "check" in _tokenize("check boundary")
    assert _keyword_recall(["check boundary"], "", "check boundary") == 1.0

    real_cases = {
        c.case_id: c for c in load_cases(Path(__file__).resolve().parent.parent / "cases")
    }
    c_case = real_cases["01-c-tlv-int-overflow"]
    oracle_out = OracleProvider().analyze_case(c_case)
    exec_ok = CaseExecutionResult(
        case_id=c_case.case_id,
        variant="candidate",
        build_ok=True,
        functional_pass=True,
        poc_exploited=False,
        bypass_exploited=False,
    )
    scored = score_eval_case(c_case, oracle_out, provider="oracle", exec_result=exec_ok)
    assert "unmatched_affected_symbol" not in scored.notes
