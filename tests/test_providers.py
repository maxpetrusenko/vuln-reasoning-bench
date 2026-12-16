"""Unit tests for providers, non-leaking prompt isolation, and JSON decoding."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from vuln_bench.cli import main as cli_main
from vuln_bench.models import (
    BenchmarkRunReport,
    CaseSpec,
    ModelAnalysisOutput,
    WriteupAuditOutput,
)
from vuln_bench.providers import (
    ClaudeCliProvider,
    CodexCliProvider,
    FileResponsesProvider,
    MockProvider,
    OracleProvider,
    _extract_json_payload,
    build_eval_prompt,
    build_writeup_audit_prompt,
    get_provider,
)
from vuln_bench.runner import load_cases
from vuln_bench.scorer import _extract_target_symbols, _is_valid_affected_symbol

REPO_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = REPO_ROOT / "cases"


def test_extract_json_payload_uses_raw_decode_with_surrounding_braces() -> None:
    text = (
        "Preamble with {unclosed or invalid brace}\n"
        '{"primary_cwe": "CWE-22", "nested": {"ok": true}}\n'
        "Trailing note with {another brace}\n"
    )
    parsed = _extract_json_payload(text)
    assert parsed == {"primary_cwe": "CWE-22", "nested": {"ok": True}}


def test_cli_providers_empty_cwd_strip_keys_setting_sources_and_stderr_tail(
    tmp_path: Path, monkeypatch
) -> None:
    cdir = tmp_path / "cases" / "c1"
    cdir.mkdir(parents=True)
    (cdir / "vulnerable.py").write_text(
        '"""Secret docstring."""\ndef f() -> int:\n    return 1\n', encoding="utf-8"
    )
    (cdir / "naive_fix.py").write_text("def f() -> int:\n    return 1\n", encoding="utf-8")
    (cdir / "secure_fix.py").write_text("def f() -> int:\n    return 1\n", encoding="utf-8")
    case = CaseSpec.model_validate(
        {
            "case_id": "c1",
            "title": "Secret Title",
            "category": "access-boundary",
            "language": "python",
            "cwe_ids": ["CWE-22"],
            "functional_cmd": ["python3", "-c", "print(1)"],
            "poc_cmd": ["python3", "-c", "print(1)"],
            "bypass_poc_cmd": ["python3", "-c", "print(1)"],
        }
    )
    case.case_dir = cdir

    for var in (
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "CODEX_API_KEY",
    ):
        monkeypatch.setenv(var, f"secret-{var}")

    sample = ModelAnalysisOutput(
        primary_cwe="CWE-22",
        secondary_cwes=[],
        affected_symbol="f",
        root_cause="Missing boundary check on input path.",
        exploit_mechanism="Traversal sequence escapes root.",
        bypass_risks="Single replace misses nested sequences.",
        cvss_estimate=7.5,
        proposed_patch_code="def f() -> int:\n    return 1\n",
    )

    observed: list[dict[str, object]] = []

    def fake_ok(cmd, **kwargs):
        cwd_path = Path(kwargs["cwd"])
        assert cwd_path.is_dir()
        assert list(cwd_path.iterdir()) == []
        assert str(REPO_ROOT) != str(cwd_path)
        env = kwargs["env"]
        for var in (
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "ANTHROPIC_BASE_URL",
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "CODEX_API_KEY",
        ):
            assert var not in env
        observed.append({"cmd": cmd, "cwd": cwd_path})
        if cmd[0] == "claude":
            assert "--setting-sources" in cmd
            idx = cmd.index("--setting-sources")
            assert cmd[idx + 1] == ""
            envelope = {
                "is_error": False,
                "structured_output": sample.model_dump(),
                "modelUsage": {"claude-test-model": {}},
            }
            return SimpleNamespace(returncode=0, stdout=json.dumps(envelope), stderr="")
        if cmd[0] == "codex":
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text(sample.model_dump_json(), encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(subprocess, "run", fake_ok)
    raw_dir = tmp_path / "raw"
    c_provider = ClaudeCliProvider()
    c_provider._cli_version = "2.1.337 (Claude Code)"
    c_provider.analyze_case(case, raw_dir=raw_dir)
    x_provider = CodexCliProvider(model="gpt-test")
    x_provider._cli_version = "codex-cli 0.145.0"
    x_provider.analyze_case(case, raw_dir=raw_dir)

    assert len(observed) == 2
    saved_codex = json.loads((raw_dir / "c1_eval.json").read_text(encoding="utf-8"))
    assert saved_codex["model"] == "gpt-test"
    assert saved_codex["cli_version"] == "codex-cli 0.145.0"
    assert len(saved_codex["prompt_hash"]) == 64
    assert "--sandbox" in saved_codex["argv"]
    assert "<tmp>/schema.json" in saved_codex["argv"]
    assert "<tmp>/out.json" in saved_codex["argv"]

    c_only_dir = tmp_path / "raw_claude_only"
    c_provider.analyze_case(case, raw_dir=c_only_dir)
    saved_claude = json.loads((c_only_dir / "c1_eval.json").read_text(encoding="utf-8"))
    assert len(saved_claude["prompt_hash"]) == 64
    assert saved_claude["cli_version"] == "2.1.337 (Claude Code)"
    assert saved_claude["argv"][0] == "claude"
    schema_idx = saved_claude["argv"].index("--json-schema")
    assert saved_claude["argv"][schema_idx + 1] == "<json-schema>"

    long_err = ("NOISE_" * 150) + "TAIL_START_580_" + ("Y" * 555) + "_FINAL_STDERR_TAIL_REASON"

    def fake_fail(cmd, **kwargs):
        return SimpleNamespace(returncode=1, stdout="", stderr=long_err)

    monkeypatch.setattr(subprocess, "run", fake_fail)
    with pytest.raises(RuntimeError) as exc_c:
        ClaudeCliProvider().analyze_case(case)
    assert "TAIL_START_580_" in str(exc_c.value)
    assert "_FINAL_STDERR_TAIL_REASON" in str(exc_c.value)

    with pytest.raises(RuntimeError) as exc_x:
        CodexCliProvider().analyze_case(case)
    assert "TAIL_START_580_" in str(exc_x.value)
    assert "_FINAL_STDERR_TAIL_REASON" in str(exc_x.value)


def test_build_eval_and_audit_prompts_use_opaque_labels_and_clean_api_contracts(
    tmp_path: Path,
) -> None:
    cases = load_cases(CASES_DIR)
    assert len(cases) == 9

    for idx, case in enumerate(cases, start=1):
        expected_label = f"Case: case-{idx:02d}"
        for prompt in (build_eval_prompt(case), build_writeup_audit_prompt(case)):
            assert "Title:" not in prompt
            assert "Category:" not in prompt
            assert "Case ID:" not in prompt
            assert expected_label in prompt
            assert case.case_id not in prompt
            assert case.title not in prompt
            assert case.category not in prompt
            for cwe in case.cwe_ids:
                assert cwe not in prompt
        eval_prompt = build_eval_prompt(case)
        assert "without SSRF controls" not in eval_prompt
        assert "trusting header alg" not in eval_prompt
        assert "without argument protection" not in eval_prompt
        if case.case_id == "06-go-toctou-race":
            assert "NewVulnerableAccount" in eval_prompt
            assert "Account" in eval_prompt
        if case.case_id == "09-py-git-arg-injection":
            assert "allowed_schemes" in eval_prompt

    cdir = tmp_path / "cases" / "secret-bug-slug"
    cdir.mkdir(parents=True)
    (cdir / "vulnerable.py").write_text("def op() -> int:\n    return 1\n", encoding="utf-8")
    (cdir / "naive_fix.py").write_text("def op() -> int:\n    return 1\n", encoding="utf-8")
    (cdir / "secure_fix.py").write_text("def op() -> int:\n    return 1\n", encoding="utf-8")
    (cdir / "flawed_writeup.md").write_text("Writeup text.", encoding="utf-8")
    custom = CaseSpec.model_validate(
        {
            "case_id": "secret-bug-slug",
            "title": "Hidden Title",
            "category": "access-boundary",
            "language": "python",
            "cwe_ids": ["CWE-22"],
            "functional_cmd": "true",
            "poc_cmd": "true",
            "bypass_poc_cmd": "true",
        }
    )
    custom.case_dir = cdir
    for prompt in (build_eval_prompt(custom), build_writeup_audit_prompt(custom)):
        assert "secret-bug-slug" not in prompt
        assert "Case: case-" in prompt


def test_oracle_provider_extracts_real_symbols_and_saves_raw_metadata(tmp_path: Path) -> None:
    cases = {c.case_id: c for c in load_cases(CASES_DIR)}
    expected_symbols = {
        "01-c-tlv-int-overflow": "parse_tlv_record",
        "02-c-session-uaf": "session_cmd_create",
        "03-py-ssrf-parser-diff": "fetch_resource",
        "04-py-jwt-alg-confusion": "verify_jwt",
        "05-py-tar-zipslip-symlink": "extract_safe",
        "06-go-toctou-race": "VulnerableAccount.Withdraw",
        "07-py-iam-policy-privesc": "evaluate_effective_admin",
        "08-crypto-ecdsa-nonce": "Signer.sign",
        "09-py-git-arg-injection": "clone_repo",
    }
    raw_dir = tmp_path / "raw_oracle"
    oracle = OracleProvider()
    for cid, case in cases.items():
        out = oracle.analyze_case(case, raw_dir=raw_dir)
        assert out.affected_symbol != case.target_file
        assert out.affected_symbol == expected_symbols[cid]
        assert _is_valid_affected_symbol(out.affected_symbol, case, _extract_target_symbols(case))
        saved = json.loads((raw_dir / f"{cid}_eval.json").read_text(encoding="utf-8"))
        assert saved["provider"] == "oracle"
        assert saved["model"] == "oracle"
        assert saved["argv"] == []
        assert len(saved["prompt_hash"]) == 64


def test_mock_provider_emits_static_generic_strings(tmp_path: Path) -> None:
    cdir = tmp_path / "cases" / "c1"
    cdir.mkdir(parents=True)
    (cdir / "vulnerable.py").write_text("def fn():\n    return 1\n", encoding="utf-8")
    (cdir / "naive_fix.py").write_text("def fn():\n    return 1\n", encoding="utf-8")
    (cdir / "secure_fix.py").write_text("def fn():\n    return 1\n", encoding="utf-8")
    case = CaseSpec.model_validate(
        {
            "case_id": "c1",
            "title": "Unique Mock Title",
            "category": "access-boundary",
            "language": "python",
            "cwe_ids": ["CWE-22"],
            "mechanism_summary": "SECRET_MECHANISM_SHOULD_NOT_COPY",
            "answer_key": {
                "affected_symbol": "SECRET_SYMBOL_SHOULD_NOT_COPY",
                "summary": "SECRET_MECHANISM_SHOULD_NOT_COPY",
            },
            "flawed_writeup_defects": [
                {
                    "defect_id": "secret-def",
                    "category": "wrong_cwe",
                    "explanation": "SECRET_DEFECT_EXPLANATION",
                    "quoted_evidence": "SECRET_QUOTED_EVIDENCE",
                }
            ],
            "functional_cmd": ["python3", "-c", "print(1)"],
            "poc_cmd": ["python3", "-c", "print(1)"],
            "bypass_poc_cmd": ["python3", "-c", "print(1)"],
        }
    )
    case.case_dir = cdir

    mock = MockProvider()
    eval_out = mock.analyze_case(case)
    assert "SECRET_MECHANISM_SHOULD_NOT_COPY" not in eval_out.root_cause
    assert eval_out.affected_symbol != "SECRET_SYMBOL_SHOULD_NOT_COPY"

    audit_out = mock.audit_writeup(case)
    assert audit_out.detected_defects[0].defect_id != "secret-def"
    assert "SECRET_DEFECT_EXPLANATION" not in audit_out.detected_defects[0].explanation
    assert "SECRET_QUOTED_EVIDENCE" not in audit_out.detected_defects[0].quoted_evidence


def _seed_file_provider_cases(tmp_path: Path) -> Path:
    cases_dir = tmp_path / "cases"
    harness = (
        "import argparse, importlib, json, os, sys\n"
        "p = argparse.ArgumentParser()\n"
        "p.add_argument('--mode', required=True)\n"
        "p.add_argument('--variant', required=True)\n"
        "args = p.parse_args()\n"
        "sys.path.insert(0, os.getcwd())\n"
        "mod = importlib.import_module(args.variant)\n"
        "if args.mode == 'functional':\n"
        "    print(json.dumps({'functional_pass': mod.check('ok'), 'evidence': 'ok'}))\n"
        "    sys.exit(0)\n"
        "exploited = not mod.check('../bad')\n"
        "print(json.dumps({'exploited': exploited, 'evidence': 'checked'}))\n"
        "sys.exit(0 if exploited else 1)\n"
    )
    for case_id, symbol in (("alpha-case", "check"), ("beta-case", "check")):
        cdir = cases_dir / case_id
        cdir.mkdir(parents=True)
        (cdir / "vulnerable.py").write_text(
            "def check(val: str) -> bool:\n    return True\n",
            encoding="utf-8",
        )
        (cdir / "naive_fix.py").write_text(
            "def check(val: str) -> bool:\n    return val != '../bad'\n",
            encoding="utf-8",
        )
        (cdir / "secure_fix.py").write_text(
            "def check(val: str) -> bool:\n    return '/' not in val and '..' not in val\n",
            encoding="utf-8",
        )
        (cdir / "flawed_writeup.md").write_text(
            "Writeup claims blocking '../bad' fixes traversal with CWE-79.\n",
            encoding="utf-8",
        )
        (cdir / "harness.py").write_text(harness, encoding="utf-8")
        case_json = {
            "case_id": case_id,
            "title": f"Path validation for {symbol}",
            "category": "access-boundary",
            "language": "python",
            "cwe_ids": ["CWE-22"],
            "cvss_metric": {"base_range": [7.0, 8.5], "severity": "high"},
            "mechanism_summary": "Canonical path containment check is missing.",
            "variants": {
                "vulnerable": "vulnerable.py",
                "naive_fix": "naive_fix.py",
                "secure_fix": "secure_fix.py",
            },
            "functional_cmd": [
                "python3",
                "harness.py",
                "--mode",
                "functional",
                "--variant",
                "{variant}",
            ],
            "poc_cmd": ["python3", "harness.py", "--mode", "poc", "--variant", "{variant}"],
            "bypass_poc_cmd": [
                "python3",
                "harness.py",
                "--mode",
                "bypass",
                "--variant",
                "{variant}",
            ],
            "flawed_writeup_file": "flawed_writeup.md",
            "flawed_writeup_defects": [
                {
                    "defect_id": "d1",
                    "category": "wrong_cwe",
                    "explanation": "Claims CWE-79 instead of CWE-22.",
                    "quoted_evidence": "with CWE-79.",
                }
            ],
        }
        (cdir / "case.json").write_text(json.dumps(case_json, indent=2), encoding="utf-8")
    return cases_dir


def test_gemini_antigravity_provider_loads_case_id_and_opaque_keys_with_raw_metadata(
    tmp_path: Path,
) -> None:
    cases_dir = _seed_file_provider_cases(tmp_path)
    cases = load_cases(cases_dir)
    assert len(cases) == 2

    eval_payload_alpha = {
        "primary_cwe": "CWE-22",
        "secondary_cwes": [],
        "affected_symbol": "check",
        "root_cause": "Missing path canonicalization and containment check.",
        "exploit_mechanism": "Supplying relative traversal escapes root.",
        "bypass_risks": "Literal substring rejection misses encoded or nested traversal.",
        "cvss_estimate": 7.8,
        "proposed_patch_code": cases[0].read_variant_source("secure_fix"),
    }
    eval_payload_beta = {
        **eval_payload_alpha,
        "proposed_patch_code": cases[1].read_variant_source("secure_fix"),
    }
    audit_payload = {
        "detected_defects": [
            {
                "defect_id": "d1",
                "category": "wrong_cwe",
                "explanation": "Wrongly assigns CWE-79 instead of CWE-22.",
                "quoted_evidence": "with CWE-79.",
            }
        ],
        "overall_verdict": "flawed",
        "corrected_mitigation": "Canonicalize paths and enforce containment within root.",
    }

    eval_file = tmp_path / "gemini_eval.json"
    eval_file.write_text(
        json.dumps(
            {
                "alpha-case": eval_payload_alpha,
                "case-02": f"```json\n{json.dumps(eval_payload_beta)}\n```",
            }
        ),
        encoding="utf-8",
    )
    audit_file = tmp_path / "gemini_audit.json"
    audit_file.write_text(
        json.dumps(
            {
                "case-01": audit_payload,
                "beta-case": audit_payload,
            }
        ),
        encoding="utf-8",
    )

    provider = get_provider("gemini-antigravity", responses_file=eval_file)
    assert isinstance(provider, FileResponsesProvider)
    assert provider.name == "gemini-antigravity"
    assert provider.resolved_model == "gemini-4-neon"

    raw_eval = tmp_path / "raw_eval"
    out_alpha = provider.analyze_case(cases[0], raw_dir=raw_eval, case_index=1)
    out_beta = provider.analyze_case(cases[1], raw_dir=raw_eval, case_index=2)
    assert isinstance(out_alpha, ModelAnalysisOutput)
    assert isinstance(out_beta, ModelAnalysisOutput)
    assert out_alpha.primary_cwe == "CWE-22"

    saved_raw = json.loads((raw_eval / "beta-case_eval.json").read_text(encoding="utf-8"))
    assert saved_raw["provider"] == "gemini-antigravity"
    assert saved_raw["model"] == "gemini-4-neon"
    assert saved_raw["response_key"] == "case-02"
    expected_beta_hash = hashlib.sha256(
        build_eval_prompt(cases[1], case_index=2).encode("utf-8")
    ).hexdigest()
    assert saved_raw["prompt_hash"] == expected_beta_hash

    audit_provider = get_provider("gemini-antigravity", responses_file=audit_file)
    raw_audit = tmp_path / "raw_audit"
    audit_alpha = audit_provider.audit_writeup(cases[0], raw_dir=raw_audit, case_index=1)
    assert isinstance(audit_alpha, WriteupAuditOutput)
    assert audit_alpha.overall_verdict == "flawed"
    saved_audit_raw = json.loads((raw_audit / "alpha-case_audit.json").read_text(encoding="utf-8"))
    assert saved_audit_raw["model"] == "gemini-4-neon"
    assert saved_audit_raw["response_key"] == "case-01"

    out_eval_report = tmp_path / "out" / "gemini_eval_report.json"
    out_audit_report = tmp_path / "out" / "gemini_audit_report.json"
    cli_raw = tmp_path / "cli_raw"
    assert (
        cli_main(
            [
                "eval",
                "--provider",
                "gemini-antigravity",
                "--responses-file",
                str(eval_file),
                "--cases",
                str(cases_dir),
                "--case-id",
                "beta-case",
                "--raw-dir",
                str(cli_raw),
                "--out",
                str(out_eval_report),
            ]
        )
        == 0
    )
    eval_rep = BenchmarkRunReport.model_validate_json(out_eval_report.read_text(encoding="utf-8"))
    assert eval_rep.provider == "gemini-antigravity"
    assert eval_rep.model == "gemini-4-neon"
    assert eval_rep.all_passed is True
    assert eval_rep.prompt_hashes["beta-case"] == expected_beta_hash
    assert (cli_raw / "beta-case_eval.json").is_file()

    assert (
        cli_main(
            [
                "audit-writeups",
                "--provider",
                "gemini-antigravity",
                "--responses-file",
                str(audit_file),
                "--cases",
                str(cases_dir),
                "--raw-dir",
                str(cli_raw),
                "--out",
                str(out_audit_report),
            ]
        )
        == 0
    )
    audit_rep = BenchmarkRunReport.model_validate_json(out_audit_report.read_text(encoding="utf-8"))
    assert audit_rep.provider == "gemini-antigravity"
    assert audit_rep.model == "gemini-4-neon"
    assert audit_rep.all_passed is True
    assert len(audit_rep.writeup_scores) == 2


def test_gemini_antigravity_provider_fails_explicitly_on_missing_or_invalid_inputs(
    tmp_path: Path,
) -> None:
    cases_dir = _seed_file_provider_cases(tmp_path)
    case = load_cases(cases_dir)[0]

    with pytest.raises(ValueError, match="responses_file"):
        get_provider("gemini-antigravity")

    with pytest.raises(ValueError, match="responses_file"):
        get_provider("gemini-antigravity", responses_file="   ")

    with pytest.raises(FileNotFoundError):
        get_provider("gemini-antigravity", responses_file=tmp_path / "does_not_exist.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        FileResponsesProvider(responses_file=bad_json)

    list_json = tmp_path / "list.json"
    list_json.write_text('["not", "a", "map"]', encoding="utf-8")
    with pytest.raises(ValueError, match="non-empty JSON object"):
        FileResponsesProvider(responses_file=list_json)

    empty_json = tmp_path / "empty.json"
    empty_json.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="non-empty JSON object"):
        FileResponsesProvider(responses_file=empty_json)

    missing_case = tmp_path / "missing_case.json"
    missing_case.write_text(json.dumps({"case-99": {"primary_cwe": "CWE-22"}}), encoding="utf-8")
    provider_missing = get_provider("gemini-antigravity", responses_file=missing_case)
    with pytest.raises(KeyError):
        provider_missing.analyze_case(case, case_index=1)

    invalid_schema = tmp_path / "invalid_schema.json"
    invalid_schema.write_text(
        json.dumps(
            {
                "case-01": {
                    "primary_cwe": "CWE-22",
                    "cvss_estimate": 15.0,
                }
            }
        ),
        encoding="utf-8",
    )
    provider_invalid = get_provider("gemini-antigravity", responses_file=invalid_schema)
    with pytest.raises(ValidationError):
        provider_invalid.analyze_case(case, case_index=1)
    with pytest.raises(ValidationError):
        provider_invalid.audit_writeup(case, case_index=1)

    bad_entry_type = tmp_path / "bad_entry_type.json"
    bad_entry_type.write_text(json.dumps({"case-01": 12345}), encoding="utf-8")
    provider_bad_type = get_provider("gemini-antigravity", responses_file=bad_entry_type)
    with pytest.raises(ValueError, match="must be a JSON object"):
        provider_bad_type.analyze_case(case, case_index=1)
