"""Unit tests for providers, non-leaking prompt isolation, and JSON decoding."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from vuln_bench.models import CaseSpec, ModelAnalysisOutput
from vuln_bench.providers import (
    ClaudeCliProvider,
    CodexCliProvider,
    MockProvider,
    OracleProvider,
    _extract_json_payload,
    build_eval_prompt,
    build_writeup_audit_prompt,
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
