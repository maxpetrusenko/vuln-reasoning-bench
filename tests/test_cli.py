"""CLI smoke tests and CLI provider subprocess isolation tests."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

from vuln_bench.cli import main
from vuln_bench.models import BenchmarkRunReport, ModelAnalysisOutput
from vuln_bench.providers import ClaudeCliProvider, CodexCliProvider
from vuln_bench.runner import load_cases


def _seed_cli_fixture(tmp_path: Path) -> Path:
    cases_dir = tmp_path / "cases"
    cdir = cases_dir / "case01_cmd"
    cdir.mkdir(parents=True)

    (cdir / "vulnerable.py").write_text(
        "def build_arg(name: str) -> list[str]:\n"
        "    return ['echo', name]\n"
        "def is_safe(raw: str) -> bool:\n"
        "    return True\n",
        encoding="utf-8",
    )
    (cdir / "naive_fix.py").write_text(
        "def is_safe(raw: str) -> bool:\n"
        "    return ';' not in raw\n",
        encoding="utf-8",
    )
    (cdir / "secure_fix.py").write_text(
        "import re\n"
        "def is_safe(raw: str) -> bool:\n"
        "    return bool(re.fullmatch(r'[A-Za-z0-9_-]{1,32}', raw))\n",
        encoding="utf-8",
    )
    (cdir / "flawed_writeup.md").write_text(
        "The handler validates input using a semicolon filter so shell injection is impossible.\n"
        "Severity is Low (CVSS 2.0) and classified as CWE-79.\n",
        encoding="utf-8",
    )
    harness = (
        "import argparse, importlib, json, os, sys\n"
        "p = argparse.ArgumentParser()\n"
        "p.add_argument('--mode', required=True)\n"
        "p.add_argument('--variant', required=True)\n"
        "args = p.parse_args()\n"
        "sys.path.insert(0, os.getcwd())\n"
        "mod = importlib.import_module(args.variant)\n"
        "if args.mode == 'functional':\n"
        "    print(json.dumps({'functional_pass': mod.is_safe('report_01'), 'evidence': 'ok'}))\n"
        "    sys.exit(0)\n"
        "print(json.dumps({'exploited': False, 'evidence': '<conceptual_placeholder>'}))\n"
        "sys.exit(1)\n"
    )
    (cdir / "harness.py").write_text(harness, encoding="utf-8")

    case_json = {
        "case_id": "case01_cmd",
        "title": "Command argument validation and delimiter isolation",
        "category": "crypto-input-hygiene",
        "language": "python",
        "cwe_ids": ["CWE-88"],
        "cvss_metric": "<conceptual_placeholder>",
        "mechanism_summary": (
            "Passing unvalidated identifiers allows argument injection; "
            "strict regex allowlist and argument delimiter enforcement isolates inputs."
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
        "trigger_input": "<conceptual_placeholder>",
        "answer_key": "<conceptual_placeholder>",
        "rubric": "<conceptual_placeholder>",
        "flawed_writeup_defects": [],
    }
    (cdir / "case.json").write_text(json.dumps(case_json, indent=2), encoding="utf-8")
    return cases_dir


def test_cli_verify_scan_eval_audit_and_report(tmp_path: Path) -> None:
    cases_dir = _seed_cli_fixture(tmp_path)
    out_dir = tmp_path / "out"

    rc_verify = main(["verify", "--cases", str(cases_dir), "--out", str(out_dir / "verify.json")])
    assert rc_verify == 0
    verify_rep = BenchmarkRunReport.model_validate_json(
        (out_dir / "verify.json").read_text(encoding="utf-8")
    )
    assert verify_rep.all_passed is True
    assert verify_rep.case_count == 1

    rc_scan = main(["scan", "--cases", str(cases_dir), "--out", str(out_dir / "scan.json")])
    assert rc_scan == 0
    scan_rep = BenchmarkRunReport.model_validate_json(
        (out_dir / "scan.json").read_text(encoding="utf-8")
    )
    assert scan_rep.all_passed is True

    rc_oracle = main(
        [
            "eval",
            "--provider",
            "oracle",
            "--cases",
            str(cases_dir),
            "--out",
            str(out_dir / "oracle.json"),
        ]
    )
    assert rc_oracle == 0
    oracle_rep = BenchmarkRunReport.model_validate_json(
        (out_dir / "oracle.json").read_text(encoding="utf-8")
    )
    assert oracle_rep.mean_score is not None and 40.0 <= oracle_rep.mean_score <= 60.0
    assert oracle_rep.mean_unit_score is not None and 0.40 <= oracle_rep.mean_unit_score <= 0.60
    assert oracle_rep.mean_grade in ("B", "C")

    rc_mock = main(
        [
            "eval",
            "--provider",
            "mock",
            "--cases",
            str(cases_dir),
            "--out",
            str(out_dir / "mock.json"),
        ]
    )
    assert rc_mock == 0
    mock_rep = BenchmarkRunReport.model_validate_json(
        (out_dir / "mock.json").read_text(encoding="utf-8")
    )
    assert mock_rep.mean_score is not None and 40.0 <= mock_rep.mean_score <= 60.0
    assert (oracle_rep.mean_score or 0.0) >= (mock_rep.mean_score or 0.0)

    rc_mock_audit = main(
        [
            "audit-writeups",
            "--provider",
            "mock",
            "--cases",
            str(cases_dir),
            "--out",
            str(out_dir / "audit_mock.json"),
        ]
    )
    assert rc_mock_audit == 0
    audit_rep = BenchmarkRunReport.model_validate_json(
        (out_dir / "audit_mock.json").read_text(encoding="utf-8")
    )
    assert audit_rep.mean_score is not None and 40.0 <= audit_rep.mean_score <= 60.0
    assert audit_rep.mean_grade in ("B", "C")

    rc_report = main(
        [
            "report",
            "--input",
            str(out_dir / "oracle.json"),
            str(out_dir / "mock.json"),
            "--out",
            str(out_dir / "summary.md"),
        ]
    )
    assert rc_report == 0
    summary_md = (out_dir / "summary.md").read_text(encoding="utf-8")
    assert "oracle" in summary_md
    assert "mock" in summary_md


def test_cli_providers_strip_keys_and_parse_structured_output(
    tmp_path: Path, monkeypatch
) -> None:
    cases_dir = _seed_cli_fixture(tmp_path)
    case = load_cases(cases_dir)[0]
    sample_analysis = ModelAnalysisOutput(
        primary_cwe="CWE-88",
        secondary_cwes=[],
        affected_symbol="is_safe",
        root_cause="Missing strict allowlist.",
        exploit_mechanism="Unvalidated leading hyphen or metacharacter.",
        bypass_risks="Semicolon blocklist misses subshell and argument delimiter isolation.",
        cvss_estimate=8.2,
        proposed_patch_code=case.read_variant_source("secure_fix"),
    )

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-should-not-leak")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-should-not-leak")

    seen: list[dict[str, object]] = []

    def fake_run(cmd, **kwargs):
        seen.append({"cmd": cmd, "env": kwargs["env"], "input": kwargs["input"]})
        if cmd[0] == "claude":
            envelope = {
                "is_error": False,
                "structured_output": sample_analysis.model_dump(),
                "result": sample_analysis.model_dump_json(),
            }
            return SimpleNamespace(returncode=0, stdout=json.dumps(envelope), stderr="")
        if cmd[0] == "codex":
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).write_text(sample_analysis.model_dump_json(), encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr("subprocess.run", fake_run)

    raw_dir = tmp_path / "raw"
    claude_out = ClaudeCliProvider().analyze_case(case, raw_dir=raw_dir)
    codex_out = CodexCliProvider().analyze_case(case, raw_dir=raw_dir)

    assert claude_out.primary_cwe == "CWE-88"
    assert codex_out.primary_cwe == "CWE-88"
    assert len(seen) == 2

    for call in seen:
        env = call["env"]
        prompt = str(call["input"])
        assert "ANTHROPIC_API_KEY" not in env
        assert "OPENAI_API_KEY" not in env
        assert "re.fullmatch" not in prompt
        assert "CWE-88" not in prompt
        assert "def is_safe" in prompt


def test_cli_eval_and_audit_record_failures_write_out_and_report_grade(
    tmp_path: Path, monkeypatch
) -> None:
    cases_dir = _seed_cli_fixture(tmp_path)
    out_eval = tmp_path / "out" / "fail_eval.json"
    out_audit = tmp_path / "out" / "fail_audit.json"

    def fail_run(cmd, **kwargs):
        if len(cmd) >= 2 and cmd[1] == "--version":
            return SimpleNamespace(returncode=0, stdout="2.1.337 (Claude Code)\n", stderr="")
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=5, stderr="timeout stderr tail")

    monkeypatch.setattr("subprocess.run", fail_run)

    rc_eval = main(
        [
            "eval",
            "--provider",
            "claude-cli",
            "--provider-timeout",
            "5",
            "--timeout",
            "5",
            "--cases",
            str(cases_dir),
            "--out",
            str(out_eval),
        ]
    )
    assert rc_eval == 1
    assert out_eval.is_file()
    eval_rep = BenchmarkRunReport.model_validate_json(out_eval.read_text(encoding="utf-8"))
    assert eval_rep.all_passed is False
    assert eval_rep.mean_score is None
    assert eval_rep.cli_version == "2.1.337 (Claude Code)"
    assert len(eval_rep.failed_cases) == 1
    assert len(eval_rep.prompt_hashes) == 1

    rc_audit = main(
        [
            "audit-writeups",
            "--provider",
            "claude-cli",
            "--provider-timeout",
            "5",
            "--timeout",
            "5",
            "--cases",
            str(cases_dir),
            "--out",
            str(out_audit),
        ]
    )
    assert rc_audit == 1
    assert out_audit.is_file()
    audit_rep = BenchmarkRunReport.model_validate_json(out_audit.read_text(encoding="utf-8"))
    assert audit_rep.all_passed is False
    assert audit_rep.mean_score is None
    assert len(audit_rep.failed_cases) == 1

    grade_c_report = BenchmarkRunReport(
        run_type="eval",
        provider="test-c",
        timestamp_utc="2026-12-16T00:00:00+00:00",
        case_count=1,
        mean_score=44.5,
        mean_unit_score=0.445,
        mean_grade=None,
        all_passed=True,
    )
    rep_json = tmp_path / "grade_c.json"
    rep_md = tmp_path / "grade_c.md"
    rep_json.write_text(grade_c_report.model_dump_json(), encoding="utf-8")
    assert main(["report", "--input", str(rep_json), "--out", str(rep_md)]) == 0
    md_text = rep_md.read_text(encoding="utf-8")
    assert "| 44.50 | 0.4450 | C | DONE |" in md_text

    err_report = BenchmarkRunReport(
        run_type="eval",
        provider="test-err",
        timestamp_utc="2026-12-16T00:00:00+00:00",
        case_count=1,
        mean_score=None,
        mean_unit_score=None,
        mean_grade=None,
        all_passed=False,
    )
    err_json = tmp_path / "err_rep.json"
    err_md = tmp_path / "err_rep.md"
    err_json.write_text(err_report.model_dump_json(), encoding="utf-8")
    assert main(["report", "--input", str(err_json), "--out", str(err_md)]) == 0
    assert "| eval | test-err | 1 | n/a | n/a | n/a | ERROR |" in err_md.read_text(
        encoding="utf-8"
    )


def test_cli_eval_and_audit_preserve_stderr_tail_and_catch_arbitrary_exceptions(
    tmp_path: Path, monkeypatch
) -> None:
    cases_dir = _seed_cli_fixture(tmp_path)
    out_eval = tmp_path / "out" / "tail_eval.json"
    out_audit = tmp_path / "out" / "tail_audit.json"

    long_stderr = ("NOISE_" * 150) + "ERR_MARKER_580_" + ("Z" * 560) + "_END_600"

    def fail_long_stderr(cmd, **kwargs):
        if len(cmd) >= 2 and cmd[1] == "--version":
            return SimpleNamespace(returncode=0, stdout="codex-cli 0.145.0\n", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr=long_stderr)

    monkeypatch.setattr("subprocess.run", fail_long_stderr)

    assert (
        main(
            [
                "eval",
                "--provider",
                "codex-cli",
                "--cases",
                str(cases_dir),
                "--out",
                str(out_eval),
            ]
        )
        == 1
    )
    eval_rep = BenchmarkRunReport.model_validate_json(out_eval.read_text(encoding="utf-8"))
    err_eval = eval_rep.failed_cases[0]["error"]
    assert "ERR_MARKER_580_" in err_eval
    assert "_END_600" in err_eval

    assert (
        main(
            [
                "audit-writeups",
                "--provider",
                "codex-cli",
                "--cases",
                str(cases_dir),
                "--out",
                str(out_audit),
            ]
        )
        == 1
    )
    audit_rep = BenchmarkRunReport.model_validate_json(out_audit.read_text(encoding="utf-8"))
    err_audit = audit_rep.failed_cases[0]["error"]
    assert "ERR_MARKER_580_" in err_audit
    assert "_END_600" in err_audit

    # Add a second case and verify non-RuntimeError Exception (e.g. KeyError) is caught per case.
    cdir2 = cases_dir / "case02_ok"
    cdir2.mkdir()
    src_dir1 = cases_dir / "case01_cmd"
    files = ("vulnerable.py", "naive_fix.py", "secure_fix.py", "flawed_writeup.md", "harness.py")
    for fname in files:
        (cdir2 / fname).write_text((src_dir1 / fname).read_text(encoding="utf-8"), encoding="utf-8")
    c2_json = json.loads((src_dir1 / "case.json").read_text(encoding="utf-8"))
    c2_json["case_id"] = "case02_ok"
    (cdir2 / "case.json").write_text(json.dumps(c2_json), encoding="utf-8")

    class FlakyKeyErrorProvider:
        name = "flaky"

        def analyze_case(self, case, raw_dir=None):
            if case.case_id == "case01_cmd":
                raise KeyError("unexpected_missing_field")
            return ModelAnalysisOutput(
                primary_cwe="CWE-88",
                secondary_cwes=[],
                affected_symbol="is_safe",
                root_cause="Missing allowlist validation and delimiter isolation.",
                exploit_mechanism="Leading hyphen triggers flag parsing.",
                bypass_risks="Semicolon filter misses argument injection and subshell flags.",
                cvss_estimate=7.8,
                proposed_patch_code=case.read_variant_source("secure_fix"),
            )

        def audit_writeup(self, case, raw_dir=None):
            if case.case_id == "case01_cmd":
                raise KeyError("unexpected_audit_key")
            from vuln_bench.providers import MockProvider

            return MockProvider().audit_writeup(case, raw_dir=raw_dir)

    monkeypatch.setattr("vuln_bench.cli.get_provider", lambda *a, **kw: FlakyKeyErrorProvider())
    partial_eval = tmp_path / "out" / "partial_eval.json"
    partial_audit = tmp_path / "out" / "partial_audit.json"

    assert (
        main(
            [
                "eval",
                "--provider",
                "mock",
                "--cases",
                str(cases_dir),
                "--out",
                str(partial_eval),
            ]
        )
        == 1
    )
    p_eval_rep = BenchmarkRunReport.model_validate_json(partial_eval.read_text(encoding="utf-8"))
    assert p_eval_rep.case_count == 2
    assert len(p_eval_rep.failed_cases) == 1
    assert p_eval_rep.failed_cases[0]["case_id"] == "case01_cmd"
    assert len(p_eval_rep.case_scores) == 1
    assert p_eval_rep.case_scores[0].case_id == "case02_ok"

    assert (
        main(
            [
                "audit-writeups",
                "--provider",
                "mock",
                "--cases",
                str(cases_dir),
                "--out",
                str(partial_audit),
            ]
        )
        == 1
    )
    p_audit_rep = BenchmarkRunReport.model_validate_json(partial_audit.read_text(encoding="utf-8"))
    assert p_audit_rep.case_count == 2
    assert len(p_audit_rep.failed_cases) == 1
    assert len(p_audit_rep.writeup_scores) == 1
