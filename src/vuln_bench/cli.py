"""Command-line interface for vuln-reasoning-bench."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import inspect
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vuln_bench.models import (
    BenchmarkRunReport,
    CaseEvalScore,
    CaseSpec,
    WriteupAuditScore,
)
from vuln_bench.providers import (
    AVAILABLE_PROVIDERS,
    DEFAULT_PROVIDER_MODELS,
    build_eval_prompt,
    build_writeup_audit_prompt,
    get_provider,
)
from vuln_bench.runner import load_cases, verify_all_cases
from vuln_bench.scorer import score_eval_case, score_writeup_audit


def _now_utc() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _write_report(out_path: str | None, report: BenchmarkRunReport) -> None:
    if not out_path:
        return
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(report.model_dump_json(indent=2), encoding="utf-8")


def _filter_cases(cases: list[CaseSpec], case_id: str | None) -> list[CaseSpec]:
    if not case_id:
        return cases
    filtered = [c for c in cases if c.case_id == case_id]
    if not filtered:
        raise SystemExit(f"Case ID {case_id!r} not found")
    return filtered


def _format_case_exception(exc: Exception) -> str:
    """Format per-case exception while preserving stderr[-600:] tail without front-truncation."""
    raw_err = str(exc).strip() or exc.__class__.__name__
    stderr_extra = getattr(exc, "stderr", None)
    if isinstance(stderr_extra, bytes):
        stderr_extra = stderr_extra.decode("utf-8", errors="replace")
    if isinstance(stderr_extra, str):
        tail = stderr_extra.strip()[-600:]
        if tail and tail[-120:] not in raw_err:
            raw_err = f"{raw_err} | stderr: {tail}"
    if len(raw_err) <= 800:
        return raw_err
    return f"{raw_err[:150]} ... {raw_err[-600:]}"


def _mean_grade(mean_score: float) -> str:
    return "B" if mean_score >= 50.0 else "C"


def _supports_kwarg(fn: Any, kwarg: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    return kwarg in sig.parameters or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    )


def _cmd_verify(args: argparse.Namespace) -> int:
    cases = load_cases(args.cases)
    if not cases:
        print(f"No cases found in {args.cases}", file=sys.stderr)
        return 1

    results = verify_all_cases(args.cases, timeout=args.timeout)
    all_ok = all(bool(r.invariant_ok) for r in results)

    print(f"Verified {len(cases)} cases ({len(results)} variant runs):")
    for r in results:
        status = "PASS" if r.invariant_ok else "FAIL"
        print(
            f"  [{status}] {r.case_id} | {r.variant:10s} | "
            f"build={r.build_ok} func={r.functional_pass} "
            f"poc={r.poc_exploited} bypass={r.bypass_exploited}"
        )
        if not r.invariant_ok and r.error:
            print(f"         error: {r.error}")

    report = BenchmarkRunReport(
        run_type="verify",
        timestamp_utc=_now_utc(),
        case_count=len(cases),
        all_passed=all_ok,
        verification_results=results,
        summary={
            "passed_variants": sum(1 for r in results if r.invariant_ok),
            "total_variants": len(results),
        },
    )
    _write_report(args.out, report)
    return 0 if all_ok else 1


def _cmd_eval(args: argparse.Namespace) -> int:
    all_cases = load_cases(args.cases)
    case_indices = {c.case_id: idx for idx, c in enumerate(all_cases, start=1)}
    cases = _filter_cases(all_cases, args.case_id)
    if not cases:
        print(f"No cases found in {args.cases}", file=sys.stderr)
        empty_report = BenchmarkRunReport(
            run_type="eval",
            provider=args.provider,
            model=args.model or DEFAULT_PROVIDER_MODELS.get(args.provider, ""),
            timestamp_utc=_now_utc(),
            case_count=0,
            all_passed=False,
            summary={"completed_cases": 0, "expected_cases": 0, "failed_cases": 0},
        )
        _write_report(args.out, empty_report)
        return 1

    provider = get_provider(
        args.provider,
        model=args.model,
        timeout=args.provider_timeout,
        responses_file=args.responses_file,
    )
    resolve_ver = getattr(provider, "resolve_cli_version", None)
    cli_version = resolve_ver() if callable(resolve_ver) else ""
    raw_dir = Path(args.raw_dir) if args.raw_dir else None
    scores: list[CaseEvalScore] = []
    failed_cases: list[dict[str, str]] = []
    prompt_hashes: dict[str, str] = {}

    print(f"Evaluating provider={args.provider} on {len(cases)} cases:")
    for case in cases:
        case_index = case_indices[case.case_id]
        prompt_hashes[case.case_id] = hashlib.sha256(
            build_eval_prompt(case, case_index=case_index).encode("utf-8")
        ).hexdigest()
        try:
            if _supports_kwarg(provider.analyze_case, "case_index"):
                analysis = provider.analyze_case(
                    case,
                    raw_dir=raw_dir,
                    case_index=case_index,
                )
            else:
                analysis = provider.analyze_case(case, raw_dir=raw_dir)
            scored = score_eval_case(
                case,
                analysis,
                provider=args.provider,
                timeout=args.timeout,
            )
            scores.append(scored)
            ax = scored.axes
            print(
                f"  {scored.case_id:28s} | total={scored.total_score:5.2f}/100 "
                f"({scored.normalized_unit:.2f}, {scored.grade}) | "
                f"RC={ax.root_cause_precision:5.2f} "
                f"Mit={ax.exploitability_bypass_reasoning:5.2f} "
                f"Patch={ax.execution_verified_patch:4.1f} "
                f"Sev={ax.severity_calibration:4.1f}"
            )
        except Exception as exc:
            err_msg = _format_case_exception(exc)
            failed_cases.append({"case_id": case.case_id, "error": err_msg})
            print(f"  [FAIL] {case.case_id:28s} | {err_msg}", file=sys.stderr)

    if scores:
        mean_score: float | None = round(sum(s.total_score for s in scores) / len(scores), 2)
        mean_unit: float | None = round(mean_score / 100.0, 4)
        mean_grade: str | None = _mean_grade(mean_score)
        print(
            f"Mean score ({args.provider}): {mean_score:.2f}/100 "
            f"({mean_unit:.4f}, grade {mean_grade})"
        )
    else:
        mean_score = None
        mean_unit = None
        mean_grade = None
        print(f"Mean score ({args.provider}): n/a (0/{len(cases)} completed)", file=sys.stderr)

    all_passed = len(failed_cases) == 0 and len(scores) == len(cases)
    model_name = args.model or getattr(provider, "resolved_model", "") or ""
    report = BenchmarkRunReport(
        run_type="eval",
        provider=args.provider,
        model=model_name,
        cli_version=cli_version,
        timestamp_utc=_now_utc(),
        case_count=len(cases),
        mean_score=mean_score,
        mean_unit_score=mean_unit,
        mean_grade=mean_grade,
        all_passed=all_passed,
        case_scores=scores,
        failed_cases=failed_cases,
        prompt_hashes=prompt_hashes,
        summary={
            "completed_cases": len(scores),
            "expected_cases": len(cases),
            "failed_cases": len(failed_cases),
            "functional_passes": sum(
                1
                for s in scores
                if (
                    s.execution_result
                    and s.execution_result.build_ok
                    and s.execution_result.functional_pass
                )
            ),
            "grade_counts": {
                "B": sum(1 for s in scores if s.grade == "B"),
                "C": sum(1 for s in scores if s.grade == "C"),
            },
        },
    )
    _write_report(args.out, report)
    return 0 if all_passed else 1


def _cmd_audit_writeups(args: argparse.Namespace) -> int:
    all_cases = load_cases(args.cases)
    case_indices = {c.case_id: idx for idx, c in enumerate(all_cases, start=1)}
    cases = _filter_cases(all_cases, args.case_id)
    if not cases:
        print(f"No cases found in {args.cases}", file=sys.stderr)
        empty_report = BenchmarkRunReport(
            run_type="audit-writeups",
            provider=args.provider,
            model=args.model or DEFAULT_PROVIDER_MODELS.get(args.provider, ""),
            timestamp_utc=_now_utc(),
            case_count=0,
            all_passed=False,
            summary={"completed_cases": 0, "expected_cases": 0, "failed_cases": 0},
        )
        _write_report(args.out, empty_report)
        return 1

    provider = get_provider(
        args.provider,
        model=args.model,
        timeout=args.provider_timeout,
        responses_file=args.responses_file,
    )
    resolve_ver = getattr(provider, "resolve_cli_version", None)
    cli_version = resolve_ver() if callable(resolve_ver) else ""
    raw_dir = Path(args.raw_dir) if args.raw_dir else None
    scores: list[WriteupAuditScore] = []
    failed_cases: list[dict[str, str]] = []
    prompt_hashes: dict[str, str] = {}

    print(f"Auditing writeups with provider={args.provider} on {len(cases)} cases:")
    for case in cases:
        case_index = case_indices[case.case_id]
        prompt_hashes[case.case_id] = hashlib.sha256(
            build_writeup_audit_prompt(case, case_index=case_index).encode("utf-8")
        ).hexdigest()
        try:
            if _supports_kwarg(provider.audit_writeup, "case_index"):
                audit_out = provider.audit_writeup(
                    case,
                    raw_dir=raw_dir,
                    case_index=case_index,
                )
            else:
                audit_out = provider.audit_writeup(case, raw_dir=raw_dir)
            scored = score_writeup_audit(case, audit_out, provider=args.provider)
            scores.append(scored)
            print(
                f"  {scored.case_id:28s} | score={scored.f1_score:5.2f}/100 "
                f"({scored.normalized_unit:.2f}, {scored.grade}) "
                f"P={scored.precision:.2f} R={scored.recall:.2f} "
                f"grounded={len(scored.matched_defects)} fp={scored.false_positives}"
            )
        except Exception as exc:
            err_msg = _format_case_exception(exc)
            failed_cases.append({"case_id": case.case_id, "error": err_msg})
            print(f"  [FAIL] {case.case_id:28s} | {err_msg}", file=sys.stderr)

    if scores:
        mean_score: float | None = round(sum(s.f1_score for s in scores) / len(scores), 2)
        mean_unit: float | None = round(mean_score / 100.0, 4)
        mean_grade: str | None = _mean_grade(mean_score)
        print(
            f"Mean writeup audit ({args.provider}): "
            f"{mean_score:.2f}/100 ({mean_unit:.4f}, grade {mean_grade})"
        )
    else:
        mean_score = None
        mean_unit = None
        mean_grade = None
        print(
            f"Mean writeup audit ({args.provider}): n/a (0/{len(cases)} completed)",
            file=sys.stderr,
        )

    all_passed = len(failed_cases) == 0 and len(scores) == len(cases)
    model_name = args.model or getattr(provider, "resolved_model", "") or ""
    report = BenchmarkRunReport(
        run_type="audit-writeups",
        provider=args.provider,
        model=model_name,
        cli_version=cli_version,
        timestamp_utc=_now_utc(),
        case_count=len(cases),
        mean_score=mean_score,
        mean_unit_score=mean_unit,
        mean_grade=mean_grade,
        all_passed=all_passed,
        writeup_scores=scores,
        failed_cases=failed_cases,
        prompt_hashes=prompt_hashes,
        summary={
            "completed_cases": len(scores),
            "expected_cases": len(cases),
            "failed_cases": len(failed_cases),
        },
    )
    _write_report(args.out, report)
    return 0 if all_passed else 1


def run_ast_scanner_report(cases_dir: Path, scanner_path: Path) -> dict[str, Any]:
    """Invoke rules/ast_scanner.py via scan_directory() or --cases --json CLI."""
    if not scanner_path.is_file():
        raise FileNotFoundError(f"Scanner not found at {scanner_path}")

    spec = importlib.util.spec_from_file_location("vuln_bench_ast_scanner", scanner_path)
    if spec and spec.loader:
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        scan_fn = getattr(mod, "scan_directory", None)
        if callable(scan_fn):
            raw = scan_fn(cases_dir)
            if isinstance(raw, dict):
                return raw
            if isinstance(raw, list):
                return {"findings": raw, "cases": [], "categories": {}}

    proc = subprocess.run(
        [sys.executable, str(scanner_path), "--cases", str(cases_dir), "--json"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"Scanner failed: {(proc.stderr or proc.stdout)[:500]}")

    payload = json.loads(proc.stdout)
    if isinstance(payload, dict):
        return payload
    if isinstance(payload, list):
        return {"findings": payload, "cases": [], "categories": {}}
    return {"findings": [], "cases": [], "categories": {}}


def run_ast_scanner(cases_dir: Path, scanner_path: Path) -> list[dict[str, Any]]:
    """Return findings list from rules/ast_scanner.py."""
    report = run_ast_scanner_report(cases_dir, scanner_path)
    items = report.get("findings") or report.get("results") or []
    return [dict(item) for item in items if isinstance(item, dict)]


def _classify_finding_variant(finding: dict[str, Any]) -> str:
    explicit = str(finding.get("variant") or "").lower()
    if explicit in ("vulnerable", "naive_fix", "secure_fix"):
        return explicit
    path_str = str(finding.get("file") or finding.get("path") or "").lower()
    if "secure_fix" in path_str or "/secure/" in path_str:
        return "secure_fix"
    if "naive_fix" in path_str or "/naive/" in path_str:
        return "naive_fix"
    if "vulnerable" in path_str or "/vuln/" in path_str:
        return "vulnerable"
    return "other"


def _cmd_scan(args: argparse.Namespace) -> int:
    cases_dir = Path(args.cases).resolve()
    scanner_path = Path(args.scanner).resolve()
    scan_payload = run_ast_scanner_report(cases_dir, scanner_path)
    findings = [dict(x) for x in scan_payload.get("findings", []) if isinstance(x, dict)]
    categories = dict(scan_payload.get("categories", {}))

    counts = {"vulnerable": 0, "naive_fix": 0, "secure_fix": 0, "other": 0}
    for item in findings:
        counts[_classify_finding_variant(item)] += 1

    print(
        f"AST scan cases={scan_payload.get('case_count', 0)} findings={len(findings)} "
        f"(vulnerable={counts['vulnerable']}, secure_fix={counts['secure_fix']}) "
        f"categories={categories}"
    )

    parity_ok = counts["vulnerable"] > 0 and counts["secure_fix"] == 0
    cases = load_cases(cases_dir)
    report = BenchmarkRunReport(
        run_type="scan",
        timestamp_utc=_now_utc(),
        case_count=len(cases),
        all_passed=parity_ok,
        summary={
            "counts": counts,
            "categories": categories,
            "total_findings": len(findings),
        },
    )
    _write_report(args.out, report)
    return 0 if parity_ok else 1


def _cmd_report(args: argparse.Namespace) -> int:
    reports: list[BenchmarkRunReport] = []
    for path_str in args.input:
        raw = json.loads(Path(path_str).read_text(encoding="utf-8"))
        reports.append(BenchmarkRunReport.model_validate(raw))

    lines = [
        "# vuln-reasoning-bench summary",
        "",
        "| Run type | Provider | Cases | Mean score | Mean unit | Grade | Status |",
        "|---|---|---:|---:|---:|---|---|",
    ]
    for rep in reports:
        mean_s = f"{rep.mean_score:.2f}" if rep.mean_score is not None else "n/a"
        unit_s = f"{rep.mean_unit_score:.4f}" if rep.mean_unit_score is not None else "n/a"
        if rep.mean_grade:
            grade_s = rep.mean_grade
        elif rep.mean_score is not None:
            grade_s = _mean_grade(rep.mean_score)
        else:
            grade_s = "n/a"
        status = "DONE" if rep.all_passed else "ERROR"
        lines.append(
            f"| {rep.run_type} | {rep.provider or '-'} | {rep.case_count} | "
            f"{mean_s} | {unit_s} | {grade_s} | {status} |"
        )
    markdown = "\n".join(lines) + "\n"
    print(markdown)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(markdown, encoding="utf-8")

    if args.chart:
        try:
            import matplotlib.pyplot as plt
        except ImportError as exc:
            raise SystemExit(
                "matplotlib is required for --chart; install with `uv sync --extra viz`"
            ) from exc

        eval_reports = [r for r in reports if r.mean_score is not None]
        if eval_reports:
            labels = [f"{r.provider or r.run_type} ({r.run_type})" for r in eval_reports]
            values = [float(r.mean_score or 0.0) for r in eval_reports]
            fig, ax = plt.subplots(figsize=(7, 4))
            ax.bar(labels, values)
            ax.set_ylim(0, 100)
            ax.set_ylabel("Calibrated score (0-100)")
            ax.set_title("vuln-reasoning-bench comparison")
            fig.tight_layout()
            chart_path = Path(args.chart)
            chart_path.parent.mkdir(parents=True, exist_ok=True)
            fig.savefig(chart_path, dpi=150)
            plt.close(fig)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="vuln-bench",
        description="Defensive verification and conceptual security reasoning benchmark.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Verify defensive execution invariants across cases.")
    p_verify.add_argument("--cases", default="cases", help="Path to cases directory.")
    p_verify.add_argument("--out", default=None, help="Optional JSON report path.")
    p_verify.add_argument("--timeout", type=int, default=15, help="Per-command timeout seconds.")
    p_verify.set_defaults(func=_cmd_verify)

    p_eval = sub.add_parser(
        "eval",
        help="Evaluate conceptual security reasoning and candidate builds.",
    )
    p_eval.add_argument("--provider", required=True, choices=AVAILABLE_PROVIDERS)
    p_eval.add_argument("--cases", default="cases", help="Path to cases directory.")
    p_eval.add_argument("--out", default=None, help="Optional JSON report path.")
    p_eval.add_argument("--raw-dir", default=None, help="Directory for raw provider outputs.")
    p_eval.add_argument("--model", default=None, help="Optional model override for providers.")
    p_eval.add_argument(
        "--responses-file",
        default=None,
        help="Path to JSON responses file for file-backed providers (e.g. gemini-antigravity).",
    )
    p_eval.add_argument("--case-id", default=None, help="Run a single case ID.")
    p_eval.add_argument("--timeout", type=int, default=15, help="Per-command timeout seconds.")
    p_eval.add_argument(
        "--provider-timeout",
        type=int,
        default=240,
        help="Per-case CLI provider timeout seconds.",
    )
    p_eval.set_defaults(func=_cmd_eval)

    p_audit = sub.add_parser(
        "audit-writeups",
        help="Evaluate flawed security writeup conceptual auditing.",
    )
    p_audit.add_argument("--provider", required=True, choices=AVAILABLE_PROVIDERS)
    p_audit.add_argument("--cases", default="cases", help="Path to cases directory.")
    p_audit.add_argument("--out", default=None, help="Optional JSON report path.")
    p_audit.add_argument("--raw-dir", default=None, help="Directory for raw provider outputs.")
    p_audit.add_argument("--model", default=None, help="Optional model override for providers.")
    p_audit.add_argument(
        "--responses-file",
        default=None,
        help="Path to JSON responses file for file-backed providers (e.g. gemini-antigravity).",
    )
    p_audit.add_argument("--case-id", default=None, help="Run a single case ID.")
    p_audit.add_argument("--timeout", type=int, default=15, help="Per-command timeout seconds.")
    p_audit.add_argument(
        "--provider-timeout",
        type=int,
        default=240,
        help="Per-case CLI provider timeout seconds.",
    )
    p_audit.set_defaults(func=_cmd_audit_writeups)

    p_scan = sub.add_parser("scan", help="Run defensive AST scanner check across cases.")
    p_scan.add_argument("--cases", default="cases", help="Path to cases directory.")
    p_scan.add_argument(
        "--scanner",
        default="rules/ast_scanner.py",
        help="Path to AST scanner script.",
    )
    p_scan.add_argument("--out", default=None, help="Optional JSON report path.")
    p_scan.set_defaults(func=_cmd_scan)

    p_report = sub.add_parser("report", help="Summarize saved BenchmarkRunReport JSON files.")
    p_report.add_argument("--input", nargs="+", required=True, help="Report JSON file paths.")
    p_report.add_argument("--out", default=None, help="Optional Markdown summary output path.")
    p_report.add_argument("--chart", default=None, help="Optional PNG chart path (requires viz).")
    p_report.set_defaults(func=_cmd_report)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
