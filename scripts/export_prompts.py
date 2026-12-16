"""Export opaque eval and writeup-audit prompts with JSON schemas for external model runs."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from vuln_bench.models import ModelAnalysisOutput, WriteupAuditOutput
from vuln_bench.providers import (
    build_eval_prompt,
    build_writeup_audit_prompt,
    opaque_case_label,
)
from vuln_bench.runner import load_cases

DEFAULT_CASES_DIR = Path(__file__).resolve().parents[1] / "cases"
DEFAULT_OUT_PATH = Path("/tmp/vrb_gemini_prompts.json")


def build_exported_prompts_payload(
    cases_dir: Path | str = DEFAULT_CASES_DIR,
    case_id: str | None = None,
) -> dict[str, Any]:
    """Build export payload containing opaque prompts and JSON schema hints for sorted cases."""
    resolved_dir = Path(cases_dir).resolve()
    all_cases = load_cases(resolved_dir)
    if not all_cases:
        raise ValueError(f"No cases found in {resolved_dir}")

    exported_cases: list[dict[str, Any]] = []
    for idx, case in enumerate(all_cases, start=1):
        if case_id and case.case_id != case_id:
            continue
        eval_prompt = build_eval_prompt(case, case_index=idx)
        audit_prompt = build_writeup_audit_prompt(case, case_index=idx)
        exported_cases.append(
            {
                "case_index": idx,
                "case_key": opaque_case_label(case, case_index=idx),
                "case_id": case.case_id,
                "language": case.language,
                "target_file": case.target_file,
                "eval_prompt": eval_prompt,
                "eval_prompt_sha256": hashlib.sha256(eval_prompt.encode("utf-8")).hexdigest(),
                "writeup_audit_prompt": audit_prompt,
                "writeup_audit_prompt_sha256": hashlib.sha256(
                    audit_prompt.encode("utf-8")
                ).hexdigest(),
            }
        )

    if case_id and not exported_cases:
        raise ValueError(f"Case ID {case_id!r} not found in {resolved_dir}")

    return {
        "schema_version": 1,
        "cases_dir": str(resolved_dir),
        "case_count": len(exported_cases),
        "schemas": {
            "eval": ModelAnalysisOutput.model_json_schema(),
            "writeup_audit": WriteupAuditOutput.model_json_schema(),
        },
        "cases": exported_cases,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Export non-leaking eval and writeup-audit prompts plus JSON schemas."
    )
    parser.add_argument(
        "--cases",
        default=str(DEFAULT_CASES_DIR),
        help="Path to benchmark cases directory.",
    )
    parser.add_argument(
        "--out",
        default=str(DEFAULT_OUT_PATH),
        help="Output JSON path (default: /tmp/vrb_gemini_prompts.json).",
    )
    parser.add_argument(
        "--case-id",
        default=None,
        help="Optional single case ID to export while preserving sorted case index.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        payload = build_exported_prompts_payload(args.cases, case_id=args.case_id)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Exported {payload['case_count']} case prompt pairs to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
