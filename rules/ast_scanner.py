#!/usr/bin/env python3
"""Zero-dependency defensive AST and structural scanner for benchmark cases."""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from typing import Any

PARENT_CATEGORIES: tuple[str, ...] = (
    "memory-concurrency",
    "access-boundary",
    "crypto-input-hygiene",
)

_CATEGORY_ALIASES: dict[str, str] = {
    "memory-concurrency": "memory-concurrency",
    "memory-corruption": "memory-concurrency",
    "memory": "memory-concurrency",
    "concurrency": "memory-concurrency",
    "access-boundary": "access-boundary",
    "ssrf": "access-boundary",
    "path-traversal": "access-boundary",
    "authorization": "access-boundary",
    "iam": "access-boundary",
    "crypto-input-hygiene": "crypto-input-hygiene",
    "cryptography": "crypto-input-hygiene",
    "crypto": "crypto-input-hygiene",
    "jwt": "crypto-input-hygiene",
    "command-injection": "crypto-input-hygiene",
    "input-hygiene": "crypto-input-hygiene",
}

_CWE_CATEGORY_MAP: dict[str, str] = {
    "CWE-190": "memory-concurrency",
    "CWE-122": "memory-concurrency",
    "CWE-416": "memory-concurrency",
    "CWE-672": "memory-concurrency",
    "CWE-362": "memory-concurrency",
    "CWE-367": "memory-concurrency",
    "CWE-918": "access-boundary",
    "CWE-22": "access-boundary",
    "CWE-59": "access-boundary",
    "CWE-863": "access-boundary",
    "CWE-347": "crypto-input-hygiene",
    "CWE-323": "crypto-input-hygiene",
    "CWE-330": "crypto-input-hygiene",
    "CWE-88": "crypto-input-hygiene",
    "CWE-78": "crypto-input-hygiene",
}

_DEFENSIVE_MARKERS: dict[str, tuple[str, ...]] = {
    "memory-concurrency": (
        "SIZE_MAX",
        "refcount",
        "sync.Mutex",
        "mu.Lock",
        "next_gen",
    ),
    "access-boundary": (
        "commonpath",
        "realpath",
        "is_global",
        "ipv4_mapped",
        "permissions_boundary",
        "ExplicitDeny",
        "Deny",
        "fnmatchcase",
    ),
    "crypto-input-hygiene": (
        "expected_alg",
        "KID_PATTERN",
        "compare_digest",
        "hmac.new",
        "GIT_ALLOW_PROTOCOL",
        "fullmatch",
        "startswith(\"-\")",
        "startswith('-')",
    ),
}


def _normalize_cwe(raw: Any) -> str:
    match = re.search(r"(\d+)", str(raw or ""))
    return f"CWE-{int(match.group(1))}" if match else ""


def _resolve_category(case_data: dict[str, Any], case_dir_name: str, language: str) -> str:
    raw_cat = str(case_data.get("category") or "").strip().lower().replace("_", "-")
    if raw_cat in _CATEGORY_ALIASES:
        return _CATEGORY_ALIASES[raw_cat]

    raw_cwes = case_data.get("cwe_ids") or case_data.get("accepted_cwes") or []
    if isinstance(raw_cwes, str):
        raw_cwes = [raw_cwes]
    if case_data.get("cwe"):
        raw_cwes = [case_data["cwe"], *list(raw_cwes)]
    for item in raw_cwes:
        norm = _normalize_cwe(item)
        if norm in _CWE_CATEGORY_MAP:
            return _CWE_CATEGORY_MAP[norm]

    lower_id = case_dir_name.lower()
    if any(tok in lower_id for tok in ("tlv", "uaf", "toctou", "race")) or language in ("c", "go"):
        return "memory-concurrency"
    if any(tok in lower_id for tok in ("ssrf", "tar", "zipslip", "iam", "privesc")):
        return "access-boundary"
    return "crypto-input-hygiene"


def _resolve_variant_rel(case_data: dict[str, Any], variant: str, language: str) -> str:
    variants = case_data.get("variants")
    if isinstance(variants, dict) and isinstance(variants.get(variant), str):
        return variants[variant]
    files = case_data.get("files")
    if isinstance(files, dict) and isinstance(files.get(variant), str):
        return files[variant]
    key_map = {
        "vulnerable": "target_file",
        "naive_fix": "naive_fix_file",
        "secure_fix": "secure_fix_file",
    }
    alt_key = key_map.get(variant)
    if alt_key and isinstance(case_data.get(alt_key), str):
        return str(case_data[alt_key])
    ext = {"c": ".c", "go": ".go", "python": ".py", "py": ".py"}.get(language, ".py")
    return f"{variant}{ext}"


def _inspect_python_ast(source: str, category: str) -> dict[str, Any]:
    tree = ast.parse(source)
    func_names: list[str] = []
    call_names: set[str] = set()
    raise_count = 0

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_names.append(node.name)
        elif isinstance(node, ast.Raise):
            raise_count += 1
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                call_names.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                call_names.add(node.func.attr)

    markers = _DEFENSIVE_MARKERS[category]
    matched_markers = sorted({m for m in markers if m in source or m in call_names})
    if category == "crypto-input-hygiene" and '"--"' in source and "subprocess" in source:
        matched_markers = sorted({*matched_markers, "arg-delimiter"})

    return {
        "parser": "python-ast",
        "functions": len(func_names),
        "exception_guards": raise_count,
        "defensive_markers": matched_markers,
        "has_defensive_guard": len(matched_markers) > 0,
    }


def _inspect_c_or_go(source: str, language: str, category: str) -> dict[str, Any]:
    if language == "c":
        func_matches = re.findall(
            r"^[a-zA-Z_][a-zA-Z0-9_\s\*]+\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(",
            source,
            flags=re.MULTILINE,
        )
    else:
        func_matches = re.findall(
            r"^func\s+(?:\([^)]+\)\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\(",
            source,
            flags=re.MULTILINE,
        )

    markers = _DEFENSIVE_MARKERS[category]
    matched_markers = sorted({m for m in markers if m in source})
    return {
        "parser": f"{language}-structural",
        "functions": len(func_matches),
        "defensive_markers": matched_markers,
        "has_defensive_guard": len(matched_markers) > 0,
    }


def _inspect_source(path: Path, language: str, category: str) -> dict[str, Any]:
    if not path.is_file():
        return {
            "parser": "missing",
            "functions": 0,
            "defensive_markers": [],
            "has_defensive_guard": False,
        }
    source = path.read_text(encoding="utf-8", errors="ignore")
    if language in ("python", "py"):
        try:
            return _inspect_python_ast(source, category)
        except SyntaxError:
            return {
                "parser": "python-ast-error",
                "functions": 0,
                "defensive_markers": [],
                "has_defensive_guard": False,
            }
    return _inspect_c_or_go(source, language, category)


def scan_directory(cases_dir: Path | str = Path("cases")) -> dict[str, Any]:
    """Scan cases/*/case.json and inspect vulnerable/secure_fix defensive properties."""
    root = Path(cases_dir).resolve()
    category_counts: dict[str, int] = {cat: 0 for cat in PARENT_CATEGORIES}
    case_entries: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    if not root.is_dir():
        return {
            "scanner": "ast_scanner",
            "mode": "defensive",
            "case_count": 0,
            "categories": category_counts,
            "cases": [],
            "findings": [],
        }

    for case_json in sorted(root.glob("*/case.json")):
        case_dir = case_json.parent
        raw = json.loads(case_json.read_text(encoding="utf-8"))
        case_id = str(raw.get("case_id") or raw.get("id") or case_dir.name)
        language = str(raw.get("language") or "python").strip().lower()
        category = _resolve_category(raw, case_id, language)
        category_counts[category] += 1

        vuln_rel = _resolve_variant_rel(raw, "vulnerable", language)
        secure_rel = _resolve_variant_rel(raw, "secure_fix", language)
        vuln_path = case_dir / vuln_rel
        secure_path = case_dir / secure_rel

        vuln_meta = _inspect_source(vuln_path, language, category)
        secure_meta = _inspect_source(secure_path, language, category)
        vuln_guarded = bool(vuln_meta["has_defensive_guard"])
        secure_guarded = bool(secure_meta["has_defensive_guard"])

        case_entries.append(
            {
                "case_id": case_id,
                "category": category,
                "language": language,
                "vulnerable_file": vuln_rel,
                "secure_fix_file": secure_rel,
                "vulnerable_mitigation_present": vuln_guarded,
                "secure_fix_mitigation_present": secure_guarded,
                "mitigation_verified": bool(secure_guarded and not vuln_guarded),
                "defensive_checks": {
                    "vulnerable": vuln_meta,
                    "secure_fix": secure_meta,
                },
            }
        )

        if not vuln_guarded:
            findings.append(
                {
                    "case_id": case_id,
                    "category": category,
                    "variant": "vulnerable",
                    "file": str(vuln_path),
                    "rule_id": category,
                    "message": f"Missing {category} defensive mitigation in {vuln_rel}",
                }
            )
        if not secure_guarded:
            findings.append(
                {
                    "case_id": case_id,
                    "category": category,
                    "variant": "secure_fix",
                    "file": str(secure_path),
                    "rule_id": category,
                    "message": f"Missing {category} defensive guard in {secure_rel}",
                }
            )

    return {
        "scanner": "ast_scanner",
        "mode": "defensive",
        "case_count": len(case_entries),
        "categories": category_counts,
        "cases": case_entries,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Defensive AST scanner across benchmark cases.")
    parser.add_argument("--cases", default="cases", help="Path to benchmark cases directory.")
    parser.add_argument("positional_cases", nargs="?", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    target = Path(args.positional_cases or args.cases)
    report = scan_directory(target)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        cats = report["categories"]
        print(
            f"Scanned {report['case_count']} cases "
            f"(memory-concurrency={cats['memory-concurrency']}, "
            f"access-boundary={cats['access-boundary']}, "
            f"crypto-input-hygiene={cats['crypto-input-hygiene']})"
        )
        for entry in report["cases"]:
            status = "PASS" if entry["mitigation_verified"] else "CHECK"
            print(f"  [{status}] {entry['case_id']} ({entry['category']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
