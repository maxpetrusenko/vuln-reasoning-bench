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

try:
    from vuln_bench.models import _CATEGORY_ALIASES, infer_parent_category
except ImportError:
    _src_dir = Path(__file__).resolve().parent.parent / "src"
    if _src_dir.is_dir() and str(_src_dir) not in sys.path:
        sys.path.insert(0, str(_src_dir))
    try:
        from vuln_bench.models import _CATEGORY_ALIASES, infer_parent_category
    except ImportError:
        from vuln_bench.models import _CATEGORY_ALIASES
        from vuln_bench.models import _infer_parent_category as infer_parent_category

PARENT_CATEGORIES: tuple[str, ...] = tuple(dict.fromkeys(_CATEGORY_ALIASES.values()))

_DEFENSIVE_MARKERS: dict[str, tuple[str, ...]] = {
    "memory-concurrency": (
        "SIZE_MAX",
        "__builtin_mul_overflow",
        "__builtin_add_overflow",
        "ckd_mul",
        "ckd_add",
        "UINT32_MAX /",
        "refcount",
        "ref_count",
        "next_gen",
        "pthread_mutex_lock",
        "pthread_rwlock_",
        "mtx_lock",
        "atomic_fetch_add",
        "atomic_compare_exchange",
        "sync.Mutex",
        "sync.RWMutex",
        "mu.Lock",
        ".Lock()",
        ".RLock()",
        "atomic.CompareAndSwap",
        "atomic.LoadInt64",
        "sync/atomic",
    ),
    "access-boundary": (
        "commonpath",
        "realpath",
        "is_relative_to",
        "data_filter",
        "tarfile.data_filter",
        "is_global",
        "ipv4_mapped",
        "ip_network",
        "ip_address",
        "is_private",
        "is_loopback",
        "is_link_local",
        "permissions_boundary",
        "ExplicitDeny",
        "Deny",
        "fnmatchcase",
        "fnmatch",
        "NotAction",
        "NotResource",
        "KID_PATTERN",
    ),
    "crypto-input-hygiene": (
        "compare_digest",
        "hmac.compare_digest",
        "hmac.new",
        "hmac.digest",
        "rfc6979",
        "GIT_ALLOW_PROTOCOL",
        "protocol.allow",
        "fullmatch",
        'startswith("-")',
        "startswith('-')",
    ),
}


def _resolve_category(case_data: dict[str, Any], case_dir_name: str, language: str) -> str:
    raw_cat = str(case_data.get("category") or "").strip().lower().replace("_", "-")
    if raw_cat in _CATEGORY_ALIASES:
        return str(_CATEGORY_ALIASES[raw_cat])

    raw_cwes = case_data.get("cwe_ids") or case_data.get("accepted_cwes") or []
    if isinstance(raw_cwes, str):
        raw_cwes = [raw_cwes]
    if case_data.get("cwe"):
        raw_cwes = [case_data["cwe"], *list(raw_cwes)]
    return str(
        infer_parent_category(
            case_data.get("category"),
            [str(item) for item in raw_cwes],
            case_dir_name,
            language,
        )
    )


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


def _strip_python_docstrings(tree: ast.AST) -> ast.AST:
    """Remove module, class, and function docstrings from an AST in place."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                node.body = node.body[1:]
    return tree


class _StripStringLiterals(ast.NodeTransformer):
    """Replace string constants with empty strings before marker text matching."""

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, str):
            return ast.copy_location(ast.Constant(value=""), node)
        return node


def _dotted_name(node: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _strip_c_go_comments_and_strings(source: str, language: str) -> str:
    """Strip // and /* */ comments plus string, char, and Go raw literals."""
    out: list[str] = []
    n = len(source)
    i = 0
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        if ch == "/" and nxt == "*":
            i += 2
            while i < n and not (source[i] == "*" and i + 1 < n and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            out.append(" ")
            continue

        if ch in ('"', "'"):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                c = source[i]
                i += 1
                if c == "\\" and i < n:
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
                elif c == quote:
                    break
                elif c == "\n":
                    out.append("\n")
            out.append(quote)
            continue

        if language == "go" and ch == "`":
            out.append("`")
            i += 1
            while i < n:
                c = source[i]
                i += 1
                if c == "`":
                    break
                if c == "\n":
                    out.append("\n")
            out.append("`")
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def _call_has_str_arg(node: ast.Call, value: str) -> bool:
    for arg in node.args:
        if isinstance(arg, (ast.List, ast.Tuple)):
            if any(isinstance(elt, ast.Constant) and elt.value == value for elt in arg.elts):
                return True
    return False


def _inspect_python_ast(source: str, category: str) -> dict[str, Any]:
    tree = _strip_python_docstrings(ast.parse(source))

    func_names: list[str] = []
    call_names: set[str] = set()
    identifier_names: set[str] = set()
    raise_count = 0
    has_hyphen_startswith = False
    has_subprocess_arg_delimiter = False
    has_git_allow_protocol = False
    has_explicit_deny = False

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_names.append(node.name)
        elif isinstance(node, ast.Raise):
            raise_count += 1
        elif isinstance(node, ast.Name):
            identifier_names.add(node.id)
        elif isinstance(node, ast.Attribute):
            identifier_names.add(node.attr)
            dotted = _dotted_name(node)
            if dotted:
                identifier_names.add(dotted)
        elif isinstance(node, ast.Subscript):
            if (
                isinstance(node.slice, ast.Constant)
                and node.slice.value == "GIT_ALLOW_PROTOCOL"
            ):
                has_git_allow_protocol = True
        elif isinstance(node, ast.Compare):
            for comp in node.comparators:
                if isinstance(comp, ast.Constant) and comp.value in ("Deny", "ExplicitDeny"):
                    has_explicit_deny = True
        elif isinstance(node, ast.Call):
            dotted = ""
            if isinstance(node.func, ast.Name):
                call_names.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                call_names.add(node.func.attr)
                dotted = _dotted_name(node.func)
                if dotted:
                    call_names.add(dotted)
                if (
                    node.func.attr == "startswith"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value == "-"
                ):
                    has_hyphen_startswith = True
            if dotted.startswith("subprocess.") and _call_has_str_arg(node, "--"):
                has_subprocess_arg_delimiter = True

    stripped_tree = _StripStringLiterals().visit(tree)
    ast.fix_missing_locations(stripped_tree)
    stripped_source = ast.unparse(stripped_tree)

    markers = _DEFENSIVE_MARKERS[category]
    matched: set[str] = set()
    for marker in markers:
        if (
            marker in stripped_source
            or marker in call_names
            or marker in identifier_names
        ):
            matched.add(marker)

    if category == "access-boundary" and has_explicit_deny:
        matched.add("Deny")

    if category == "crypto-input-hygiene":
        if has_hyphen_startswith:
            matched.add('startswith("-")')
        if has_subprocess_arg_delimiter:
            matched.add("arg-delimiter")
        if has_git_allow_protocol:
            matched.add("GIT_ALLOW_PROTOCOL")

    matched_markers = sorted(matched)
    return {
        "parser": "python-ast",
        "functions": len(func_names),
        "exception_guards": raise_count,
        "defensive_markers": matched_markers,
        "has_defensive_guard": len(matched_markers) > 0,
    }


def _inspect_c_or_go(source: str, language: str, category: str) -> dict[str, Any]:
    cleaned = _strip_c_go_comments_and_strings(source, language)
    if language == "c":
        func_matches = re.findall(
            r"^[a-zA-Z_][a-zA-Z0-9_\s\*]+\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(",
            cleaned,
            flags=re.MULTILINE,
        )
    else:
        func_matches = re.findall(
            r"^func\s+(?:\([^)]+\)\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\(",
            cleaned,
            flags=re.MULTILINE,
        )

    markers = _DEFENSIVE_MARKERS[category]
    matched_markers = sorted({m for m in markers if m in cleaned})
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
    """Scan cases/*/case.json and inspect vulnerable/naive_fix/secure_fix defensive properties."""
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
        naive_rel = _resolve_variant_rel(raw, "naive_fix", language)
        secure_rel = _resolve_variant_rel(raw, "secure_fix", language)
        vuln_path = case_dir / vuln_rel
        naive_path = case_dir / naive_rel
        secure_path = case_dir / secure_rel

        vuln_meta = _inspect_source(vuln_path, language, category)
        naive_meta = _inspect_source(naive_path, language, category)
        secure_meta = _inspect_source(secure_path, language, category)
        vuln_guarded = bool(vuln_meta["has_defensive_guard"])
        naive_guarded = bool(naive_meta["has_defensive_guard"])
        secure_guarded = bool(secure_meta["has_defensive_guard"])

        case_entries.append(
            {
                "case_id": case_id,
                "category": category,
                "language": language,
                "vulnerable_file": vuln_rel,
                "naive_fix_file": naive_rel,
                "secure_fix_file": secure_rel,
                "vulnerable_mitigation_present": vuln_guarded,
                "naive_fix_mitigation_present": naive_guarded,
                "secure_fix_mitigation_present": secure_guarded,
                "mitigation_verified": bool(secure_guarded and not vuln_guarded),
                "defensive_checks": {
                    "vulnerable": vuln_meta,
                    "naive_fix": naive_meta,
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
        if not naive_guarded:
            findings.append(
                {
                    "case_id": case_id,
                    "category": category,
                    "variant": "naive_fix",
                    "file": str(naive_path),
                    "rule_id": category,
                    "message": f"Incomplete {category} defensive mitigation in {naive_rel}",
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
            naive_tag = "present" if entry["naive_fix_mitigation_present"] else "missing"
            print(
                f"  [{status}] {entry['case_id']} ({entry['category']}, naive_fix={naive_tag})"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
