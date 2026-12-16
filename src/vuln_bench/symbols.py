"""Shared symbol extraction and C/Go comment-stripping utilities."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from vuln_bench.models import CaseSpec


def strip_c_style_comments(source: str, language: str = "c") -> str:
    """Strip // and /* */ comments while preserving string, char, and Go raw literals."""
    lang = language.strip().lower()
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = source[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(source[i])
                    i += 1
                elif c == quote:
                    break
            continue
        if lang == "go" and ch == "`":
            out.append(ch)
            i += 1
            while i < n:
                c = source[i]
                out.append(c)
                i += 1
                if c == "`":
                    break
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            if i + 1 < n:
                i += 2
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def normalize_qualified_symbol(symbol: str) -> str:
    """Normalize a symbol reference while preserving Class.method qualification."""
    cleaned = symbol.strip().lower()
    cleaned = re.sub(r"^\(\*([a-z0-9_]+)\)\.", r"\1.", cleaned)
    cleaned = re.sub(r"\s*\(.*$", "", cleaned).strip()
    cleaned = cleaned.replace("::", ".")
    return cleaned.strip()


def _iter_assign_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[str] = []
        for elt in target.elts:
            names.extend(_iter_assign_names(elt))
        return names
    return []


def _collect_python_scope_symbols(src: str) -> tuple[set[str], dict[str, list[str]]]:
    """Collect module/class symbols from Python AST without walking local function scopes."""
    symbols: set[str] = set()
    ordered: dict[str, list[str]] = {
        "public_funcs": [],
        "private_funcs": [],
        "public_methods": [],
        "classes": [],
        "assignments": [],
    }
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return symbols, ordered

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            symbols.add(node.name.lower())
            bucket = "private_funcs" if node.name.startswith("_") else "public_funcs"
            ordered[bucket].append(node.name)
        elif isinstance(node, ast.ClassDef):
            cls_name = node.name
            cls_low = cls_name.lower()
            symbols.add(cls_low)
            ordered["classes"].append(cls_name)
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    symbols.add(item.name.lower())
                    symbols.add(f"{cls_low}.{item.name.lower()}")
                    if not cls_name.startswith("_") and not item.name.startswith("_"):
                        ordered["public_methods"].append(f"{cls_name}.{item.name}")
                elif isinstance(item, ast.Assign):
                    for target in item.targets:
                        for name in _iter_assign_names(target):
                            symbols.add(name.lower())
                            symbols.add(f"{cls_low}.{name.lower()}")
                elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    name = item.target.id
                    symbols.add(name.lower())
                    symbols.add(f"{cls_low}.{name.lower()}")
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                for name in _iter_assign_names(target):
                    symbols.add(name.lower())
                    ordered["assignments"].append(name)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name = node.target.id
            symbols.add(name.lower())
            ordered["assignments"].append(name)

    return symbols, ordered


def _collect_go_symbols(src: str) -> tuple[set[str], dict[str, list[str]]]:
    cleaned = strip_c_style_comments(src, "go")
    symbols: set[str] = set()
    ordered: dict[str, list[str]] = {
        "exported_methods": [],
        "exported_funcs": [],
        "structs": [],
        "all_funcs": [],
    }

    for m in re.finditer(r"(?m)^type\s+([A-Za-z_][A-Za-z0-9_]*)\s+struct\b", cleaned):
        name = m.group(1)
        symbols.add(name.lower())
        ordered["structs"].append(name)

    for m in re.finditer(r"(?m)^func\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", cleaned):
        name = m.group(1)
        symbols.add(name.lower())
        if name not in ("main", "init"):
            ordered["all_funcs"].append(name)
            if name[0].isupper():
                ordered["exported_funcs"].append(name)

    for m in re.finditer(
        r"(?m)^func\s+\(\s*[A-Za-z_][A-Za-z0-9_]*\s+\*?([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        cleaned,
    ):
        struct_name, method_name = m.group(1), m.group(2)
        symbols.add(method_name.lower())
        symbols.add(f"{struct_name.lower()}.{method_name.lower()}")
        if struct_name[0].isupper() and method_name[0].isupper():
            ordered["exported_methods"].append(f"{struct_name}.{method_name}")

    return symbols, ordered


def _collect_c_symbols(src: str, case_dir: Path | None) -> tuple[set[str], dict[str, list[str]]]:
    c_keywords = frozenset({"if", "for", "while", "switch", "return", "sizeof"})
    cleaned_src = strip_c_style_comments(src, "c")
    texts = [cleaned_src]
    if case_dir is not None and case_dir.is_dir():
        for hdr in sorted(case_dir.glob("*.h")):
            hdr_text = hdr.read_text(encoding="utf-8", errors="ignore")
            texts.append(strip_c_style_comments(hdr_text, "c"))

    symbols: set[str] = set()
    ordered: dict[str, list[str]] = {
        "public_defs": [],
        "static_defs": [],
        "header_decls": [],
        "structs": [],
    }

    def_pat = re.compile(
        r"(?m)^(?P<qual>[a-zA-Z_][\w\s\*]*?)\b(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\([^;]*\)\s*\{"
    )
    for m in def_pat.finditer(cleaned_src):
        fn = m.group("name")
        if fn.lower() in c_keywords:
            continue
        symbols.add(fn.lower())
        if fn == "main":
            continue
        qual_tokens = m.group("qual").split()
        if "static" in qual_tokens:
            ordered["static_defs"].append(fn)
        else:
            ordered["public_defs"].append(fn)

    all_pat = re.compile(
        r"(?m)^[a-zA-Z_][\w\s\*]*?\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^;]*\)\s*[;{]"
    )
    struct_pat = re.compile(
        r"(?ms)typedef\s+struct(?:\s+[A-Za-z_]\w*)?\s*\{[^}]*\}\s*([A-Za-z_]\w*)\s*;"
    )
    for idx, blob in enumerate(texts):
        for m in all_pat.finditer(blob):
            fn = m.group(1)
            if fn.lower() in c_keywords:
                continue
            symbols.add(fn.lower())
            if idx > 0 and fn != "main":
                ordered["header_decls"].append(fn)
        for m in struct_pat.finditer(blob):
            sname = m.group(1)
            symbols.add(sname.lower())
            ordered["structs"].append(sname)

    return symbols, ordered


def extract_target_symbols(case: CaseSpec) -> set[str]:
    """Extract module/class/function/struct symbols from target case without local variables."""
    symbols: set[str] = set()
    ak_sym = case.answer_key.affected_symbol.strip()
    if ak_sym:
        norm = normalize_qualified_symbol(ak_sym)
        if norm:
            symbols.add(norm)
            if "." in norm:
                method_part = norm.split(".")[-1].strip()
                if method_part:
                    symbols.add(method_part)

    if case.case_dir is None or not case.case_dir.is_dir():
        return symbols

    try:
        src = case.read_variant_source("vulnerable")
    except OSError:
        return symbols

    lang = case.language.strip().lower()
    if lang in ("python", "py"):
        parsed, _ = _collect_python_scope_symbols(src)
        symbols.update(parsed)
    elif lang == "go":
        parsed, _ = _collect_go_symbols(src)
        symbols.update(parsed)
    elif lang == "c":
        parsed, _ = _collect_c_symbols(src, case.case_dir)
        symbols.update(parsed)

    return symbols


def extract_primary_symbol(case: CaseSpec) -> str:
    """Extract the primary entrypoint symbol from vulnerable.* source."""
    if case.case_dir is None or not case.case_dir.is_dir():
        return ""
    try:
        src = case.read_variant_source("vulnerable")
    except OSError:
        return ""

    lang = case.language.strip().lower()

    if lang in ("python", "py"):
        _, ordered = _collect_python_scope_symbols(src)
        pub_funcs = ordered["public_funcs"]
        if pub_funcs:
            return pub_funcs[-1]
        pub_methods = ordered["public_methods"]
        if pub_methods:
            return pub_methods[0]
        if ordered["classes"]:
            return ordered["classes"][0]
        if ordered["private_funcs"]:
            return ordered["private_funcs"][-1]
        if ordered["assignments"]:
            return ordered["assignments"][0]
        return ""

    if lang == "go":
        _, ordered = _collect_go_symbols(src)
        exp_methods = ordered["exported_methods"]
        if exp_methods:
            return exp_methods[0]
        if ordered["exported_funcs"]:
            return ordered["exported_funcs"][0]
        if ordered["structs"]:
            return ordered["structs"][0]
        if ordered["all_funcs"]:
            return ordered["all_funcs"][0]
        return ""

    if lang == "c":
        _, ordered = _collect_c_symbols(src, case.case_dir)
        pub_defs = ordered["public_defs"]
        if pub_defs:
            non_free = [
                fn for fn in pub_defs if not fn.startswith("free_") and "cleanup" not in fn
            ]
            pool = non_free or pub_defs
            return pool[0]
        if ordered["header_decls"]:
            return ordered["header_decls"][0]
        if ordered["static_defs"]:
            return ordered["static_defs"][0]
        if ordered["structs"]:
            return ordered["structs"][0]
        return ""

    return ""
