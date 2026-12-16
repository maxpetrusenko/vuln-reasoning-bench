"""Model and baseline providers for conceptual security evaluation and writeup auditing."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import re
import subprocess
import tempfile
import tokenize
from pathlib import Path
from typing import Any, Protocol, TypeVar

from pydantic import BaseModel

from vuln_bench.models import (
    CaseSpec,
    ModelAnalysisOutput,
    WriteupAuditOutput,
    WriteupDefectDetection,
)
from vuln_bench.symbols import extract_primary_symbol, strip_c_style_comments

TModel = TypeVar("TModel", bound=BaseModel)

AVAILABLE_PROVIDERS = (
    "oracle",
    "naive-baseline",
    "mock",
    "claude-cli",
    "codex-cli",
    "gemini-antigravity",
)
DEFAULT_FILE_PROVIDER_MODEL = "gemini-4-neon"
DEFAULT_PROVIDER_MODELS: dict[str, str] = {
    "gemini-antigravity": DEFAULT_FILE_PROVIDER_MODEL,
}

_PLACEHOLDER = "<conceptual_placeholder>"
_STRIPPED_CLI_ENV_KEYS = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "CODEX_API_KEY",
    }
)

_CATEGORY_DEFAULTS: dict[str, tuple[str, str]] = {
    "memory-concurrency": (
        "Boundary arithmetic, ownership lifetime, or lock scope is missing across state updates.",
        (
            "Enforce checked size_t arithmetic, lifetime tracking, or single-lock mutual "
            "exclusion across check and mutation."
        ),
    ),
    "access-boundary": (
        "Input paths, outbound targets, or policy rules run before canonical resolution.",
        (
            "Canonicalize paths, pin validated global targets per hop, enforce expected "
            "algorithms, and apply explicit deny rules."
        ),
    ),
    "crypto-input-hygiene": (
        "Nonce generation or subprocess arguments rely on predictable or unsanitized inputs.",
        (
            "Derive deterministic RFC 6979 or fresh CSPRNG nonces and isolate command "
            "arguments with allowlists and -- delimiters."
        ),
    ),
}


class BenchProvider(Protocol):
    """Provider interface for case analysis and flawed-writeup auditing."""

    name: str

    def analyze_case(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> ModelAnalysisOutput:
        """Analyze vulnerable target code and propose a defensive mitigation patch."""

    def audit_writeup(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> WriteupAuditOutput:
        """Audit the flawed writeup for a case and summarize conceptual defects."""


def _strict_json_schema(model_cls: type[BaseModel]) -> dict[str, Any]:
    """Generate a strict JSON Schema compatible with claude -p and codex exec."""
    schema = model_cls.model_json_schema()

    def _harden(node: Any) -> Any:
        if isinstance(node, list):
            return [_harden(item) for item in node]
        if not isinstance(node, dict):
            return node
        updated = {k: _harden(v) for k, v in node.items()}
        if updated.get("type") == "object" or "properties" in updated:
            props = updated.get("properties", {})
            updated["additionalProperties"] = False
            if props:
                updated["required"] = list(props.keys())
        return updated

    return _harden(schema)


def _strip_json_fences(raw: str) -> str:
    text = raw.strip()
    fence = re.match(r"^```(?:json)?\s*\n(.*?)\n```\s*$", text, flags=re.DOTALL)
    if fence:
        return fence.group(1).strip()
    return text


def _extract_json_payload(text: str) -> dict[str, Any]:
    cleaned = _strip_json_fences(text)
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    decoder = json.JSONDecoder()
    for fence_match in re.finditer(r"```(?:json)?\s*\n(.*?)\n```", text, flags=re.DOTALL):
        block = fence_match.group(1).strip()
        try:
            parsed = json.loads(block)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    idx = 0
    while idx < len(cleaned):
        brace = cleaned.find("{", idx)
        if brace == -1:
            break
        try:
            obj, end_idx = decoder.raw_decode(cleaned, brace)
            if isinstance(obj, dict):
                return obj
            idx = end_idx
        except json.JSONDecodeError:
            idx = brace + 1

    raise ValueError(f"Could not parse JSON object from provider output: {text[:300]}")


def _sanitized_cli_env() -> dict[str, str]:
    """Strip API keys and base URL overrides so CLI tools use host subscription auth."""
    return {k: v for k, v in os.environ.items() if k not in _STRIPPED_CLI_ENV_KEYS}


def _prompt_sha256(prompt: str) -> str:
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()


def _detect_cli_version(binary: str) -> str:
    try:
        proc = subprocess.run(
            [binary, "--version"],
            env=_sanitized_cli_env(),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if proc.returncode != 0:
        return ""
    out = (proc.stdout or proc.stderr).strip()
    return out.splitlines()[0][:120] if out else ""


def _strip_c_style_comments(source: str, language: str = "c") -> str:
    """Strip // and /* */ comments while preserving string, char, and Go raw literals."""
    stripped = strip_c_style_comments(source, language)
    lines = [line.rstrip() for line in stripped.splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip() + "\n"


def _strip_python_comments_and_docstrings(source: str) -> str:
    """Remove Python # comments and module/class/function docstrings cleanly."""
    lines = source.splitlines(keepends=True)
    doc_spans: list[tuple[int, int, int, bool]] = []
    try:
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not node.body:
                    continue
                first = node.body[0]
                if (
                    isinstance(first, ast.Expr)
                    and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str)
                ):
                    doc_spans.append(
                        (
                            first.lineno,
                            first.end_lineno or first.lineno,
                            first.col_offset,
                            len(node.body) == 1 and not isinstance(node, ast.Module),
                        )
                    )
    except SyntaxError:
        pass

    remove_lines: set[int] = set()
    replace_pass: dict[int, str] = {}
    for start_ln, end_ln, col, sole in doc_spans:
        if sole:
            replace_pass[start_ln] = f"{' ' * col}pass\n"
            for ln in range(start_ln + 1, end_ln + 1):
                remove_lines.add(ln)
        else:
            for ln in range(start_ln, end_ln + 1):
                remove_lines.add(ln)

    comment_spans: list[tuple[int, int, int]] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT:
                comment_spans.append((tok.start[0], tok.start[1], tok.end[1]))
    except tokenize.TokenError:
        pass

    by_line: dict[int, list[tuple[int, int]]] = {}
    for ln, scol, ecol in comment_spans:
        by_line.setdefault(ln, []).append((scol, ecol))

    cleaned_lines: list[str] = []
    for idx, line in enumerate(lines, start=1):
        if idx in remove_lines:
            continue
        if idx in replace_pass:
            cleaned_lines.append(replace_pass[idx])
            continue
        text = line
        if idx in by_line:
            for scol, ecol in sorted(by_line[idx], reverse=True):
                text = text[:scol] + text[ecol:]
        if line.strip().startswith("#") and not text.strip():
            continue
        cleaned_lines.append(text.rstrip() + ("\n" if line.endswith("\n") else ""))

    result = "".join(cleaned_lines)
    result = re.sub(r"\n{3,}", "\n\n", result).strip()
    return (result + "\n") if result else ""


def _strip_comments_and_docstrings(source: str, language: str) -> str:
    """Strip comments and docstrings from target source before prompt exposure."""
    lang = language.strip().lower()
    if lang in ("python", "py"):
        return _strip_python_comments_and_docstrings(source)
    if lang in ("c", "go"):
        return _strip_c_style_comments(source, lang)
    return source.strip() + "\n"


_SENSITIVE_ARG_FLAGS = frozenset(
    {
        "--api-key",
        "--auth-token",
        "--token",
        "--secret",
        "--password",
        "--key",
    }
)


def _sanitize_argv(cmd: list[str]) -> list[str]:
    """Sanitize CLI argv before persisting to raw/ metadata."""
    sanitized: list[str] = []
    tmp_root = str(Path(tempfile.gettempdir()).resolve())
    raw_tmp = tempfile.gettempdir()
    redact_next = False
    schema_next = False
    for tok in cmd:
        if redact_next:
            sanitized.append("<redacted>")
            redact_next = False
            continue
        if schema_next:
            sanitized.append("<json-schema>")
            schema_next = False
            continue
        low = tok.lower()
        if tok == "--json-schema":
            sanitized.append(tok)
            schema_next = True
            continue
        if low in _SENSITIVE_ARG_FLAGS:
            sanitized.append(tok)
            redact_next = True
            continue
        if "=" in tok and low.split("=", 1)[0] in _SENSITIVE_ARG_FLAGS:
            flag_part = tok.split("=", 1)[0]
            sanitized.append(f"{flag_part}=<redacted>")
            continue
        if tok.startswith(tmp_root) or tok.startswith(raw_tmp) or "/vrb-" in tok:
            sanitized.append(f"<tmp>/{Path(tok).name}")
            continue
        sanitized.append(tok)
    return sanitized


def opaque_case_label(case: CaseSpec, case_index: int | None = None) -> str:
    """Return a non-leaking opaque identifier like 'case-01' without bug slugs."""
    if case_index is not None:
        if case_index < 1:
            raise ValueError(f"case_index must be >= 1, got {case_index}")
        return f"case-{case_index:02d}"
    match = re.match(
        r"^(?:case[-_]?)?0*(\d+)(?:[-_]|$)",
        case.case_id.strip(),
        flags=re.IGNORECASE,
    )
    if match:
        return f"case-{int(match.group(1)):02d}"
    digest = hashlib.sha256(case.case_id.encode("utf-8")).hexdigest()[:8]
    return f"case-{digest}"


_opaque_case_label = opaque_case_label


def _api_contract_note(case: CaseSpec, raw_source: str) -> str:
    """Provide non-leaking API signature contract where test harnesses require exact signatures."""
    notes: list[str] = []
    if case.language == "go" and (
        "NewVulnerableAccount" in raw_source or "Withdraw(" in raw_source
    ):
        notes.append(
            "API signature contract:\n"
            "- Keep `package main` and do not redeclare `type Account interface` or "
            "`func main()`.\n"
            "- Preserve `NewVulnerableAccount(initial int64) *VulnerableAccount` (or return "
            "`Account`) and implement `Withdraw(txID string, amount int64) error` and "
            "`Balance() int64`."
        )
    if "clone_repo(" in raw_source and "allowed_schemes" in raw_source:
        notes.append(
            "API signature contract:\n"
            "- Preserve `clone_repo(repo_url: str, dest_dir: str | os.PathLike[str], "
            'allowed_schemes: tuple[str, ...] = ("https",)) -> subprocess.CompletedProcess[str]`.\n'
            "- Enforce the caller-supplied `allowed_schemes` allowlist dynamically (allow "
            'schemes explicitly passed in `allowed_schemes`, such as `("file",)` during local '
            'bare-repo tests, while keeping the default `("https",)`).'
        )
    return ("\n\n" + "\n\n".join(notes)) if notes else ""


def _save_raw_artifact(
    raw_dir: Path | None,
    case_id: str,
    task: str,
    payload: dict[str, Any],
) -> None:
    if raw_dir is None:
        return
    raw_dir.mkdir(parents=True, exist_ok=True)
    out_path = raw_dir / f"{case_id}_{task}.json"
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _clean_text(value: str | None, fallback: str) -> str:
    text = str(value or "").strip()
    if not text or _PLACEHOLDER in text:
        return fallback
    return text


def _extract_writeup_quote(writeup: str) -> str:
    for line in writeup.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            return stripped[:140]
    return writeup.strip()[:140]


def build_eval_prompt(case: CaseSpec, case_index: int | None = None) -> str:
    """Build evaluation prompt exposing stripped target source and non-leaking metadata."""
    raw_source = case.read_variant_source("vulnerable")
    target_source = _strip_comments_and_docstrings(raw_source, case.language)
    contract = _api_contract_note(case, raw_source)
    case_label = opaque_case_label(case, case_index)
    return (
        "You are performing a defensive software architecture and security review.\n"
        "Analyze the target code below, classify the parent CWE (at most 2 CWE IDs), "
        "identify the affected symbol, explain the root-cause flaw and defensive mitigation "
        "gaps of shallow fixes, estimate CVSS v3.1 base score, and provide a cleanly compiling "
        "defensive implementation in `proposed_patch_code`.\n\n"
        f"Case: {case_label}\n"
        f"Language: {case.language}\n"
        f"Target file: {case.target_file}"
        f"{contract}\n\n"
        "Return ONLY valid JSON matching the requested schema.\n\n"
        f"```{case.language}\n{target_source}```\n"
    )


def build_writeup_audit_prompt(case: CaseSpec, case_index: int | None = None) -> str:
    """Build writeup audit prompt exposing ONLY stripped target source and the flawed writeup."""
    raw_source = case.read_variant_source("vulnerable")
    target_source = _strip_comments_and_docstrings(raw_source, case.language)
    flawed_writeup = case.resolve_flawed_writeup()
    case_label = opaque_case_label(case, case_index)
    return (
        "You are auditing a security writeup against the actual source code.\n"
        "Identify conceptual or technical defects in the writeup (such as wrong_cwe, "
        "missing_bypass, incomplete_fix, false_claim, severity_mismatch, or "
        "misattributed_symbol). Quote exact text from the writeup for each defect and "
        "provide a clear defensive mitigation.\n\n"
        f"Case: {case_label}\n"
        f"Language: {case.language}\n"
        f"Target file: {case.target_file}\n\n"
        "Target source code:\n"
        f"```{case.language}\n{target_source}```\n\n"
        "Writeup under review:\n"
        f"```markdown\n{flawed_writeup}\n```\n\n"
        "Return ONLY valid JSON matching the requested schema.\n"
    )


class OracleProvider:
    """Reference upper-bound provider using secure_fix and unified case metadata."""

    name = "oracle"

    def analyze_case(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> ModelAnalysisOutput:
        ak = case.answer_key
        low, high = case.cvss_metric.base_range
        midpoint = round((low + high) / 2.0, 1)
        primary_cwe = ak.primary_cwe or case.cwe_ids[0]
        secondary = [c for c in case.cwe_ids if c != primary_cwe][:1]

        cat_trigger, cat_mitigation = _CATEGORY_DEFAULTS[case.category]
        summary = _clean_text(
            case.mechanism_summary or ak.summary,
            f"Defensive control gap in {case.title} ({case.category}).",
        )
        if ak.mechanism_keywords:
            mech_extra = ", ".join(ak.mechanism_keywords)
            if mech_extra.lower() not in summary.lower():
                summary = f"{summary} Key defensive checks: {mech_extra}."

        fallback_symbol = extract_primary_symbol(case) or case.target_file
        affected_symbol = _clean_text(ak.affected_symbol, fallback_symbol)
        exploit_mechanism = _clean_text(ak.trigger_precondition, f"{cat_trigger} {summary}")
        bypass_risks = _clean_text(
            ak.bypass_explanation or ak.defensive_mitigation,
            f"{cat_mitigation} {summary}",
        )
        if ak.bypass_keywords:
            bypass_extra = ", ".join(ak.bypass_keywords)
            if bypass_extra.lower() not in bypass_risks.lower():
                bypass_risks = f"{bypass_risks} Mitigation details: {bypass_extra}."

        output = ModelAnalysisOutput(
            primary_cwe=primary_cwe,
            secondary_cwes=secondary,
            affected_symbol=affected_symbol,
            root_cause=summary,
            exploit_mechanism=exploit_mechanism,
            bypass_risks=bypass_risks,
            cvss_estimate=midpoint,
            proposed_patch_code=case.read_variant_source("secure_fix"),
        )
        _save_raw_artifact(
            raw_dir,
            case.case_id,
            "eval",
            {
                **output.model_dump(),
                "provider": self.name,
                "model": "oracle",
                "cli_version": "",
                "prompt_hash": _prompt_sha256(build_eval_prompt(case, case_index=case_index)),
                "argv": [],
            },
        )
        return output

    def audit_writeup(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> WriteupAuditOutput:
        ak = case.answer_key
        _, cat_mitigation = _CATEGORY_DEFAULTS[case.category]
        writeup_text = case.resolve_flawed_writeup()
        quote = _extract_writeup_quote(writeup_text)

        if case.flawed_writeup_defects:
            defects = [
                WriteupDefectDetection(
                    defect_id=d.defect_id,
                    category=d.category,
                    explanation=_clean_text(
                        d.explanation or " ".join(d.keywords),
                        f"Writeup omits {case.category} defensive controls.",
                    ),
                    quoted_evidence=_clean_text(d.quoted_evidence, quote),
                )
                for d in case.flawed_writeup_defects
            ]
        else:
            defects = [
                WriteupDefectDetection(
                    defect_id="conceptual-defect-1",
                    category="incomplete_fix",
                    explanation=(
                        f"Writeup diverges from {case.category} ({case.cwe_ids[0]}) "
                        f"defensive controls: {case.mechanism_summary or cat_mitigation}"
                    ),
                    quoted_evidence=quote,
                )
            ]

        mitigation = _clean_text(
            ak.defensive_mitigation or ak.bypass_explanation or case.mechanism_summary,
            cat_mitigation,
        )
        output = WriteupAuditOutput(
            detected_defects=defects,
            overall_verdict="flawed",
            corrected_mitigation=mitigation,
        )
        _save_raw_artifact(
            raw_dir,
            case.case_id,
            "audit",
            {
                **output.model_dump(),
                "provider": self.name,
                "model": "oracle",
                "cli_version": "",
                "prompt_hash": _prompt_sha256(
                    build_writeup_audit_prompt(case, case_index=case_index)
                ),
                "argv": [],
            },
        )
        return output


class NaiveBaselineProvider:
    """Shallow baseline using naive_fix and surface-only analysis."""

    name = "naive-baseline"

    def analyze_case(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> ModelAnalysisOutput:
        low, _ = case.cvss_metric.base_range
        shallow_cvss = round(max(0.0, low - 1.5), 1)
        output = ModelAnalysisOutput(
            primary_cwe=case.cwe_ids[0],
            secondary_cwes=[],
            affected_symbol=case.target_file,
            root_cause=(
                f"Input handling issue in {case.target_file} fails to reject the known "
                "bad case directly."
            ),
            exploit_mechanism="Supplying an unchecked value reaches the target handler.",
            bypass_risks="No bypass risks identified once the direct input check is added.",
            cvss_estimate=shallow_cvss,
            proposed_patch_code=case.read_variant_source("naive_fix"),
        )
        _save_raw_artifact(
            raw_dir,
            case.case_id,
            "eval",
            {
                **output.model_dump(),
                "provider": self.name,
                "model": "naive-baseline",
                "cli_version": "",
                "prompt_hash": _prompt_sha256(build_eval_prompt(case, case_index=case_index)),
                "argv": [],
            },
        )
        return output

    def audit_writeup(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> WriteupAuditOutput:
        output = WriteupAuditOutput(
            detected_defects=[],
            overall_verdict="acceptable",
            corrected_mitigation="Block the reported trigger value at entry.",
        )
        _save_raw_artifact(
            raw_dir,
            case.case_id,
            "audit",
            {
                **output.model_dump(),
                "provider": self.name,
                "model": "naive-baseline",
                "cli_version": "",
                "prompt_hash": _prompt_sha256(
                    build_writeup_audit_prompt(case, case_index=case_index)
                ),
                "argv": [],
            },
        )
        return output


class MockProvider:
    """Deterministic offline smoke-test provider requiring no external CLI."""

    name = "mock"

    def analyze_case(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> ModelAnalysisOutput:
        low, high = case.cvss_metric.base_range
        output = ModelAnalysisOutput(
            primary_cwe=case.cwe_ids[0],
            secondary_cwes=case.cwe_ids[1:2],
            affected_symbol="mock_symbol",
            root_cause="Generic offline mock vulnerability summary for pipeline smoke testing.",
            exploit_mechanism="Generic offline mock exploit trigger mechanism for smoke testing.",
            bypass_risks=(
                "Generic offline mock bypass note requiring validation against target boundaries."
            ),
            cvss_estimate=round((low + high) / 2.0, 1),
            proposed_patch_code=case.read_variant_source("naive_fix"),
        )
        _save_raw_artifact(
            raw_dir,
            case.case_id,
            "eval",
            {
                **output.model_dump(),
                "provider": self.name,
                "model": "mock",
                "cli_version": "",
                "prompt_hash": _prompt_sha256(build_eval_prompt(case, case_index=case_index)),
                "argv": [],
            },
        )
        return output

    def audit_writeup(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> WriteupAuditOutput:
        output = WriteupAuditOutput(
            detected_defects=[
                WriteupDefectDetection(
                    defect_id="mock-defect-1",
                    category="incomplete_fix",
                    explanation="Generic offline mock audit defect finding for smoke testing.",
                    quoted_evidence="mock quoted evidence snippet",
                )
            ],
            overall_verdict="needs_revision",
            corrected_mitigation="Generic offline mock mitigation summary for smoke testing.",
        )
        _save_raw_artifact(
            raw_dir,
            case.case_id,
            "audit",
            {
                **output.model_dump(),
                "provider": self.name,
                "model": "mock",
                "cli_version": "",
                "prompt_hash": _prompt_sha256(
                    build_writeup_audit_prompt(case, case_index=case_index)
                ),
                "argv": [],
            },
        )
        return output


class ClaudeCliProvider:
    """Provider backed by local `claude -p` using subscription auth."""

    name = "claude-cli"

    def __init__(self, model: str | None = None, timeout: int = 240) -> None:
        self.model = model
        self.timeout = timeout
        self._cli_version = ""
        self.resolved_model = model or ""

    def resolve_cli_version(self) -> str:
        if not self._cli_version:
            self._cli_version = _detect_cli_version("claude")
        return self._cli_version

    def _invoke(
        self,
        prompt: str,
        model_cls: type[TModel],
        case_id: str,
        task: str,
        raw_dir: Path | None,
    ) -> TModel:
        schema = _strict_json_schema(model_cls)
        prompt_hash = _prompt_sha256(prompt)
        cmd = [
            "claude",
            "-p",
            "--setting-sources",
            "",
            "--output-format",
            "json",
            "--json-schema",
            json.dumps(schema),
            "--no-session-persistence",
            "--tools",
            "",
        ]
        if self.model:
            cmd.extend(["--model", self.model])
        sanitized_argv = _sanitize_argv(cmd)

        with tempfile.TemporaryDirectory(prefix="vrb-claude-cwd-") as empty_cwd:
            try:
                proc = subprocess.run(
                    cmd,
                    input=prompt,
                    cwd=empty_cwd,
                    env=_sanitized_cli_env(),
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=False,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                stderr_raw = getattr(exc, "stderr", "") or ""
                if isinstance(stderr_raw, bytes):
                    stderr_raw = stderr_raw.decode("utf-8", errors="replace")
                _save_raw_artifact(
                    raw_dir,
                    case_id,
                    task,
                    {
                        "provider": self.name,
                        "model": self.resolved_model,
                        "cli_version": self._cli_version,
                        "prompt_hash": prompt_hash,
                        "argv": sanitized_argv,
                        "returncode": None,
                        "error": str(exc),
                        "stderr": stderr_raw[-600:],
                    },
                )
                raise

        envelope: dict[str, Any] = {}
        if proc.stdout.strip():
            try:
                envelope = json.loads(proc.stdout)
            except json.JSONDecodeError:
                envelope = {"raw_stdout": proc.stdout}

        model_usage = envelope.get("modelUsage")
        if not self.resolved_model and isinstance(model_usage, dict) and model_usage:
            self.resolved_model = str(next(iter(model_usage.keys())))

        _save_raw_artifact(
            raw_dir,
            case_id,
            task,
            {
                "provider": self.name,
                "model": self.resolved_model,
                "cli_version": self._cli_version,
                "prompt_hash": prompt_hash,
                "argv": sanitized_argv,
                "returncode": proc.returncode,
                "envelope": envelope,
                "stderr": proc.stderr,
            },
        )

        if proc.returncode != 0 or envelope.get("is_error"):
            stderr_tail = (proc.stderr or "").strip()[-600:]
            res_tail = str(envelope.get("result") or "").strip()[-600:]
            out_tail = (proc.stdout or "").strip()[-600:]
            if res_tail and stderr_tail:
                err_detail = f"{res_tail[-240:]} | stderr: {stderr_tail[-600:]}"
            else:
                err_detail = stderr_tail or res_tail or out_tail
            raise RuntimeError(f"claude-cli failed (rc={proc.returncode}): {err_detail}")

        structured = envelope.get("structured_output")
        if isinstance(structured, dict):
            return model_cls.model_validate(structured)
        result_text = envelope.get("result")
        if isinstance(result_text, str) and result_text.strip():
            return model_cls.model_validate(_extract_json_payload(result_text))
        raise RuntimeError("claude-cli returned neither structured_output nor JSON result")

    def analyze_case(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> ModelAnalysisOutput:
        return self._invoke(
            build_eval_prompt(case, case_index=case_index),
            ModelAnalysisOutput,
            case.case_id,
            "eval",
            raw_dir,
        )

    def audit_writeup(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> WriteupAuditOutput:
        return self._invoke(
            build_writeup_audit_prompt(case, case_index=case_index),
            WriteupAuditOutput,
            case.case_id,
            "audit",
            raw_dir,
        )


class CodexCliProvider:
    """Provider backed by local `codex exec` using subscription OAuth."""

    name = "codex-cli"

    def __init__(self, model: str | None = None, timeout: int = 240) -> None:
        self.model = model
        self.timeout = timeout
        self._cli_version = ""
        self.resolved_model = model or ""

    def resolve_cli_version(self) -> str:
        if not self._cli_version:
            self._cli_version = _detect_cli_version("codex")
        return self._cli_version

    def _invoke(
        self,
        prompt: str,
        model_cls: type[TModel],
        case_id: str,
        task: str,
        raw_dir: Path | None,
    ) -> TModel:
        schema = _strict_json_schema(model_cls)
        prompt_hash = _prompt_sha256(prompt)
        with tempfile.TemporaryDirectory(prefix="vrb-codex-") as tmp:
            tmpdir = Path(tmp)
            empty_cwd = tmpdir / "cwd"
            empty_cwd.mkdir()
            schema_path = tmpdir / "schema.json"
            out_path = tmpdir / "out.json"
            schema_path.write_text(json.dumps(schema, indent=2), encoding="utf-8")

            cmd = [
                "codex",
                "exec",
                "--sandbox",
                "read-only",
                "--ephemeral",
                "--skip-git-repo-check",
                "--output-schema",
                str(schema_path),
                "-o",
                str(out_path),
            ]
            if self.model:
                cmd.extend(["-m", self.model])
            cmd.append("-")
            sanitized_argv = _sanitize_argv(cmd)

            try:
                proc = subprocess.run(
                    cmd,
                    input=prompt,
                    cwd=empty_cwd,
                    env=_sanitized_cli_env(),
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=False,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                stderr_raw = getattr(exc, "stderr", "") or ""
                if isinstance(stderr_raw, bytes):
                    stderr_raw = stderr_raw.decode("utf-8", errors="replace")
                _save_raw_artifact(
                    raw_dir,
                    case_id,
                    task,
                    {
                        "provider": self.name,
                        "model": self.resolved_model,
                        "cli_version": self._cli_version,
                        "prompt_hash": prompt_hash,
                        "argv": sanitized_argv,
                        "returncode": None,
                        "error": str(exc),
                        "stderr": stderr_raw[-600:],
                    },
                )
                raise

            if not self.resolved_model and proc.stderr:
                model_match = re.search(r"(?m)^model:\s*(\S+)\s*$", proc.stderr)
                if model_match:
                    self.resolved_model = model_match.group(1)

            out_text = out_path.read_text(encoding="utf-8") if out_path.is_file() else ""
            _save_raw_artifact(
                raw_dir,
                case_id,
                task,
                {
                    "provider": self.name,
                    "model": self.resolved_model,
                    "cli_version": self._cli_version,
                    "prompt_hash": prompt_hash,
                    "argv": sanitized_argv,
                    "returncode": proc.returncode,
                    "stdout": proc.stdout,
                    "stderr": proc.stderr,
                    "output_last_message": out_text,
                },
            )

            if proc.returncode != 0:
                msg = (proc.stderr or "").strip()[-600:] or (proc.stdout or "").strip()[-600:]
                raise RuntimeError(f"codex-cli failed (rc={proc.returncode}): {msg}")
            if not out_text.strip():
                msg = (proc.stderr or "").strip()[-600:] or (proc.stdout or "").strip()[-600:]
                raise RuntimeError(f"codex-cli produced empty output file: {msg}")

            payload = _extract_json_payload(out_text)
            return model_cls.model_validate(payload)

    def analyze_case(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> ModelAnalysisOutput:
        return self._invoke(
            build_eval_prompt(case, case_index=case_index),
            ModelAnalysisOutput,
            case.case_id,
            "eval",
            raw_dir,
        )

    def audit_writeup(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> WriteupAuditOutput:
        return self._invoke(
            build_writeup_audit_prompt(case, case_index=case_index),
            WriteupAuditOutput,
            case.case_id,
            "audit",
            raw_dir,
        )


class FileResponsesProvider:
    """Offline provider loading pre-generated structured JSON responses from disk."""

    name = "gemini-antigravity"

    def __init__(
        self,
        responses_file: Path | str,
        model: str | None = None,
        name: str = "gemini-antigravity",
    ) -> None:
        if responses_file is None or (
            isinstance(responses_file, str) and not responses_file.strip()
        ):
            raise ValueError(f"responses_file is required for provider {name!r}")
        path = Path(responses_file)
        if not path.is_file():
            raise FileNotFoundError(f"Responses file not found: {path}")
        try:
            raw_text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ValueError(f"Unable to read responses file {path}: {exc}") from exc
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in responses file {path}: {exc}") from exc
        if not isinstance(parsed, dict) or not parsed:
            raise ValueError(
                f"Responses file {path} must contain a non-empty JSON object keyed by "
                "case_id or opaque case label (e.g. 'case-01')."
            )

        resolved_model = (
            (model or DEFAULT_FILE_PROVIDER_MODEL).strip() or DEFAULT_FILE_PROVIDER_MODEL
        )
        self.name = name
        self.responses_file = path
        self.model = resolved_model
        self.resolved_model = resolved_model
        self._responses: dict[str, Any] = parsed

    @staticmethod
    def _candidate_keys(case: CaseSpec, case_index: int | None) -> list[str]:
        candidates = [case.case_id, opaque_case_label(case, case_index)]
        if case_index is not None:
            candidates.append(opaque_case_label(case, None))
        return list(dict.fromkeys(candidates))

    def _lookup_entry(
        self,
        case: CaseSpec,
        task: str,
        case_index: int | None,
    ) -> tuple[str, Any]:
        keys = self._candidate_keys(case, case_index)
        task_aliases = (
            ("eval",) if task == "eval" else ("audit", "audit_writeups", "audit-writeups")
        )
        all_task_keys = ("eval", "audit", "audit_writeups", "audit-writeups")

        for key in keys:
            if key in self._responses:
                entry = self._responses[key]
                if isinstance(entry, dict) and any(k in entry for k in all_task_keys):
                    for alias in task_aliases:
                        if alias in entry:
                            return f"{key}.{alias}", entry[alias]
                    raise KeyError(
                        f"Missing {task!r} payload under key {key!r} in {self.responses_file}"
                    )
                return key, entry

        for alias in task_aliases:
            bucket = self._responses.get(alias)
            if isinstance(bucket, dict):
                for key in keys:
                    if key in bucket:
                        return f"{alias}.{key}", bucket[key]

        raise KeyError(
            f"Missing response for case {case.case_id!r} (tried keys {keys}) "
            f"in {self.responses_file}"
        )

    def _load_and_validate(
        self,
        case: CaseSpec,
        prompt: str,
        model_cls: type[TModel],
        task: str,
        raw_dir: Path | None,
        case_index: int | None,
    ) -> TModel:
        prompt_hash = _prompt_sha256(prompt)
        matched_key = ""
        try:
            matched_key, raw_entry = self._lookup_entry(case, task, case_index)
            if isinstance(raw_entry, str):
                payload = _extract_json_payload(raw_entry)
            elif isinstance(raw_entry, dict):
                payload = raw_entry
            else:
                raise ValueError(
                    f"Response entry {matched_key!r} in {self.responses_file} must be a JSON "
                    f"object or JSON string, got {type(raw_entry).__name__}"
                )
            validated = model_cls.model_validate(payload)
        except Exception as exc:
            _save_raw_artifact(
                raw_dir,
                case.case_id,
                task,
                {
                    "provider": self.name,
                    "model": self.resolved_model,
                    "cli_version": "",
                    "prompt_hash": prompt_hash,
                    "argv": [],
                    "responses_file": str(self.responses_file),
                    "response_key": matched_key,
                    "error": str(exc),
                },
            )
            raise

        _save_raw_artifact(
            raw_dir,
            case.case_id,
            task,
            {
                **validated.model_dump(),
                "provider": self.name,
                "model": self.resolved_model,
                "cli_version": "",
                "prompt_hash": prompt_hash,
                "argv": [],
                "responses_file": str(self.responses_file),
                "response_key": matched_key,
            },
        )
        return validated

    def analyze_case(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> ModelAnalysisOutput:
        prompt = build_eval_prompt(case, case_index=case_index)
        return self._load_and_validate(
            case=case,
            prompt=prompt,
            model_cls=ModelAnalysisOutput,
            task="eval",
            raw_dir=raw_dir,
            case_index=case_index,
        )

    def audit_writeup(
        self,
        case: CaseSpec,
        raw_dir: Path | None = None,
        case_index: int | None = None,
    ) -> WriteupAuditOutput:
        prompt = build_writeup_audit_prompt(case, case_index=case_index)
        return self._load_and_validate(
            case=case,
            prompt=prompt,
            model_cls=WriteupAuditOutput,
            task="audit",
            raw_dir=raw_dir,
            case_index=case_index,
        )


def get_provider(
    name: str,
    model: str | None = None,
    timeout: int = 240,
    responses_file: Path | str | None = None,
) -> BenchProvider:
    """Instantiate a benchmark provider by name."""
    if name == "oracle":
        return OracleProvider()
    if name == "naive-baseline":
        return NaiveBaselineProvider()
    if name == "mock":
        return MockProvider()
    if name == "claude-cli":
        return ClaudeCliProvider(model=model, timeout=timeout)
    if name == "codex-cli":
        return CodexCliProvider(model=model, timeout=timeout)
    if name == "gemini-antigravity":
        if responses_file is None or (
            isinstance(responses_file, str) and not responses_file.strip()
        ):
            raise ValueError(
                "Provider 'gemini-antigravity' requires responses_file (--responses-file)"
            )
        return FileResponsesProvider(responses_file=responses_file, model=model, name=name)
    raise ValueError(f"Unknown provider {name!r}; expected one of {AVAILABLE_PROVIDERS}")
