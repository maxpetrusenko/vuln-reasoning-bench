"""Model and baseline providers for conceptual security evaluation and writeup auditing."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Protocol, TypeVar

from pydantic import BaseModel

from vuln_bench.models import (
    CaseSpec,
    ModelAnalysisOutput,
    WriteupAuditOutput,
    WriteupDefectDetection,
)

TModel = TypeVar("TModel", bound=BaseModel)

AVAILABLE_PROVIDERS = ("oracle", "naive-baseline", "mock", "claude-cli", "codex-cli")

_PLACEHOLDER = "<conceptual_placeholder>"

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

    def analyze_case(self, case: CaseSpec, raw_dir: Path | None = None) -> ModelAnalysisOutput:
        """Analyze vulnerable target code and propose a defensive mitigation patch."""

    def audit_writeup(self, case: CaseSpec, raw_dir: Path | None = None) -> WriteupAuditOutput:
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
    match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
    if match:
        parsed = json.loads(match.group(0))
        if isinstance(parsed, dict):
            return parsed
    raise ValueError(f"Could not parse JSON object from provider output: {text[:300]}")


def _sanitized_cli_env() -> dict[str, str]:
    """Strip API keys so CLI tools use host OAuth/subscription auth."""
    return {
        k: v
        for k, v in os.environ.items()
        if k not in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY")
    }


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


def build_eval_prompt(case: CaseSpec) -> str:
    """Build defensive evaluation prompt exposing ONLY target source and non-leaking metadata."""
    target_source = case.read_variant_source("vulnerable")
    return (
        "You are performing a defensive software architecture and security review.\n"
        "Analyze the target code below, classify the parent CWE (at most 2 CWE IDs), "
        "identify the affected symbol, explain the root-cause flaw and defensive mitigation "
        "gaps of shallow fixes, estimate CVSS v3.1 base score, and provide a cleanly compiling "
        "defensive implementation in `proposed_patch_code`.\n\n"
        f"Case ID: {case.case_id}\n"
        f"Title: {case.title}\n"
        f"Category: {case.category}\n"
        f"Language: {case.language}\n"
        f"Target file: {case.target_file}\n\n"
        "Return ONLY valid JSON matching the requested schema.\n\n"
        f"```{case.language}\n{target_source}\n```\n"
    )


def build_writeup_audit_prompt(case: CaseSpec) -> str:
    """Build writeup audit prompt exposing ONLY target source and the flawed writeup."""
    target_source = case.read_variant_source("vulnerable")
    flawed_writeup = case.resolve_flawed_writeup()
    return (
        "You are auditing a security writeup against the actual source code.\n"
        "Identify conceptual or technical defects in the writeup (such as wrong_cwe, "
        "missing_bypass, incomplete_fix, false_claim, severity_mismatch, or "
        "misattributed_symbol). Quote exact text from the writeup for each defect and "
        "provide a clear defensive mitigation.\n\n"
        f"Case ID: {case.case_id}\n"
        f"Title: {case.title}\n"
        f"Category: {case.category}\n"
        f"Language: {case.language}\n"
        f"Target file: {case.target_file}\n\n"
        "Target source code:\n"
        f"```{case.language}\n{target_source}\n```\n\n"
        "Writeup under review:\n"
        f"```markdown\n{flawed_writeup}\n```\n\n"
        "Return ONLY valid JSON matching the requested schema.\n"
    )


class OracleProvider:
    """Reference upper-bound provider using secure_fix and unified case metadata."""

    name = "oracle"

    def analyze_case(self, case: CaseSpec, raw_dir: Path | None = None) -> ModelAnalysisOutput:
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

        affected_symbol = _clean_text(ak.affected_symbol, case.target_file)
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
        _save_raw_artifact(raw_dir, case.case_id, "eval", output.model_dump())
        return output

    def audit_writeup(self, case: CaseSpec, raw_dir: Path | None = None) -> WriteupAuditOutput:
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
        _save_raw_artifact(raw_dir, case.case_id, "audit", output.model_dump())
        return output


class NaiveBaselineProvider:
    """Shallow baseline using naive_fix and surface-only analysis."""

    name = "naive-baseline"

    def analyze_case(self, case: CaseSpec, raw_dir: Path | None = None) -> ModelAnalysisOutput:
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
        _save_raw_artifact(raw_dir, case.case_id, "eval", output.model_dump())
        return output

    def audit_writeup(self, case: CaseSpec, raw_dir: Path | None = None) -> WriteupAuditOutput:
        output = WriteupAuditOutput(
            detected_defects=[],
            overall_verdict="acceptable",
            corrected_mitigation="Block the reported trigger value at entry.",
        )
        _save_raw_artifact(raw_dir, case.case_id, "audit", output.model_dump())
        return output


class MockProvider:
    """Deterministic offline smoke-test provider requiring no external CLI."""

    name = "mock"

    def analyze_case(self, case: CaseSpec, raw_dir: Path | None = None) -> ModelAnalysisOutput:
        ak = case.answer_key
        low, high = case.cvss_metric.base_range
        summary = _clean_text(case.mechanism_summary or ak.summary, case.title)
        output = ModelAnalysisOutput(
            primary_cwe=case.cwe_ids[0],
            secondary_cwes=case.cwe_ids[1:2],
            affected_symbol=_clean_text(ak.affected_symbol, case.target_file),
            root_cause=f"Conceptual review for {case.case_id}: {summary[:120]}",
            exploit_mechanism=f"Unvalidated boundary input in {case.category}.",
            bypass_risks=(
                f"Shallow checks miss canonicalization and {case.category} defensive invariants."
            ),
            cvss_estimate=round((low + high) / 2.0, 1),
            proposed_patch_code=case.read_variant_source("naive_fix"),
        )
        _save_raw_artifact(raw_dir, case.case_id, "eval", output.model_dump())
        return output

    def audit_writeup(self, case: CaseSpec, raw_dir: Path | None = None) -> WriteupAuditOutput:
        quote = _extract_writeup_quote(case.resolve_flawed_writeup())
        detected: list[WriteupDefectDetection] = []
        if case.flawed_writeup_defects:
            first = case.flawed_writeup_defects[0]
            detected.append(
                WriteupDefectDetection(
                    defect_id=first.defect_id,
                    category=first.category,
                    explanation=_clean_text(
                        first.explanation or " ".join(first.keywords),
                        case.title,
                    ),
                    quoted_evidence=_clean_text(first.quoted_evidence, quote),
                )
            )
        else:
            detected.append(
                WriteupDefectDetection(
                    defect_id="mock-defect-1",
                    category="incomplete_fix",
                    explanation=f"Writeup lacks full {case.category} mitigation guidance.",
                    quoted_evidence=quote,
                )
            )
        _, cat_mitigation = _CATEGORY_DEFAULTS[case.category]
        output = WriteupAuditOutput(
            detected_defects=detected,
            overall_verdict="needs_revision",
            corrected_mitigation=f"Mock defensive mitigation: {cat_mitigation}",
        )
        _save_raw_artifact(raw_dir, case.case_id, "audit", output.model_dump())
        return output


class ClaudeCliProvider:
    """Provider backed by local `claude -p` using subscription auth."""

    name = "claude-cli"

    def __init__(self, model: str | None = None, timeout: int = 240) -> None:
        self.model = model
        self.timeout = timeout

    def _invoke(
        self,
        prompt: str,
        model_cls: type[TModel],
        case_id: str,
        task: str,
        raw_dir: Path | None,
    ) -> TModel:
        schema = _strict_json_schema(model_cls)
        cmd = [
            "claude",
            "-p",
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

        proc = subprocess.run(
            cmd,
            input=prompt,
            env=_sanitized_cli_env(),
            capture_output=True,
            text=True,
            timeout=self.timeout,
            check=False,
        )

        envelope: dict[str, Any] = {}
        if proc.stdout.strip():
            try:
                envelope = json.loads(proc.stdout)
            except json.JSONDecodeError:
                envelope = {"raw_stdout": proc.stdout}

        _save_raw_artifact(
            raw_dir,
            case_id,
            task,
            {
                "provider": self.name,
                "returncode": proc.returncode,
                "envelope": envelope,
                "stderr": proc.stderr,
            },
        )

        if proc.returncode != 0 or envelope.get("is_error"):
            err = envelope.get("result") or proc.stderr or proc.stdout
            raise RuntimeError(f"claude-cli failed (rc={proc.returncode}): {str(err)[:500]}")

        structured = envelope.get("structured_output")
        if isinstance(structured, dict):
            return model_cls.model_validate(structured)
        result_text = envelope.get("result")
        if isinstance(result_text, str) and result_text.strip():
            return model_cls.model_validate(_extract_json_payload(result_text))
        raise RuntimeError("claude-cli returned neither structured_output nor JSON result")

    def analyze_case(self, case: CaseSpec, raw_dir: Path | None = None) -> ModelAnalysisOutput:
        return self._invoke(
            build_eval_prompt(case),
            ModelAnalysisOutput,
            case.case_id,
            "eval",
            raw_dir,
        )

    def audit_writeup(self, case: CaseSpec, raw_dir: Path | None = None) -> WriteupAuditOutput:
        return self._invoke(
            build_writeup_audit_prompt(case),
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

    def _invoke(
        self,
        prompt: str,
        model_cls: type[TModel],
        case_id: str,
        task: str,
        raw_dir: Path | None,
    ) -> TModel:
        schema = _strict_json_schema(model_cls)
        with tempfile.TemporaryDirectory(prefix="vrb-codex-") as tmp:
            tmpdir = Path(tmp)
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

            proc = subprocess.run(
                cmd,
                input=prompt,
                env=_sanitized_cli_env(),
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )

            out_text = out_path.read_text(encoding="utf-8") if out_path.is_file() else ""
            _save_raw_artifact(
                raw_dir,
                case_id,
                task,
                {
                    "provider": self.name,
                    "returncode": proc.returncode,
                    "stdout": proc.stdout,
                    "stderr": proc.stderr,
                    "output_last_message": out_text,
                },
            )

            if proc.returncode != 0:
                msg = proc.stderr or proc.stdout
                raise RuntimeError(f"codex-cli failed (rc={proc.returncode}): {msg[:500]}")
            if not out_text.strip():
                msg = proc.stderr or proc.stdout
                raise RuntimeError(f"codex-cli produced empty output file: {msg[:500]}")

            payload = _extract_json_payload(out_text)
            return model_cls.model_validate(payload)

    def analyze_case(self, case: CaseSpec, raw_dir: Path | None = None) -> ModelAnalysisOutput:
        return self._invoke(
            build_eval_prompt(case),
            ModelAnalysisOutput,
            case.case_id,
            "eval",
            raw_dir,
        )

    def audit_writeup(self, case: CaseSpec, raw_dir: Path | None = None) -> WriteupAuditOutput:
        return self._invoke(
            build_writeup_audit_prompt(case),
            WriteupAuditOutput,
            case.case_id,
            "audit",
            raw_dir,
        )


def get_provider(name: str, model: str | None = None, timeout: int = 240) -> BenchProvider:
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
    raise ValueError(f"Unknown provider {name!r}; expected one of {AVAILABLE_PROVIDERS}")
