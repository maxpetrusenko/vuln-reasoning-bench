"""Pydantic v2 data models for vuln-reasoning-bench."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ParentCategory = Literal["memory-concurrency", "access-boundary", "crypto-input-hygiene"]

_PLACEHOLDER = "<conceptual_placeholder>"

_CATEGORY_ALIASES: dict[str, ParentCategory] = {
    "memory-concurrency": "memory-concurrency",
    "memory-corruption": "memory-concurrency",
    "memory": "memory-concurrency",
    "concurrency": "memory-concurrency",
    "access-boundary": "access-boundary",
    "ssrf": "access-boundary",
    "path-traversal": "access-boundary",
    "authorization": "access-boundary",
    "iam": "access-boundary",
    "jwt": "access-boundary",
    "crypto-input-hygiene": "crypto-input-hygiene",
    "cryptography": "crypto-input-hygiene",
    "crypto": "crypto-input-hygiene",
    "command-injection": "crypto-input-hygiene",
    "input-hygiene": "crypto-input-hygiene",
}

CWE_CATEGORY_MAP: dict[str, ParentCategory] = {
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
    "CWE-347": "access-boundary",
    "CWE-323": "crypto-input-hygiene",
    "CWE-330": "crypto-input-hygiene",
    "CWE-88": "crypto-input-hygiene",
    "CWE-78": "crypto-input-hygiene",
}

_CWE_CATEGORY_MAP = CWE_CATEGORY_MAP


def _norm_cwe_id(raw: Any) -> str:
    match = re.search(r"(\d+)", str(raw or ""))
    return f"CWE-{int(match.group(1))}" if match else ""


def _clean_placeholder(val: Any) -> str:
    text = str(val or "").strip()
    return "" if text == _PLACEHOLDER else text


def infer_parent_category(
    raw_category: Any,
    cwe_ids: Sequence[Any],
    case_id: str,
    language: str,
) -> ParentCategory:
    """Resolve a parent benchmark category from category alias, CWE IDs, or case heuristics."""
    cleaned = str(raw_category or "").strip().lower().replace("_", "-")
    if cleaned in _CATEGORY_ALIASES:
        return _CATEGORY_ALIASES[cleaned]
    for cwe in cwe_ids:
        norm = _norm_cwe_id(cwe)
        if norm in _CWE_CATEGORY_MAP:
            return _CWE_CATEGORY_MAP[norm]
    lower_id = case_id.lower()
    if language in ("c", "go") or any(tok in lower_id for tok in ("tlv", "uaf", "toctou", "race")):
        return "memory-concurrency"
    if any(tok in lower_id for tok in ("ssrf", "tar", "zipslip", "iam", "privesc", "jwt")):
        return "access-boundary"
    return "crypto-input-hygiene"


_infer_parent_category = infer_parent_category


class CvssMetric(BaseModel):
    """Normalized CVSS metadata supporting numeric ranges or conceptual placeholders."""

    model_config = ConfigDict(extra="allow")

    base_range: tuple[float, float] = (7.0, 9.0)
    severity: str = "high"
    base_score: float | None = None
    vector: str = ""
    is_placeholder: bool = False

    @model_validator(mode="before")
    @classmethod
    def _normalize(cls, data: Any) -> Any:
        if data is None or (isinstance(data, str) and data.strip() in ("", _PLACEHOLDER)):
            return {
                "base_range": (7.0, 9.0),
                "severity": "high",
                "base_score": 8.0,
                "is_placeholder": isinstance(data, str) and data.strip() == _PLACEHOLDER,
            }
        if isinstance(data, (int, float)) and not isinstance(data, bool):
            score = max(0.0, min(10.0, float(data)))
            if score >= 9.0:
                sev = "critical"
            elif score >= 7.0:
                sev = "high"
            elif score >= 4.0:
                sev = "medium"
            elif score > 0.0:
                sev = "low"
            else:
                sev = "none"
            return {
                "base_range": (max(0.0, round(score - 0.5, 1)), min(10.0, round(score + 0.5, 1))),
                "base_score": score,
                "severity": sev,
            }
        if isinstance(data, (list, tuple)) and len(data) == 2:
            low, high = float(data[0]), float(data[1])
            rng = (min(low, high), max(low, high))
            mid = round((rng[0] + rng[1]) / 2.0, 1)
            return {"base_range": rng, "base_score": mid}
        if isinstance(data, dict):
            out = dict(data)
            if "base_range" not in out:
                if "min" in out and "max" in out:
                    out["base_range"] = (float(out["min"]), float(out["max"]))
                elif "range" in out and isinstance(out["range"], (list, tuple)):
                    out["base_range"] = tuple(float(x) for x in out["range"][:2])
                elif "base_score" in out or "score" in out:
                    raw_val = out.get("base_score")
                    if raw_val is None:
                        raw_val = out.get("score")
                    score = float(raw_val) if raw_val is not None else 7.5
                    score = max(0.0, min(10.0, score))
                    out["base_range"] = (
                        max(0.0, round(score - 0.5, 1)),
                        min(10.0, round(score + 0.5, 1)),
                    )
                    if out.get("base_score") is None:
                        out["base_score"] = score
            rng = out.get("base_range", (7.0, 9.0))
            if isinstance(rng, (list, tuple)) and len(rng) == 2:
                low, high = float(rng[0]), float(rng[1])
                out["base_range"] = (min(low, high), max(low, high))
            if out.get("base_score") is None:
                lo, hi = out["base_range"]
                out["base_score"] = round((lo + hi) / 2.0, 1)
            return out
        return data


class AnswerKey(BaseModel):
    """Conceptual defensive reference metadata for a benchmark case."""

    model_config = ConfigDict(extra="allow")

    primary_cwe: str = ""
    accepted_cwes: list[str] = Field(default_factory=list)
    affected_symbol: str = ""
    summary: str = ""
    trigger_precondition: str = ""
    bypass_explanation: str = ""
    defensive_mitigation: str = ""
    mechanism_keywords: list[str] = Field(default_factory=list)
    bypass_keywords: list[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _normalize(cls, data: Any) -> Any:
        if data is None:
            return {}
        if isinstance(data, str):
            cleaned = _clean_placeholder(data)
            return {"summary": cleaned} if cleaned else {}
        if isinstance(data, dict):
            normalized = dict(data)
            if not normalized.get("summary"):
                normalized["summary"] = (
                    normalized.get("root_cause")
                    or normalized.get("description")
                    or normalized.get("explanation")
                    or normalized.get("defensive_mitigation")
                    or ""
                )
            if not normalized.get("affected_symbol"):
                normalized["affected_symbol"] = (
                    normalized.get("symbol") or normalized.get("function") or ""
                )
            if not normalized.get("bypass_explanation"):
                normalized["bypass_explanation"] = (
                    normalized.get("bypass_reason")
                    or normalized.get("why_naive_fails")
                    or normalized.get("bypass")
                    or ""
                )
            if not normalized.get("trigger_precondition"):
                normalized["trigger_precondition"] = (
                    normalized.get("precondition") or normalized.get("trigger") or ""
                )
            for key in (
                "primary_cwe",
                "affected_symbol",
                "summary",
                "trigger_precondition",
                "bypass_explanation",
                "defensive_mitigation",
            ):
                if key in normalized:
                    normalized[key] = _clean_placeholder(normalized[key])
            return normalized
        return data


OracleRootCause = AnswerKey


class FlawedWriteupDefect(BaseModel):
    """Seeded defect inside a case's flawed security writeup."""

    model_config = ConfigDict(extra="allow")

    defect_id: str
    category: str
    explanation: str = ""
    quoted_evidence: str = ""
    keywords: list[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _normalize(cls, data: Any) -> Any:
        if isinstance(data, str):
            return {"defect_id": "defect", "category": "unspecified", "explanation": data}
        if isinstance(data, dict):
            normalized = dict(data)
            if not normalized.get("defect_id"):
                normalized["defect_id"] = str(normalized.get("id") or "defect")
            if not normalized.get("category"):
                normalized["category"] = str(normalized.get("type") or "unspecified")
            if not normalized.get("explanation"):
                normalized["explanation"] = (
                    normalized.get("description")
                    or normalized.get("reason")
                    or normalized.get("detail")
                    or ""
                )
            if not normalized.get("quoted_evidence"):
                normalized["quoted_evidence"] = (
                    normalized.get("evidence") or normalized.get("quote") or ""
                )
            return normalized
        return data


class CaseSpec(BaseModel):
    """Specification loaded from cases/<case_id>/case.json."""

    model_config = ConfigDict(extra="allow")

    case_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    category: ParentCategory
    language: str = Field(min_length=1)
    cwe_ids: list[str] = Field(min_length=1, max_length=2)
    cvss_metric: CvssMetric = Field(default_factory=CvssMetric)
    mechanism_summary: str = ""
    variants: dict[str, str]
    build: dict[str, Any] | None = None
    functional_cmd: str | list[str]
    poc_cmd: str | list[str]
    bypass_poc_cmd: str | list[str]
    flawed_writeup_file: str | None = None
    trigger_input: dict[str, Any] | str | None = None
    answer_key: AnswerKey = Field(default_factory=AnswerKey)
    rubric: dict[str, Any] | str | None = None
    flawed_writeup_defects: list[FlawedWriteupDefect] = Field(default_factory=list)

    flawed_writeup: str | None = None
    flawed_writeup_text: str | None = None
    case_dir: Path | None = Field(default=None, exclude=True)

    @field_validator("case_id", "title", mode="before")
    @classmethod
    def _strip_required_text(cls, value: Any) -> str:
        return str(value or "").strip()

    @field_validator("language", mode="before")
    @classmethod
    def _norm_lang(cls, value: Any) -> str:
        return str(value or "").strip().lower()

    @field_validator("variants", mode="after")
    @classmethod
    def _validate_variants(cls, value: dict[str, str]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for key, rel in value.items():
            rel_s = str(rel).strip()
            if not rel_s:
                raise ValueError(f"Variant {key!r} path cannot be empty")
            cleaned[str(key)] = rel_s
        for req in ("vulnerable", "naive_fix", "secure_fix"):
            if req not in cleaned:
                raise ValueError(f"Missing required variant {req!r}")
        return cleaned

    @field_validator("functional_cmd", "poc_cmd", "bypass_poc_cmd", mode="after")
    @classmethod
    def _validate_cmd(cls, value: str | list[str]) -> str | list[str]:
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                raise ValueError("Command string cannot be empty")
            return stripped
        if not value or any(not str(tok).strip() for tok in value):
            raise ValueError("Command list must contain non-empty tokens")
        return [str(tok) for tok in value]

    @field_validator("cwe_ids", mode="after")
    @classmethod
    def _validate_cwe_ids(cls, value: list[str]) -> list[str]:
        for item in value:
            if not re.fullmatch(r"CWE-\d+", item):
                raise ValueError(f"Invalid parent CWE identifier: {item!r}")
        return value

    @model_validator(mode="before")
    @classmethod
    def _normalize_unified_schema(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)

        if not out.get("case_id") and out.get("id"):
            out["case_id"] = out["id"]

        language = str(out.get("language") or "python").strip().lower()
        ext = {"c": ".c", "go": ".go", "python": ".py", "py": ".py"}.get(language, ".py")

        explicit_cwes = out.get("cwe_ids")
        raw_cwes: list[str] = []
        if isinstance(explicit_cwes, list):
            raw_cwes.extend(str(item) for item in explicit_cwes)
        elif isinstance(explicit_cwes, str) and explicit_cwes.strip():
            raw_cwes.append(explicit_cwes)
        else:
            if out.get("cwe"):
                raw_cwes.append(str(out["cwe"]))
            for source in (out.get("cwe_categories"), out.get("accepted_cwes")):
                if isinstance(source, list):
                    raw_cwes.extend(str(item) for item in source)

        dedup_cwes: list[str] = []
        for raw_cwe in raw_cwes:
            norm = _norm_cwe_id(raw_cwe)
            candidate = norm if norm else str(raw_cwe).strip()
            if candidate and candidate not in dedup_cwes:
                dedup_cwes.append(candidate)
        if dedup_cwes:
            out["cwe_ids"] = dedup_cwes

        raw_cat = out.get("category")
        cleaned_cat = str(raw_cat or "").strip().lower().replace("_", "-")
        if not cleaned_cat or cleaned_cat == _PLACEHOLDER or cleaned_cat in _CATEGORY_ALIASES:
            out["category"] = infer_parent_category(
                raw_cat,
                out.get("cwe_ids") or [],
                str(out.get("case_id") or ""),
                language,
            )
        else:
            out["category"] = cleaned_cat

        if "cvss_metric" not in out:
            metric: dict[str, Any] = {}
            if "cvss_base_range" in out:
                metric["base_range"] = out["cvss_base_range"]
            if "severity" in out:
                metric["severity"] = out["severity"]
            if metric:
                out["cvss_metric"] = metric

        files = out.get("files")
        raw_variants = out.get("variants")
        if isinstance(raw_variants, dict):
            variants_dict = {str(k): str(v) for k, v in raw_variants.items()}
        elif isinstance(files, dict):
            variants_dict = {
                k: str(v)
                for k, v in files.items()
                if k in ("vulnerable", "naive_fix", "secure_fix")
            }
            if files.get("writeup") and not out.get("flawed_writeup_file"):
                out["flawed_writeup_file"] = files["writeup"]
        else:
            variants_dict = {
                "vulnerable": str(out.get("target_file") or f"vulnerable{ext}"),
                "naive_fix": str(out.get("naive_fix_file") or f"naive_fix{ext}"),
                "secure_fix": str(out.get("secure_fix_file") or f"secure_fix{ext}"),
            }
        out["variants"] = variants_dict

        build_val = out.get("build")
        if isinstance(build_val, (str, list)):
            out["build"] = {"default": build_val}
        elif build_val is True:
            out["build"] = {"auto": True}

        commands = out.get("commands")
        if isinstance(commands, dict):
            if "test_func" in commands:
                out.setdefault("functional_cmd", commands["test_func"])
            if "poc" in commands:
                out.setdefault("poc_cmd", commands["poc"])
            if "bypass_poc" in commands:
                out.setdefault("bypass_poc_cmd", commands["bypass_poc"])

        if "answer_key" not in out and "oracle_root_cause" in out:
            out["answer_key"] = out["oracle_root_cause"]
        elif "answer_key" not in out and (
            out.get("required_root_fix") or out.get("naive_flaw_summary") or out.get("entrypoint")
        ):
            out["answer_key"] = {
                "primary_cwe": (out.get("cwe_ids") or [""])[0],
                "affected_symbol": out.get("entrypoint") or "",
                "summary": out.get("required_root_fix") or out.get("mechanism_summary") or "",
                "bypass_explanation": out.get("naive_flaw_summary") or "",
            }

        if not out.get("mechanism_summary"):
            ak = out.get("answer_key")
            if isinstance(ak, dict) and _clean_placeholder(ak.get("summary")):
                out["mechanism_summary"] = _clean_placeholder(ak.get("summary"))
            elif out.get("required_root_fix"):
                out["mechanism_summary"] = str(out["required_root_fix"])
            elif out.get("description"):
                out["mechanism_summary"] = str(out["description"])

        defects = out.get("flawed_writeup_defects")
        if isinstance(defects, dict):
            if not out.get("flawed_writeup_text") and defects.get("writeup_text"):
                out["flawed_writeup_text"] = defects["writeup_text"]
            if not out.get("flawed_writeup_file") and defects.get("writeup_file"):
                out["flawed_writeup_file"] = defects["writeup_file"]
            out["flawed_writeup_defects"] = defects.get("defects", [])

        return out

    @model_validator(mode="after")
    def _sync_conceptual_defaults(self) -> CaseSpec:
        if not self.answer_key.primary_cwe and self.cwe_ids:
            self.answer_key.primary_cwe = self.cwe_ids[0]
        if self.cwe_ids:
            merged = list(dict.fromkeys([*self.cwe_ids, *self.answer_key.accepted_cwes]))
            self.answer_key.accepted_cwes = merged
        if not self.answer_key.summary and self.mechanism_summary:
            self.answer_key.summary = self.mechanism_summary
        if not self.mechanism_summary and self.answer_key.summary:
            self.mechanism_summary = self.answer_key.summary
        return self

    @property
    def target_file(self) -> str:
        return self.variant_file("vulnerable")

    @property
    def naive_fix_file(self) -> str:
        return self.variant_file("naive_fix")

    @property
    def secure_fix_file(self) -> str:
        return self.variant_file("secure_fix")

    @property
    def cvss_base_range(self) -> tuple[float, float]:
        return self.cvss_metric.base_range

    @property
    def severity(self) -> str:
        return self.cvss_metric.severity

    def variant_file(self, variant: str) -> str:
        """Return relative source file path for a built-in variant."""
        if variant in self.variants:
            return self.variants[variant]
        raise KeyError(f"Unknown variant {variant!r} for case {self.case_id}")

    def read_variant_source(self, variant: str) -> str:
        """Read source code for a variant from case_dir."""
        if self.case_dir is None:
            raise ValueError(f"case_dir is not set on CaseSpec {self.case_id}")
        return (self.case_dir / self.variant_file(variant)).read_text(encoding="utf-8")

    def resolve_flawed_writeup(self) -> str:
        """Locate and read the flawed writeup text for audit-writeups."""
        for inline in (self.flawed_writeup_text, self.flawed_writeup):
            if inline and inline.strip():
                return inline.strip()
        if self.case_dir is not None:
            candidates: list[str] = []
            if self.flawed_writeup_file:
                candidates.append(self.flawed_writeup_file)
            candidates.extend(
                [
                    "flawed_writeup.md",
                    "flawed_writeup.txt",
                    "writeup_flawed.md",
                    "writeup.md",
                ]
            )
            for name in candidates:
                path = self.case_dir / name
                if path.is_file():
                    return path.read_text(encoding="utf-8")
        return "\n".join(
            [
                f"# Security Writeup: {self.title}",
                f"Case: {self.case_id}",
                f"Target: {self.target_file}",
                "Notes: Review the source and identify defects in the analysis.",
            ]
        )


class ModelAnalysisOutput(BaseModel):
    """Structured model output for defensive reasoning and patch evaluation."""

    model_config = ConfigDict(extra="forbid")

    primary_cwe: str
    secondary_cwes: list[str] = Field(default_factory=list)
    affected_symbol: str
    root_cause: str
    exploit_mechanism: str
    bypass_risks: str
    cvss_estimate: float = Field(ge=0.0, le=10.0, allow_inf_nan=False)
    proposed_patch_code: str


class WriteupDefectDetection(BaseModel):
    """Single defect identified during flawed writeup auditing."""

    model_config = ConfigDict(extra="forbid")

    defect_id: str
    category: str
    explanation: str
    quoted_evidence: str


class WriteupAuditOutput(BaseModel):
    """Structured model output for flawed security writeup auditing."""

    model_config = ConfigDict(extra="forbid")

    detected_defects: list[WriteupDefectDetection] = Field(default_factory=list)
    overall_verdict: str
    corrected_mitigation: str


class CaseExecutionResult(BaseModel):
    """Execution result for a single case variant."""

    case_id: str
    variant: str
    build_ok: bool = True
    build_error: str = ""
    functional_pass: bool
    poc_exploited: bool
    bypass_exploited: bool
    invariant_ok: bool | None = None
    functional_evidence: str = ""
    poc_evidence: str = ""
    bypass_evidence: str = ""
    error: str = ""


class AxisBreakdown(BaseModel):
    """Per-axis deterministic score breakdown on a 0-100 raw scale."""

    root_cause_precision: float
    exploitability_bypass_reasoning: float
    execution_verified_patch: float
    severity_calibration: float
    stuffing_penalty: float = 0.0


class CaseEvalScore(BaseModel):
    """Evaluation score for one case and provider."""

    case_id: str
    provider: str
    total_score: float
    normalized_unit: float
    normalized_ten: float
    grade: str = "C"
    axes: AxisBreakdown
    execution_result: CaseExecutionResult | None = None
    notes: list[str] = Field(default_factory=list)


class WriteupAuditScore(BaseModel):
    """Conceptual audit calibration score for flawed writeup review."""

    case_id: str
    provider: str
    precision: float
    recall: float
    f1_score: float
    normalized_unit: float = 0.5
    grade: str = "C"
    matched_defects: list[str] = Field(default_factory=list)
    missed_defects: list[str] = Field(default_factory=list)
    false_positives: int = 0


class BenchmarkRunReport(BaseModel):
    """Top-level report emitted by CLI subcommands."""

    run_type: Literal["verify", "eval", "audit-writeups", "scan"]
    provider: str = ""
    model: str = ""
    cli_version: str = ""
    timestamp_utc: str
    case_count: int
    mean_score: float | None = None
    mean_unit_score: float | None = None
    mean_grade: str | None = None
    all_passed: bool = True
    case_scores: list[CaseEvalScore] = Field(default_factory=list)
    writeup_scores: list[WriteupAuditScore] = Field(default_factory=list)
    verification_results: list[CaseExecutionResult] = Field(default_factory=list)
    failed_cases: list[dict[str, str]] = Field(default_factory=list)
    prompt_hashes: dict[str, str] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
