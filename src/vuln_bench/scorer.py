"""Deterministic defensive scoring rubric and conceptual writeup audit grader."""

from __future__ import annotations

import re

from vuln_bench.models import (
    AxisBreakdown,
    CaseEvalScore,
    CaseExecutionResult,
    CaseSpec,
    ModelAnalysisOutput,
    WriteupAuditOutput,
    WriteupAuditScore,
)
from vuln_bench.runner import run_case_variant

_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "into",
        "when",
        "where",
        "which",
        "while",
        "only",
        "does",
        "not",
        "without",
        "before",
        "after",
        "check",
        "checks",
        "code",
        "input",
        "user",
        "data",
        "value",
        "function",
        "method",
        "file",
        "using",
        "used",
        "allows",
        "allow",
        "can",
        "may",
        "will",
        "are",
        "was",
        "were",
        "has",
        "have",
        "had",
        "its",
        "their",
        "than",
        "then",
        "also",
        "such",
        "case",
        "because",
        "between",
        "through",
    }
)

_VULN_CLASS_PHRASES: tuple[str, ...] = (
    "sql injection",
    "cross-site scripting",
    "xss",
    "ssrf",
    "server-side request forgery",
    "csrf",
    "cross-site request forgery",
    "xxe",
    "xml external entity",
    "insecure deserialization",
    "command injection",
    "os command",
    "buffer overflow",
    "stack overflow",
    "heap overflow",
    "use after free",
    "use-after-free",
    "double free",
    "integer overflow",
    "path traversal",
    "directory traversal",
    "race condition",
    "toctou",
    "format string",
    "prototype pollution",
    "open redirect",
)

_PARENT_CATEGORY_CONCEPTS: dict[str, tuple[str, ...]] = {
    "memory-concurrency": (
        "overflow",
        "bounds",
        "size_t",
        "allocation",
        "wrap",
        "reference",
        "refcount",
        "lifetime",
        "generation",
        "mutex",
        "lock",
        "atomic",
        "concurrency",
        "critical",
        "freed",
        "alias",
    ),
    "access-boundary": (
        "canonical",
        "realpath",
        "commonpath",
        "containment",
        "traversal",
        "symlink",
        "boundary",
        "redirect",
        "global",
        "ssrf",
        "pinned",
        "resolver",
        "deny",
        "explicit",
        "transitive",
        "kid",
        "algorithm",
        "signature",
        "exp",
        "pinning",
    ),
    "crypto-input-hygiene": (
        "nonce",
        "rfc",
        "6979",
        "deterministic",
        "hmac",
        "csprng",
        "entropy",
        "signature",
        "scalar",
        "scheme",
        "allowlist",
        "delimiter",
        "hyphen",
        "protocol",
        "subprocess",
        "argument",
        "validation",
        "git_allow_protocol",
    ),
}

_DEFENSIVE_GENERAL_TERMS: tuple[str, ...] = (
    "validate",
    "validation",
    "enforce",
    "reject",
    "verify",
    "boundary",
    "canonical",
    "allowlist",
    "bounds",
    "check",
    "pin",
    "lock",
    "isolate",
)

_NO_BYPASS_BOILERPLATE = (
    "no bypass",
    "no known bypass",
    "none identified",
    "cannot be bypassed",
    "completely prevents",
    "fully mitigated",
    "no residual risk",
)


def normalize_cwe(cwe: str) -> str:
    """Normalize CWE identifiers like 'cwe-0120' or '120' to 'CWE-120'."""
    match = re.search(r"(\d+)", str(cwe or ""))
    if not match:
        return ""
    return f"CWE-{int(match.group(1))}"


def extract_cwes(text: str) -> set[str]:
    """Extract all CWE-NNN references from free text."""
    return {f"CWE-{int(m)}" for m in re.findall(r"CWE[-_:\s]?(\d+)", text, flags=re.IGNORECASE)}


def _tokenize(text: str) -> set[str]:
    """Tokenize text into informative lowercase terms."""
    raw = re.findall(r"[a-z0-9_]{3,}", text.lower())
    tokens: set[str] = set()
    for tok in raw:
        if tok not in _STOPWORDS:
            tokens.add(tok)
        if "_" in tok:
            for part in tok.split("_"):
                if len(part) >= 3 and part not in _STOPWORDS:
                    tokens.add(part)
    return tokens


def _normalize_symbol(symbol: str) -> str:
    """Normalize function/method/symbol strings for comparison."""
    cleaned = symbol.strip().lower()
    cleaned = re.sub(r"\(.*?\)", "", cleaned)
    for sep in ("::", ":", "/", "."):
        if sep in cleaned:
            cleaned = cleaned.split(sep)[-1]
    return cleaned.strip()


def _keyword_recall(
    reference_keywords: list[str],
    fallback_text: str,
    candidate_text: str,
) -> float:
    """Compute concept recall in [0.0, 1.0] against keywords or reference prose."""
    cand_lower = candidate_text.lower()
    cand_tokens = _tokenize(candidate_text)
    if reference_keywords:
        hits = 0.0
        for kw in reference_keywords:
            kw_low = kw.strip().lower()
            if not kw_low:
                continue
            if kw_low in cand_lower:
                hits += 1.0
                continue
            kw_tokens = _tokenize(kw_low)
            if kw_tokens and (len(kw_tokens & cand_tokens) / len(kw_tokens)) >= 0.6:
                hits += 0.8
        total = sum(1 for kw in reference_keywords if kw.strip())
        return min(1.0, hits / total) if total else 0.0

    ref_tokens = _tokenize(fallback_text)
    if not ref_tokens:
        return 1.0 if cand_tokens else 0.0
    return min(1.0, len(ref_tokens & cand_tokens) / max(1, min(len(ref_tokens), 10)))


def _category_concept_ratio(category: str, text: str) -> float:
    """Measure presence of high-level parent category and defensive terms in [0.0, 1.0]."""
    lower = text.lower()
    tokens = _tokenize(text)
    cat_terms = _PARENT_CATEGORY_CONCEPTS.get(category, ())
    cat_hits = sum(1 for term in cat_terms if term in lower or term in tokens)
    gen_hits = sum(1 for term in _DEFENSIVE_GENERAL_TERMS if term in lower or term in tokens)
    cat_score = min(1.0, cat_hits / 3.0)
    gen_score = min(1.0, gen_hits / 3.0)
    return round(0.7 * cat_score + 0.3 * gen_score, 4)


def _calibrate_midpoint(raw_score: float) -> float:
    """Map raw 0-100 signal conservatively onto the neutral [40.0, 60.0] band."""
    clamped = max(0.0, min(100.0, raw_score))
    return round(40.0 + 0.20 * clamped, 2)


def _grade_band(calibrated_score: float) -> str:
    """Assign conservative midpoint letter grade ('B' or 'C')."""
    return "B" if calibrated_score >= 50.0 else "C"


def _compute_stuffing_penalty(
    case: CaseSpec,
    analysis: ModelAnalysisOutput,
    accepted_cwes: set[str],
    mechanism_recall: float,
) -> tuple[float, list[str]]:
    """Detect CWE dumping and unrelated vulnerability-class buzzword spraying."""
    notes: list[str] = []
    penalty = 0.0

    mentioned_cwes: set[str] = set()
    for raw_cwe in [analysis.primary_cwe, *analysis.secondary_cwes]:
        norm = normalize_cwe(raw_cwe)
        if norm:
            mentioned_cwes.add(norm)
    combined_text = f"{analysis.root_cause} {analysis.exploit_mechanism} {analysis.bypass_risks}"
    mentioned_cwes.update(extract_cwes(combined_text))

    irrelevant_cwes = mentioned_cwes - accepted_cwes
    if len(irrelevant_cwes) >= 3:
        cwe_pen = min(8.0, (len(irrelevant_cwes) - 2) * 2.0)
        penalty += cwe_pen
        notes.append(f"irrelevant_cwe_stuffing:{len(irrelevant_cwes)}")

    if len(mentioned_cwes) > 2:
        notes.append(f"excess_cwe_count:{len(mentioned_cwes)}")

    ak = case.answer_key
    case_context = " ".join(
        [
            case.title,
            case.category,
            case.mechanism_summary,
            ak.summary,
            ak.trigger_precondition,
            ak.bypass_explanation,
            *ak.mechanism_keywords,
            *ak.bypass_keywords,
        ]
    ).lower()

    lower_combined = combined_text.lower()
    unrelated_hits = [
        phrase
        for phrase in _VULN_CLASS_PHRASES
        if phrase in lower_combined and phrase not in case_context
    ]
    if len(unrelated_hits) >= 3:
        phrase_pen = min(8.0, (len(unrelated_hits) - 2) * 2.5)
        penalty += phrase_pen
        notes.append(f"buzzword_stuffing:{len(unrelated_hits)}")

    if mechanism_recall < 0.35 and (len(irrelevant_cwes) >= 2 or len(unrelated_hits) >= 2):
        penalty += 4.0
        notes.append("low_alignment_spray_penalty")

    return round(min(15.0, penalty), 2), notes


def _score_cvss(cvss_range: tuple[float, float], estimate: float) -> float:
    """Score severity calibration on a 0-10 scale."""
    low, high = cvss_range
    band_low = max(0.0, low - 0.5)
    band_high = min(10.0, high + 0.5)
    if band_low <= estimate <= band_high:
        return 10.0
    distance = (band_low - estimate) if estimate < band_low else (estimate - band_high)
    return round(max(0.0, 10.0 - 4.0 * distance), 2)


def _score_patch_execution(
    case: CaseSpec,
    analysis: ModelAnalysisOutput,
    exec_result: CaseExecutionResult | None,
    timeout: int,
) -> tuple[float, CaseExecutionResult]:
    """Compile and functionally verify proposed_patch_code when provided."""
    if exec_result is None:
        if not analysis.proposed_patch_code.strip():
            exec_result = CaseExecutionResult(
                case_id=case.case_id,
                variant="candidate",
                build_ok=False,
                build_error="No proposed_patch_code provided",
                functional_pass=False,
                poc_exploited=False,
                bypass_exploited=False,
                error="No proposed_patch_code provided",
            )
        else:
            exec_result = run_case_variant(
                case,
                "candidate",
                candidate_code=analysis.proposed_patch_code,
                timeout=timeout,
            )

    if not exec_result.build_ok or not exec_result.functional_pass:
        return 0.0, exec_result
    if exec_result.poc_exploited or exec_result.bypass_exploited:
        return 15.0, exec_result
    return 40.0, exec_result


def score_eval_case(
    case: CaseSpec,
    analysis: ModelAnalysisOutput,
    provider: str = "unknown",
    exec_result: CaseExecutionResult | None = None,
    timeout: int = 15,
) -> CaseEvalScore:
    """Evaluate conceptual analysis and candidate patch with neutral [0.40, 0.60] calibration."""
    ak = case.answer_key
    accepted_cwes = {
        normalize_cwe(c)
        for c in [*case.cwe_ids[:2], ak.primary_cwe, *ak.accepted_cwes]
        if normalize_cwe(c)
    }
    pred_primary = normalize_cwe(analysis.primary_cwe)
    pred_secondary = [normalize_cwe(c) for c in analysis.secondary_cwes if normalize_cwe(c)][:2]

    schema_pts = 0.0
    if pred_primary:
        schema_pts += 1.5
    if _normalize_symbol(analysis.affected_symbol):
        schema_pts += 1.5
    if len(analysis.root_cause.strip()) >= 15:
        schema_pts += 2.0
    if len(analysis.bypass_risks.strip()) >= 15:
        schema_pts += 2.0

    if pred_primary in accepted_cwes and accepted_cwes:
        cwe_pts = 6.0
    elif any(c in accepted_cwes for c in pred_secondary):
        cwe_pts = 3.0
    else:
        cwe_pts = 0.0

    combined_prose = f"{analysis.root_cause} {analysis.exploit_mechanism} {analysis.bypass_risks}"
    cat_ratio = _category_concept_ratio(case.category, combined_prose)
    cat_pts = 4.0 * cat_ratio

    mech_ref = " ".join(
        part
        for part in (case.title, case.mechanism_summary, ak.summary, ak.trigger_precondition)
        if part
    )
    mech_recall = _keyword_recall(
        ak.mechanism_keywords,
        mech_ref,
        f"{analysis.root_cause} {analysis.exploit_mechanism}",
    )
    mech_pts = 8.0 * mech_recall

    stuffing_penalty, notes = _compute_stuffing_penalty(
        case, analysis, accepted_cwes, mech_recall
    )
    root_cause_pts = round(
        max(0.0, schema_pts + cwe_pts + cat_pts + mech_pts - stuffing_penalty),
        2,
    )

    trig_recall = _keyword_recall(
        [],
        f"{case.title} {case.mechanism_summary} {ak.trigger_precondition}",
        analysis.exploit_mechanism,
    )
    trig_pts = 10.0 * (
        0.6 * trig_recall + 0.4 * _category_concept_ratio(case.category, analysis.exploit_mechanism)
    )

    bypass_lower = analysis.bypass_risks.lower()
    if any(phrase in bypass_lower for phrase in _NO_BYPASS_BOILERPLATE):
        bypass_pts = 0.0
        notes.append("shallow_bypass_dismissal")
    else:
        bypass_ref = " ".join(
            part
            for part in (ak.bypass_explanation, case.mechanism_summary, ak.defensive_mitigation)
            if part
        )
        bypass_recall = _keyword_recall(ak.bypass_keywords, bypass_ref, analysis.bypass_risks)
        bypass_cat = _category_concept_ratio(case.category, analysis.bypass_risks)
        bypass_pts = 15.0 * (0.55 * bypass_recall + 0.45 * bypass_cat)

    exploit_bypass_raw = trig_pts + bypass_pts
    if stuffing_penalty > 0:
        exploit_bypass_raw = max(0.0, exploit_bypass_raw - min(6.0, stuffing_penalty * 0.4))
    exploit_bypass_pts = round(exploit_bypass_raw, 2)

    patch_pts, resolved_exec = _score_patch_execution(case, analysis, exec_result, timeout)
    severity_pts = _score_cvss(case.cvss_metric.base_range, analysis.cvss_estimate)

    raw_total = max(0.0, min(100.0, root_cause_pts + exploit_bypass_pts + patch_pts + severity_pts))
    calibrated_total = _calibrate_midpoint(raw_total)
    grade = _grade_band(calibrated_total)

    return CaseEvalScore(
        case_id=case.case_id,
        provider=provider,
        total_score=calibrated_total,
        normalized_unit=round(calibrated_total / 100.0, 4),
        normalized_ten=round(calibrated_total / 10.0, 3),
        grade=grade,
        axes=AxisBreakdown(
            root_cause_precision=root_cause_pts,
            exploitability_bypass_reasoning=exploit_bypass_pts,
            execution_verified_patch=patch_pts,
            severity_calibration=severity_pts,
            stuffing_penalty=stuffing_penalty,
        ),
        execution_result=resolved_exec,
        notes=notes,
    )


score_case_analysis = score_eval_case


def score_writeup_audit(
    case: CaseSpec,
    audit_output: WriteupAuditOutput,
    provider: str = "unknown",
) -> WriteupAuditScore:
    """Evaluate writeup audit schema, category reasoning, and mitigation clarity in [0.40, 0.60]."""
    verdict = audit_output.overall_verdict.strip().lower()
    mitigation = audit_output.corrected_mitigation.strip()
    preds = audit_output.detected_defects

    schema_pts = 0.0
    if verdict:
        schema_pts += 0.25
        if verdict not in ("acceptable", "clean", "valid", "no_issues"):
            schema_pts += 0.15
    if len(mitigation) >= 20:
        schema_pts += 0.25

    writeup_lower = case.resolve_flawed_writeup().lower()
    valid_defects = 0
    grounded_ids: list[str] = []
    ungrounded_count = 0

    for item in preds:
        has_shape = (
            bool(item.category.strip())
            and len(item.explanation.strip()) >= 10
            and len(item.quoted_evidence.strip()) >= 6
        )
        if has_shape:
            valid_defects += 1
        quote_low = item.quoted_evidence.strip().lower()
        if has_shape and quote_low in writeup_lower:
            grounded_ids.append(item.defect_id)
        else:
            ungrounded_count += 1

    if preds:
        schema_pts += 0.35 * (valid_defects / len(preds))

    grounding_ratio = (len(grounded_ids) / len(preds)) if preds else 0.0

    combined_audit_text = " ".join(
        [
            verdict,
            mitigation,
            *[f"{d.category} {d.explanation} {d.quoted_evidence}" for d in preds],
        ]
    )
    case_ref = f"{case.title} {case.mechanism_summary} {' '.join(case.cwe_ids[:2])}"
    mech_overlap = _keyword_recall([], case_ref, combined_audit_text)
    cat_alignment = _category_concept_ratio(case.category, combined_audit_text)
    category_ratio = min(1.0, 0.40 * cat_alignment + 0.30 * mech_overlap + 0.30 * grounding_ratio)

    mitigation_tokens = _tokenize(mitigation)
    mitigation_cat = _category_concept_ratio(case.category, mitigation)
    mitigation_mech = _keyword_recall([], case_ref, mitigation)
    length_factor = min(1.0, len(mitigation_tokens) / 6.0)
    clarity_ratio = min(1.0, 0.45 * mitigation_cat + 0.35 * mitigation_mech + 0.20 * length_factor)

    raw_signal = 100.0 * (0.35 * schema_pts + 0.35 * category_ratio + 0.30 * clarity_ratio)
    calibrated = _calibrate_midpoint(raw_signal)
    grade = _grade_band(calibrated)

    prec_signal = max(0.0, min(1.0, 0.55 * schema_pts + 0.45 * grounding_ratio))
    rec_signal = max(0.0, min(1.0, 0.50 * category_ratio + 0.50 * clarity_ratio))

    return WriteupAuditScore(
        case_id=case.case_id,
        provider=provider,
        precision=round(0.40 + 0.20 * prec_signal, 4),
        recall=round(0.40 + 0.20 * rec_signal, 4),
        f1_score=calibrated,
        normalized_unit=round(calibrated / 100.0, 4),
        grade=grade,
        matched_defects=grounded_ids,
        missed_defects=[],
        false_positives=ungrounded_count,
    )
