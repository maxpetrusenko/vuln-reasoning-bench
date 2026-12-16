"""vuln-reasoning-bench core package."""

from vuln_bench.models import (
    _CATEGORY_ALIASES,
    CWE_CATEGORY_MAP,
    AnswerKey,
    AxisBreakdown,
    BenchmarkRunReport,
    CaseEvalScore,
    CaseExecutionResult,
    CaseSpec,
    CvssMetric,
    FlawedWriteupDefect,
    ModelAnalysisOutput,
    OracleRootCause,
    ParentCategory,
    WriteupAuditOutput,
    WriteupAuditScore,
    WriteupDefectDetection,
    infer_parent_category,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "_CATEGORY_ALIASES",
    "CWE_CATEGORY_MAP",
    "ParentCategory",
    "infer_parent_category",
    "AnswerKey",
    "AxisBreakdown",
    "BenchmarkRunReport",
    "CaseEvalScore",
    "CaseExecutionResult",
    "CaseSpec",
    "CvssMetric",
    "FlawedWriteupDefect",
    "ModelAnalysisOutput",
    "OracleRootCause",
    "WriteupAuditOutput",
    "WriteupAuditScore",
    "WriteupDefectDetection",
]
