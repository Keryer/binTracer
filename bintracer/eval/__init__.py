"""Function-level ELF dataset evaluation and failure diagnostic framework."""

from __future__ import annotations

from bintracer.eval.dataset import (
    EvalSample,
    group_samples_by_binary,
    load_dataset,
    parse_bool_label,
)
from bintracer.eval.metrics import (
    EvaluationReport,
    FailureBucket,
    SampleEvalResult,
    ScorerConfig,
    aggregate_results,
    score_function_traces,
)

__all__ = [
    "EvalSample",
    "EvaluationReport",
    "FailureBucket",
    "SampleEvalResult",
    "ScorerConfig",
    "aggregate_results",
    "group_samples_by_binary",
    "load_dataset",
    "parse_bool_label",
    "score_function_traces",
]
