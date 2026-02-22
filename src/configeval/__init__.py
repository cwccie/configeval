"""configeval — Evaluation framework for LLM-generated network configurations."""

from configeval.evaluator import ConfigEvaluator
from configeval.result import CheckResult, EvalResult
from configeval.rules import Rule, RuleSet

__version__ = "0.1.0"

__all__ = [
    "ConfigEvaluator",
    "EvalResult",
    "CheckResult",
    "Rule",
    "RuleSet",
    "__version__",
]
