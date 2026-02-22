"""JSON report generator."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any, Dict

from configeval.result import EvalResult


class JSONReporter:
    """Generates JSON reports from evaluation results."""

    def render(self, result: EvalResult, indent: int = 2) -> str:
        """Render an EvalResult as JSON."""
        data: Dict[str, Any] = {
            "score": result.score,
            "passed": result.passed,
            "summary": result.summary,
            "total_checks": len(result.checks),
            "errors": len(result.errors),
            "warnings": len(result.warnings),
            "checks": [asdict(c) for c in result.checks],
        }
        return json.dumps(data, indent=indent)

    def render_dict(self, result: EvalResult) -> Dict[str, Any]:
        """Render an EvalResult as a Python dictionary."""
        return {
            "score": result.score,
            "passed": result.passed,
            "summary": result.summary,
            "total_checks": len(result.checks),
            "errors": len(result.errors),
            "warnings": len(result.warnings),
            "checks": [asdict(c) for c in result.checks],
        }
