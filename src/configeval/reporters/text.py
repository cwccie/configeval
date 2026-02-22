"""Plain text report generator."""

from __future__ import annotations

from configeval.result import EvalResult


class TextReporter:
    """Generates plain text reports from evaluation results."""

    def render(self, result: EvalResult) -> str:
        """Render an EvalResult as plain text."""
        lines: list[str] = []
        lines.append("=" * 60)
        lines.append("Configuration Evaluation Report")
        lines.append("=" * 60)
        lines.append("")
        lines.append(f"Score:   {result.score:.1%}")
        lines.append(f"Result:  {'PASS' if result.passed else 'FAIL'}")
        lines.append(f"Summary: {result.summary}")
        lines.append("")

        if result.errors:
            lines.append("ERRORS:")
            for check in result.errors:
                lines.append(f"  [FAIL] {check.name}: {check.message}")
                if check.details:
                    for key, val in check.details.items():
                        lines.append(f"         {key}: {val}")
            lines.append("")

        if result.warnings:
            lines.append("WARNINGS:")
            for check in result.warnings:
                lines.append(f"  [WARN] {check.name}: {check.message}")
                if check.details:
                    for key, val in check.details.items():
                        lines.append(f"         {key}: {val}")
            lines.append("")

        if result.info_items:
            lines.append("INFO:")
            for check in result.info_items:
                lines.append(f"  [INFO] {check.name}: {check.message}")
            lines.append("")

        passed_count = len(result.passed_checks)
        total_count = len(result.checks)
        lines.append(f"Passed {passed_count}/{total_count} checks")
        lines.append("=" * 60)

        return "\n".join(lines)
