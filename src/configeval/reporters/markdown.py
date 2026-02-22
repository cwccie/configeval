"""Markdown report generator."""

from __future__ import annotations

from configeval.result import EvalResult


class MarkdownReporter:
    """Generates Markdown reports from evaluation results."""

    def render(self, result: EvalResult) -> str:
        """Render an EvalResult as Markdown."""
        lines: list[str] = []
        lines.append("# Configuration Evaluation Report")
        lines.append("")
        status_emoji = "PASS" if result.passed else "FAIL"
        lines.append(f"**Score:** {result.score:.1%} | **Result:** {status_emoji}")
        lines.append("")
        lines.append(f"> {result.summary}")
        lines.append("")

        if result.errors:
            lines.append("## Errors")
            lines.append("")
            lines.append("| Check | Message |")
            lines.append("|-------|---------|")
            for check in result.errors:
                lines.append(f"| `{check.name}` | {check.message} |")
            lines.append("")

        if result.warnings:
            lines.append("## Warnings")
            lines.append("")
            lines.append("| Check | Message |")
            lines.append("|-------|---------|")
            for check in result.warnings:
                lines.append(f"| `{check.name}` | {check.message} |")
            lines.append("")

        if result.info_items:
            lines.append("## Info")
            lines.append("")
            lines.append("| Check | Message |")
            lines.append("|-------|---------|")
            for check in result.info_items:
                lines.append(f"| `{check.name}` | {check.message} |")
            lines.append("")

        lines.append("## All Checks")
        lines.append("")
        lines.append("| Status | Check | Severity | Message |")
        lines.append("|--------|-------|----------|---------|")
        for check in result.checks:
            status = "PASS" if check.passed else "FAIL"
            lines.append(f"| {status} | `{check.name}` | {check.severity} | {check.message} |")
        lines.append("")

        passed_count = len(result.passed_checks)
        total_count = len(result.checks)
        lines.append("---")
        lines.append(f"*Passed {passed_count}/{total_count} checks*")

        return "\n".join(lines)
