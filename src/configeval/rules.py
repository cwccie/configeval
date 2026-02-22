"""Rule definitions for custom evaluation rules."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Union

from configeval.result import CheckResult, Severity

logger = logging.getLogger(__name__)


@dataclass
class Rule:
    """A single evaluation rule.

    A rule can match config lines via a regex pattern or a callable.
    If `pattern` is a string, it is compiled as a regex. If it is a callable,
    it receives the full config text and returns True if the issue is found.

    Args:
        name: Human-readable rule name.
        pattern: Regex string or callable(config_text) -> bool.
        severity: One of "error", "warning", "info".
        message: Description of what this rule checks.
        vendor: Optional vendor constraint (e.g., "cisco", "junos"). None = all vendors.
        invert: If True, the rule fails when the pattern is NOT found (missing element check).
    """

    name: str
    pattern: Union[str, Callable[[str], bool]]
    severity: Severity
    message: str
    vendor: Optional[str] = None
    invert: bool = False

    def evaluate(self, config_text: str, current_vendor: str = "cisco") -> CheckResult:
        """Evaluate this rule against config text."""
        if self.vendor and self.vendor.lower() != current_vendor.lower():
            return CheckResult(
                name=self.name,
                passed=True,
                severity=self.severity,
                message=f"Skipped (vendor {self.vendor} != {current_vendor})",
            )

        found = False
        matched_lines: List[str] = []

        if callable(self.pattern) and not isinstance(self.pattern, str):
            found = self.pattern(config_text)
        else:
            regex = re.compile(str(self.pattern), re.MULTILINE | re.IGNORECASE)
            matches = regex.findall(config_text)
            if matches:
                found = True
                matched_lines = matches[:5]  # Limit to 5 examples

        if self.invert:
            passed = found  # Invert: pass if found, fail if missing
        else:
            passed = not found  # Normal: pass if NOT found, fail if found

        details = {}
        if matched_lines and not passed:
            details["matched_lines"] = matched_lines

        return CheckResult(
            name=self.name,
            passed=passed,
            severity=self.severity,
            message=self.message,
            details=details if details else None,
        )


@dataclass
class RuleSet:
    """A collection of evaluation rules."""

    name: str
    rules: List[Rule] = field(default_factory=list)

    def add_rule(self, rule: Rule) -> None:
        """Add a rule to this set."""
        self.rules.append(rule)

    def evaluate(self, config_text: str, vendor: str = "cisco") -> List[CheckResult]:
        """Evaluate all rules in this set against config text."""
        results: List[CheckResult] = []
        for rule in self.rules:
            result = rule.evaluate(config_text, vendor)
            results.append(result)
            logger.debug("Rule %s: %s", rule.name, "PASS" if result.passed else "FAIL")
        return results
