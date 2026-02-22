"""Main evaluator that orchestrates all configuration checks."""

from __future__ import annotations

import logging
from typing import Dict, List, Optional

from configeval.checks.best_practice import BestPracticeChecker
from configeval.checks.completeness import CompletenessChecker
from configeval.checks.consistency import ConsistencyChecker
from configeval.checks.security import SecurityChecker
from configeval.checks.syntax import SyntaxChecker
from configeval.result import CheckResult, EvalResult
from configeval.rules import RuleSet

logger = logging.getLogger(__name__)

DEFAULT_SEVERITY_WEIGHTS: Dict[str, float] = {
    "error": 1.0,
    "warning": 0.5,
    "info": 0.2,
}


class ConfigEvaluator:
    """Evaluates network configurations against multiple check categories.

    Args:
        enabled_checks: List of check category names to enable. If None, all are enabled.
            Valid names: "syntax", "security", "completeness", "best_practice", "consistency"
        severity_weights: Custom severity weights for scoring. Defaults to
            {"error": 1.0, "warning": 0.5, "info": 0.2}.
        custom_rules: Optional RuleSet of additional custom rules to evaluate.
    """

    VALID_CHECKS = {"syntax", "security", "completeness", "best_practice", "consistency"}

    def __init__(
        self,
        enabled_checks: Optional[List[str]] = None,
        severity_weights: Optional[Dict[str, float]] = None,
        custom_rules: Optional[RuleSet] = None,
    ) -> None:
        if enabled_checks is not None:
            invalid = set(enabled_checks) - self.VALID_CHECKS
            if invalid:
                raise ValueError(f"Invalid check categories: {invalid}")
            self._enabled_checks = set(enabled_checks)
        else:
            self._enabled_checks = set(self.VALID_CHECKS)

        self._severity_weights = severity_weights or dict(DEFAULT_SEVERITY_WEIGHTS)
        self._custom_rules = custom_rules

        self._syntax = SyntaxChecker()
        self._security = SecurityChecker()
        self._completeness = CompletenessChecker()
        self._best_practice = BestPracticeChecker()
        self._consistency = ConsistencyChecker()

    def evaluate(self, config_text: str, vendor: str = "cisco") -> EvalResult:
        """Evaluate a network configuration.

        Args:
            config_text: The raw configuration text to evaluate.
            vendor: The vendor/platform. Supported: "cisco", "junos".

        Returns:
            EvalResult with score, pass/fail, and individual check results.
        """
        if not config_text or not config_text.strip():
            return EvalResult(
                score=0.0,
                passed=False,
                checks=[],
                summary="Empty configuration provided",
            )

        all_checks: List[CheckResult] = []

        if "syntax" in self._enabled_checks:
            logger.debug("Running syntax checks")
            all_checks.extend(self._syntax.check(config_text, vendor))

        if "security" in self._enabled_checks:
            logger.debug("Running security checks")
            all_checks.extend(self._security.check(config_text, vendor))

        if "completeness" in self._enabled_checks:
            logger.debug("Running completeness checks")
            all_checks.extend(self._completeness.check(config_text, vendor))

        if "best_practice" in self._enabled_checks:
            logger.debug("Running best practice checks")
            all_checks.extend(self._best_practice.check(config_text, vendor))

        if "consistency" in self._enabled_checks:
            logger.debug("Running consistency checks")
            all_checks.extend(self._consistency.check(config_text, vendor))

        if self._custom_rules:
            logger.debug("Running custom rules")
            all_checks.extend(self._custom_rules.evaluate(config_text, vendor))

        score = self._calculate_score(all_checks)
        passed = score >= 0.7  # 70% threshold for passing

        errors = sum(1 for c in all_checks if not c.passed and c.severity == "error")
        warnings = sum(1 for c in all_checks if not c.passed and c.severity == "warning")
        info_count = sum(1 for c in all_checks if not c.passed and c.severity == "info")

        summary_parts = [f"Score: {score:.1%}"]
        if errors:
            summary_parts.append(f"{errors} error(s)")
        if warnings:
            summary_parts.append(f"{warnings} warning(s)")
        if info_count:
            summary_parts.append(f"{info_count} info")
        summary_parts.append(f"{'PASS' if passed else 'FAIL'}")

        return EvalResult(
            score=score,
            passed=passed,
            checks=all_checks,
            summary=" | ".join(summary_parts),
        )

    def _calculate_score(self, checks: List[CheckResult]) -> float:
        """Calculate a weighted score from check results.

        Each check contributes based on its severity weight. The score is
        the weighted sum of passed checks divided by the total weighted sum.
        """
        if not checks:
            return 1.0

        total_weight = 0.0
        passed_weight = 0.0

        for check in checks:
            weight = self._severity_weights.get(check.severity, 0.5)
            total_weight += weight
            if check.passed:
                passed_weight += weight

        if total_weight == 0:
            return 1.0

        return round(passed_weight / total_weight, 4)
