"""Result data classes for configuration evaluation."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional

logger = logging.getLogger(__name__)

Severity = Literal["error", "warning", "info"]


@dataclass
class CheckResult:
    """Result of a single configuration check."""

    name: str
    passed: bool
    severity: Severity
    message: str
    details: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        if self.severity not in ("error", "warning", "info"):
            raise ValueError(f"Invalid severity: {self.severity!r}")


@dataclass
class EvalResult:
    """Aggregated result of a full configuration evaluation."""

    score: float
    passed: bool
    checks: List[CheckResult] = field(default_factory=list)
    summary: str = ""

    def __post_init__(self) -> None:
        if not 0.0 <= self.score <= 1.0:
            raise ValueError(f"Score must be between 0.0 and 1.0, got {self.score}")

    @property
    def errors(self) -> List[CheckResult]:
        """Return all check results with severity 'error'."""
        return [c for c in self.checks if c.severity == "error" and not c.passed]

    @property
    def warnings(self) -> List[CheckResult]:
        """Return all check results with severity 'warning'."""
        return [c for c in self.checks if c.severity == "warning" and not c.passed]

    @property
    def info_items(self) -> List[CheckResult]:
        """Return all check results with severity 'info'."""
        return [c for c in self.checks if c.severity == "info" and not c.passed]

    @property
    def failed_checks(self) -> List[CheckResult]:
        """Return all failed check results."""
        return [c for c in self.checks if not c.passed]

    @property
    def passed_checks(self) -> List[CheckResult]:
        """Return all passed check results."""
        return [c for c in self.checks if c.passed]
