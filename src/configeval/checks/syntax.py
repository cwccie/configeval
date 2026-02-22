"""Syntax validation checks for network configurations."""

from __future__ import annotations

import logging
import re
from typing import List

from configeval.result import CheckResult

logger = logging.getLogger(__name__)


class SyntaxChecker:
    """Validates configuration syntax structure."""

    def check(self, config_text: str, vendor: str = "cisco") -> List[CheckResult]:
        """Run all syntax checks for the given vendor."""
        results: List[CheckResult] = []

        if vendor.lower() == "junos":
            results.extend(self._check_junos_braces(config_text))
        else:
            results.extend(self._check_ios_indentation(config_text))

        results.extend(self._check_orphaned_lines(config_text, vendor))
        results.extend(self._check_section_closure(config_text, vendor))

        return results

    def _check_junos_braces(self, config_text: str) -> List[CheckResult]:
        """Check matching braces in JunOS-style config."""
        open_count = config_text.count("{")
        close_count = config_text.count("}")

        if open_count != close_count:
            return [
                CheckResult(
                    name="syntax.junos_braces",
                    passed=False,
                    severity="error",
                    message=f"Mismatched braces: {open_count} opening vs {close_count} closing",
                    details={"open": open_count, "close": close_count},
                )
            ]

        # Check nesting validity
        depth = 0
        for i, char in enumerate(config_text):
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth < 0:
                    return [
                        CheckResult(
                            name="syntax.junos_braces",
                            passed=False,
                            severity="error",
                            message=f"Closing brace before opening at position {i}",
                            details={"position": i},
                        )
                    ]

        return [
            CheckResult(
                name="syntax.junos_braces",
                passed=True,
                severity="error",
                message="JunOS braces are properly matched",
            )
        ]

    def _check_ios_indentation(self, config_text: str) -> List[CheckResult]:
        """Check IOS-style config indentation consistency."""
        lines = config_text.splitlines()
        bad_lines: List[str] = []

        in_section = False
        for i, line in enumerate(lines, 1):
            stripped = line.rstrip()
            if not stripped or stripped.startswith("!"):
                continue

            # Lines starting with a letter at column 0 are section headers or global commands
            if stripped and not stripped[0].isspace():
                in_section = stripped.startswith("interface ") or \
                    stripped.startswith("router ") or \
                    stripped.startswith("ip access-list ") or \
                    stripped.startswith("route-map ") or \
                    stripped.startswith("class-map ") or \
                    stripped.startswith("policy-map ") or \
                    stripped.startswith("line ") or \
                    stripped.startswith("crypto ") or \
                    stripped.startswith("vlan ")
                continue

            # Indented line outside a section
            if stripped[0].isspace() and not in_section:
                # Check if indentation uses tabs mixed with spaces inconsistently
                leading = line[:len(line) - len(line.lstrip())]
                if "\t" in leading and " " in leading:
                    bad_lines.append(f"Line {i}: mixed tabs/spaces")

        if bad_lines:
            return [
                CheckResult(
                    name="syntax.ios_indentation",
                    passed=False,
                    severity="warning",
                    message=f"Indentation issues found on {len(bad_lines)} line(s)",
                    details={"lines": bad_lines[:10]},
                )
            ]

        return [
            CheckResult(
                name="syntax.ios_indentation",
                passed=True,
                severity="warning",
                message="IOS indentation is consistent",
            )
        ]

    def _check_orphaned_lines(self, config_text: str, vendor: str) -> List[CheckResult]:
        """Check for orphaned configuration lines."""
        lines = config_text.splitlines()
        orphaned: List[str] = []

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped:
                continue

            # Detect lines that look like incomplete commands
            if stripped.endswith("\\") and not stripped.endswith("\\\\"):
                orphaned.append(f"Line {i}: trailing backslash (incomplete line)")

            # Detect bare exclamation marks that aren't IOS separators
            if vendor.lower() == "junos" and stripped == "!":
                orphaned.append(f"Line {i}: IOS-style separator in JunOS config")

        if orphaned:
            return [
                CheckResult(
                    name="syntax.orphaned_lines",
                    passed=False,
                    severity="warning",
                    message=f"Found {len(orphaned)} potentially orphaned line(s)",
                    details={"lines": orphaned[:10]},
                )
            ]

        return [
            CheckResult(
                name="syntax.orphaned_lines",
                passed=True,
                severity="warning",
                message="No orphaned lines detected",
            )
        ]

    def _check_section_closure(self, config_text: str, vendor: str) -> List[CheckResult]:
        """Check that configuration sections are properly closed."""
        if vendor.lower() == "junos":
            # Already covered by brace matching
            return []

        # For IOS, check that indented blocks follow section headers
        lines = config_text.splitlines()
        section_headers = []
        empty_sections: List[str] = []

        for i, line in enumerate(lines):
            stripped = line.rstrip()
            if not stripped or stripped.startswith("!"):
                continue

            # Section header patterns
            is_header = bool(re.match(
                r'^(interface|router|ip access-list|route-map|class-map|'
                r'policy-map|line|crypto|vlan)\s',
                stripped,
            ))

            if is_header:
                section_headers.append((i, stripped))

        # Check if section headers are followed by indented content
        for idx, (line_num, header) in enumerate(section_headers):
            # Look at the next non-empty line
            found_content = False
            for j in range(line_num + 1, min(line_num + 10, len(lines))):
                next_line = lines[j].rstrip()
                if not next_line or next_line == "!":
                    if not next_line:
                        continue
                    break
                if next_line[0].isspace():
                    found_content = True
                    break
                else:
                    break

            if not found_content:
                empty_sections.append(f"Line {line_num + 1}: {header}")

        if empty_sections:
            return [
                CheckResult(
                    name="syntax.section_closure",
                    passed=False,
                    severity="warning",
                    message=f"Found {len(empty_sections)} empty section(s)",
                    details={"sections": empty_sections[:10]},
                )
            ]

        return [
            CheckResult(
                name="syntax.section_closure",
                passed=True,
                severity="warning",
                message="All configuration sections have content",
            )
        ]
