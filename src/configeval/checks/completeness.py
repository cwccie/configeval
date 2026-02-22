"""Completeness checks for network configurations."""

from __future__ import annotations

import logging
import re
from typing import List

from configeval.result import CheckResult

logger = logging.getLogger(__name__)


class CompletenessChecker:
    """Checks for commonly missing configuration elements."""

    def check(self, config_text: str, vendor: str = "cisco") -> List[CheckResult]:
        """Run all completeness checks."""
        results: List[CheckResult] = []
        results.append(self._check_hostname(config_text, vendor))
        results.append(self._check_logging(config_text, vendor))
        results.append(self._check_ntp(config_text, vendor))
        results.append(self._check_banner(config_text, vendor))
        results.append(self._check_aaa(config_text, vendor))
        results.append(self._check_line_password(config_text, vendor))
        return results

    def _check_hostname(self, config_text: str, vendor: str) -> CheckResult:
        """Check that a hostname is configured."""
        if vendor.lower() == "junos":
            has_hostname = bool(re.search(r'host-name\s+\S+', config_text, re.IGNORECASE))
        else:
            has_hostname = bool(re.search(r'hostname\s+\S+', config_text, re.IGNORECASE))

        return CheckResult(
            name="completeness.hostname",
            passed=has_hostname,
            severity="warning",
            message="Hostname is configured" if has_hostname else "No hostname configured",
        )

    def _check_logging(self, config_text: str, vendor: str) -> CheckResult:
        """Check that logging is configured."""
        if vendor.lower() == "junos":
            has_logging = bool(re.search(r'syslog\s*\{', config_text, re.IGNORECASE))
        else:
            has_logging = bool(re.search(
                r'(?:logging\s+(?:host|buffered|console|trap))',
                config_text,
                re.IGNORECASE,
            ))

        return CheckResult(
            name="completeness.logging",
            passed=has_logging,
            severity="warning",
            message="Logging is configured" if has_logging else "No logging configured",
        )

    def _check_ntp(self, config_text: str, vendor: str) -> CheckResult:
        """Check that NTP is configured."""
        if vendor.lower() == "junos":
            has_ntp = bool(re.search(r'ntp\s*\{', config_text, re.IGNORECASE))
        else:
            has_ntp = bool(re.search(r'ntp\s+server\s+\S+', config_text, re.IGNORECASE))

        return CheckResult(
            name="completeness.ntp",
            passed=has_ntp,
            severity="warning",
            message="NTP is configured" if has_ntp else "No NTP configured",
        )

    def _check_banner(self, config_text: str, vendor: str) -> CheckResult:
        """Check that a login banner is configured."""
        if vendor.lower() == "junos":
            has_banner = bool(re.search(
                r'(?:login-message|announcement)',
                config_text,
                re.IGNORECASE,
            ))
        else:
            has_banner = bool(re.search(
                r'banner\s+(?:motd|login|exec)',
                config_text,
                re.IGNORECASE,
            ))

        return CheckResult(
            name="completeness.banner",
            passed=has_banner,
            severity="info",
            message="Login banner is configured" if has_banner else "No login banner configured",
        )

    def _check_aaa(self, config_text: str, vendor: str) -> CheckResult:
        """Check that AAA is configured."""
        if vendor.lower() == "junos":
            has_aaa = bool(re.search(
                r'(?:authentication-order|radius-server|tacplus-server)',
                config_text,
                re.IGNORECASE,
            ))
        else:
            has_aaa = bool(re.search(r'aaa\s+new-model', config_text, re.IGNORECASE))

        return CheckResult(
            name="completeness.aaa",
            passed=has_aaa,
            severity="warning",
            message="AAA is configured" if has_aaa else "No AAA configuration found",
        )

    def _check_line_password(self, config_text: str, vendor: str) -> CheckResult:
        """Check that console/VTY lines have authentication."""
        if vendor.lower() == "junos":
            return CheckResult(
                name="completeness.line_password",
                passed=True,
                severity="warning",
                message="JunOS requires authentication by default",
            )

        # Check console line
        console_section = re.search(
            r'line\s+con(?:sole)?\s+0\s*\n((?:\s+.*\n)*)',
            config_text,
            re.IGNORECASE,
        )
        has_console_auth = False
        if console_section:
            section_text = console_section.group(1)
            has_console_auth = bool(re.search(
                r'(?:password|login\s+(?:local|authentication))',
                section_text,
                re.IGNORECASE,
            ))

        # Check VTY lines
        vty_section = re.search(
            r'line\s+vty\s+\d+\s+\d+\s*\n((?:\s+.*\n)*)',
            config_text,
            re.IGNORECASE,
        )
        has_vty_auth = False
        if vty_section:
            section_text = vty_section.group(1)
            has_vty_auth = bool(re.search(
                r'(?:password|login\s+(?:local|authentication))',
                section_text,
                re.IGNORECASE,
            ))

        if has_console_auth and has_vty_auth:
            return CheckResult(
                name="completeness.line_password",
                passed=True,
                severity="warning",
                message="Console and VTY lines have authentication",
            )

        missing: List[str] = []
        if not has_console_auth:
            missing.append("console")
        if not has_vty_auth:
            missing.append("VTY")

        return CheckResult(
            name="completeness.line_password",
            passed=False,
            severity="warning",
            message=f"Missing authentication on: {', '.join(missing)} line(s)",
            details={"missing": missing},
        )
