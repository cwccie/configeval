"""Best practice checks for network configurations."""

from __future__ import annotations

import logging
import re
from typing import List

from configeval.result import CheckResult

logger = logging.getLogger(__name__)


class BestPracticeChecker:
    """Checks configuration against industry best practices."""

    def check(self, config_text: str, vendor: str = "cisco") -> List[CheckResult]:
        """Run all best practice checks."""
        results: List[CheckResult] = []
        results.append(self._check_control_plane_policing(config_text, vendor))
        results.append(self._check_unused_interfaces_shutdown(config_text, vendor))
        results.append(self._check_logging_buffer_size(config_text, vendor))
        results.append(self._check_vty_acl(config_text, vendor))
        return results

    def _check_control_plane_policing(self, config_text: str, vendor: str) -> CheckResult:
        """Check for control plane policing (CoPP)."""
        if vendor.lower() == "junos":
            has_copp = bool(re.search(
                r'(?:policer|firewall\s*\{[^}]*filter)',
                config_text,
                re.IGNORECASE | re.DOTALL,
            ))
        else:
            has_copp = bool(re.search(
                r'(?:control-plane|policy-map\s+.*copp|service-policy\s+input\s+.*copp)',
                config_text,
                re.IGNORECASE,
            ))

        return CheckResult(
            name="best_practice.control_plane_policing",
            passed=has_copp,
            severity="warning",
            message="Control plane policing configured" if has_copp
            else "No control plane policing (CoPP) configured",
        )

    def _check_unused_interfaces_shutdown(self, config_text: str, vendor: str) -> CheckResult:
        """Check that unused interfaces are administratively shut down."""
        if vendor.lower() == "junos":
            # JunOS uses 'disable' under interface
            interfaces = re.findall(
                r'interface\s+(\S+)\s*\{([^}]*)\}',
                config_text,
                re.IGNORECASE | re.DOTALL,
            )
            unconfigured_up: List[str] = []
            for name, body in interfaces:
                has_address = bool(re.search(r'address', body, re.IGNORECASE))
                has_disable = bool(re.search(r'disable', body, re.IGNORECASE))
                if not has_address and not has_disable:
                    unconfigured_up.append(name)
        else:
            # Find interfaces without IP and without shutdown
            interface_blocks = re.findall(
                r'interface\s+(\S+)\s*\n((?:\s+.*\n)*)',
                config_text,
                re.IGNORECASE,
            )
            unconfigured_up = []
            for name, body in interface_blocks:
                # Skip loopback and management
                if re.match(r'(?:Loopback|Mgmt|Management|NVI)', name, re.IGNORECASE):
                    continue
                has_ip = bool(re.search(r'ip\s+address\s+\S+', body, re.IGNORECASE))
                has_shutdown = bool(re.search(r'shutdown', body, re.IGNORECASE))
                has_desc = bool(re.search(r'description', body, re.IGNORECASE))
                # Interface with no IP, no description, and not shut down
                if not has_ip and not has_shutdown and not has_desc:
                    unconfigured_up.append(name)

        if unconfigured_up:
            return CheckResult(
                name="best_practice.unused_interfaces_shutdown",
                passed=False,
                severity="info",
                message=f"{len(unconfigured_up)} potentially unused interface(s) not shut down",
                details={"interfaces": unconfigured_up[:10]},
            )

        return CheckResult(
            name="best_practice.unused_interfaces_shutdown",
            passed=True,
            severity="info",
            message="No unused interfaces found in 'up' state",
        )

    def _check_logging_buffer_size(self, config_text: str, vendor: str) -> CheckResult:
        """Check logging buffer size configuration."""
        if vendor.lower() == "junos":
            return CheckResult(
                name="best_practice.logging_buffer_size",
                passed=True,
                severity="info",
                message="JunOS uses file-based logging (buffer N/A)",
            )

        match = re.search(r'logging\s+buffered\s+(\d+)', config_text, re.IGNORECASE)
        if match:
            size = int(match.group(1))
            if size < 16384:
                return CheckResult(
                    name="best_practice.logging_buffer_size",
                    passed=False,
                    severity="info",
                    message=f"Logging buffer size {size} is below recommended 16384",
                    details={"current_size": size, "recommended": 16384},
                )
            return CheckResult(
                name="best_practice.logging_buffer_size",
                passed=True,
                severity="info",
                message=f"Logging buffer size {size} is adequate",
            )

        return CheckResult(
            name="best_practice.logging_buffer_size",
            passed=False,
            severity="info",
            message="No logging buffer size configured",
        )

    def _check_vty_acl(self, config_text: str, vendor: str) -> CheckResult:
        """Check that VTY lines have an access-class applied."""
        if vendor.lower() == "junos":
            has_filter = bool(re.search(
                r'(?:ssh|telnet).*?(?:firewall|filter)',
                config_text,
                re.IGNORECASE | re.DOTALL,
            ))
            return CheckResult(
                name="best_practice.vty_acl",
                passed=has_filter,
                severity="warning",
                message="Management access filter configured" if has_filter
                else "No firewall filter on management access",
            )

        vty_sections = re.findall(
            r'line\s+vty\s+\d+\s+\d+\s*\n((?:\s+.*\n)*)',
            config_text,
            re.IGNORECASE,
        )

        if not vty_sections:
            return CheckResult(
                name="best_practice.vty_acl",
                passed=False,
                severity="warning",
                message="No VTY lines configured",
            )

        all_have_acl = all(
            re.search(r'access-class\s+\S+', section, re.IGNORECASE)
            for section in vty_sections
        )

        return CheckResult(
            name="best_practice.vty_acl",
            passed=all_have_acl,
            severity="warning",
            message="VTY access-class ACL is configured" if all_have_acl
            else "VTY lines missing access-class ACL",
        )
