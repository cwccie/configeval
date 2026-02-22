"""Security checks for network configurations."""

from __future__ import annotations

import logging
import re
from typing import List

from configeval.result import CheckResult

logger = logging.getLogger(__name__)


class SecurityChecker:
    """Flags insecure configuration patterns."""

    def check(self, config_text: str, vendor: str = "cisco") -> List[CheckResult]:
        """Run all security checks."""
        results: List[CheckResult] = []
        results.append(self._check_plaintext_passwords(config_text))
        results.append(self._check_password_encryption(config_text, vendor))
        results.append(self._check_weak_crypto(config_text))
        results.append(self._check_permit_any_acl(config_text))
        results.append(self._check_snmp_community(config_text))
        results.append(self._check_telnet_enabled(config_text, vendor))
        results.append(self._check_ssh_configured(config_text, vendor))
        return results

    def _check_plaintext_passwords(self, config_text: str) -> CheckResult:
        """Check for plaintext passwords (type 0)."""
        # Work line-by-line to avoid cross-line false positives
        matches: List[str] = []
        for line in config_text.splitlines():
            stripped = line.strip()
            # Explicit type 0 passwords
            if re.match(r'.*\bpassword\s+0\s+\S+', stripped, re.IGNORECASE):
                matches.append(stripped)
            # "enable password <cleartext>" (not type 5/7/8/9)
            elif re.match(
                r'^enable\s+password\s+(?!7\s|5\s|8\s|9\s)\S+',
                stripped,
                re.IGNORECASE,
            ):
                matches.append(stripped)
            # "username ... password 0 ..."
            elif re.match(
                r'^username\s+\S+\s+password\s+0\s+\S+',
                stripped,
                re.IGNORECASE,
            ):
                matches.append(stripped)
            # Line-level password that's clearly a command setting a password
            # (e.g., " password cisco" under line con/vty)
            # but NOT "service password-encryption"
            elif re.match(
                r'^\s*password\s+(?!7\s|5\s|8\s|9\s)\S+',
                stripped,
                re.IGNORECASE,
            ) and "password-encryption" not in stripped.lower():
                matches.append(stripped)

        if matches:
            return CheckResult(
                name="security.plaintext_passwords",
                passed=False,
                severity="error",
                message=f"Found {len(matches)} potential plaintext password(s)",
                details={"count": len(matches), "lines": matches[:5]},
            )

        return CheckResult(
            name="security.plaintext_passwords",
            passed=True,
            severity="error",
            message="No plaintext passwords detected",
        )

    def _check_password_encryption(self, config_text: str, vendor: str) -> CheckResult:
        """Check that password encryption service is enabled."""
        if vendor.lower() == "junos":
            return CheckResult(
                name="security.password_encryption",
                passed=True,
                severity="warning",
                message="JunOS encrypts passwords by default",
            )

        if re.search(r'no\s+service\s+password-encryption', config_text, re.IGNORECASE):
            return CheckResult(
                name="security.password_encryption",
                passed=False,
                severity="error",
                message="Password encryption explicitly disabled",
            )

        if re.search(r'service\s+password-encryption', config_text, re.IGNORECASE):
            return CheckResult(
                name="security.password_encryption",
                passed=True,
                severity="error",
                message="Password encryption is enabled",
            )

        return CheckResult(
            name="security.password_encryption",
            passed=False,
            severity="warning",
            message="service password-encryption not configured",
        )

    def _check_weak_crypto(self, config_text: str) -> CheckResult:
        """Check for weak cryptographic algorithms."""
        weak_patterns = [
            (r'crypto\s+(?:isakmp|ikev1)\s+.*?(?:des|3des)\b', "DES/3DES in crypto"),
            (r'encryption\s+(?:des|3des)\b', "DES/3DES encryption"),
            (r'\bhash\s+md5\b', "MD5 hash algorithm"),
            (r'ip\s+ssh\s+version\s+1\b', "SSH version 1"),
            (r'ssl\s+version\s+(?:ssl|tls1\.0)', "SSLv3/TLS 1.0"),
        ]

        findings: List[str] = []
        for pattern, description in weak_patterns:
            if re.search(pattern, config_text, re.IGNORECASE):
                findings.append(description)

        if findings:
            return CheckResult(
                name="security.weak_crypto",
                passed=False,
                severity="error",
                message=f"Found {len(findings)} weak cryptographic configuration(s)",
                details={"findings": findings},
            )

        return CheckResult(
            name="security.weak_crypto",
            passed=True,
            severity="error",
            message="No weak cryptographic configurations detected",
        )

    def _check_permit_any_acl(self, config_text: str) -> CheckResult:
        """Check for overly permissive ACLs."""
        matches = re.findall(
            r'permit\s+(?:ip\s+)?any\s+any',
            config_text,
            re.IGNORECASE | re.MULTILINE,
        )

        if matches:
            return CheckResult(
                name="security.permit_any_acl",
                passed=False,
                severity="error",
                message=f"Found {len(matches)} 'permit any any' ACL rule(s)",
                details={"count": len(matches)},
            )

        return CheckResult(
            name="security.permit_any_acl",
            passed=True,
            severity="error",
            message="No overly permissive ACL rules found",
        )

    def _check_snmp_community(self, config_text: str) -> CheckResult:
        """Check for SNMP v1/v2c community strings."""
        patterns = [
            r'snmp-server\s+community\s+\S+',
            r'snmp\s+community\s+\S+',
        ]

        matches: List[str] = []
        for pattern in patterns:
            found = re.findall(pattern, config_text, re.IGNORECASE | re.MULTILINE)
            matches.extend(found)

        # Check for well-known weak community strings
        weak_communities = re.findall(
            r'snmp-server\s+community\s+(public|private|community)\b',
            config_text,
            re.IGNORECASE,
        )

        if weak_communities:
            return CheckResult(
                name="security.snmp_community",
                passed=False,
                severity="error",
                message=(
                    "Found well-known SNMP community string(s): "
                    f"{', '.join(weak_communities)}"
                ),
                details={"communities": weak_communities},
            )

        if matches:
            return CheckResult(
                name="security.snmp_community",
                passed=False,
                severity="warning",
                message=(
                    f"Found {len(matches)} SNMP v1/v2c community "
                    "string(s) -- consider SNMPv3"
                ),
                details={"count": len(matches)},
            )

        return CheckResult(
            name="security.snmp_community",
            passed=True,
            severity="warning",
            message="No SNMP v1/v2c community strings found",
        )

    def _check_telnet_enabled(self, config_text: str, vendor: str) -> CheckResult:
        """Check if telnet access is enabled."""
        if vendor.lower() == "junos":
            if re.search(
                r'system\s*\{[^}]*services\s*\{[^}]*telnet',
                config_text,
                re.DOTALL,
            ):
                return CheckResult(
                    name="security.telnet_enabled",
                    passed=False,
                    severity="error",
                    message="Telnet service is enabled",
                )
        else:
            # Check VTY lines for telnet
            vty_section = re.search(
                r'line\s+vty\s+.*?\n((?:\s+.*\n)*)',
                config_text,
                re.IGNORECASE,
            )
            if vty_section:
                vty_config = vty_section.group(1)
                if re.search(
                    r'transport\s+input\s+.*telnet',
                    vty_config,
                    re.IGNORECASE,
                ):
                    return CheckResult(
                        name="security.telnet_enabled",
                        passed=False,
                        severity="error",
                        message="Telnet enabled on VTY lines",
                    )
                if re.search(
                    r'transport\s+input\s+all\b',
                    vty_config,
                    re.IGNORECASE,
                ):
                    return CheckResult(
                        name="security.telnet_enabled",
                        passed=False,
                        severity="error",
                        message="All protocols (including telnet) enabled on VTY",
                    )

        return CheckResult(
            name="security.telnet_enabled",
            passed=True,
            severity="error",
            message="Telnet is not enabled",
        )

    def _check_ssh_configured(self, config_text: str, vendor: str) -> CheckResult:
        """Check if SSH is configured."""
        if vendor.lower() == "junos":
            has_ssh = bool(re.search(r'\bssh\b', config_text, re.IGNORECASE))
        else:
            has_ssh = bool(re.search(
                r'(?:ip\s+ssh|transport\s+input\s+ssh|crypto\s+key\s+generate\s+rsa)',
                config_text,
                re.IGNORECASE,
            ))

        if has_ssh:
            return CheckResult(
                name="security.ssh_configured",
                passed=True,
                severity="warning",
                message="SSH is configured",
            )

        return CheckResult(
            name="security.ssh_configured",
            passed=False,
            severity="warning",
            message="SSH does not appear to be configured",
        )
