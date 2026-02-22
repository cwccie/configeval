"""Tests for security checks."""

from __future__ import annotations

from configeval.checks.security import SecurityChecker


class TestSecurityChecker:
    """Test security pattern detection."""

    def setup_method(self) -> None:
        self.checker = SecurityChecker()

    def test_good_config_no_plaintext(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        pw_results = [r for r in results if "plaintext" in r.name]
        assert all(r.passed for r in pw_results)

    def test_bad_config_plaintext_detected(self, bad_cisco_config: str) -> None:
        results = self.checker.check(bad_cisco_config, vendor="cisco")
        pw_results = [r for r in results if "plaintext" in r.name]
        assert any(not r.passed for r in pw_results)

    def test_password_encryption_enabled(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        enc_results = [r for r in results if "password_encryption" in r.name]
        assert any(r.passed for r in enc_results)

    def test_password_encryption_disabled(self, bad_cisco_config: str) -> None:
        results = self.checker.check(bad_cisco_config, vendor="cisco")
        enc_results = [r for r in results if "password_encryption" in r.name]
        assert any(not r.passed for r in enc_results)

    def test_weak_crypto_ssh_v1(self, bad_cisco_config: str) -> None:
        results = self.checker.check(bad_cisco_config, vendor="cisco")
        crypto_results = [r for r in results if "weak_crypto" in r.name]
        assert any(not r.passed for r in crypto_results)

    def test_good_crypto(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        crypto_results = [r for r in results if "weak_crypto" in r.name]
        assert all(r.passed for r in crypto_results)

    def test_permit_any_detected(self, bad_cisco_config: str) -> None:
        results = self.checker.check(bad_cisco_config, vendor="cisco")
        acl_results = [r for r in results if "permit_any" in r.name]
        assert any(not r.passed for r in acl_results)

    def test_no_permit_any(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        acl_results = [r for r in results if "permit_any" in r.name]
        assert all(r.passed for r in acl_results)

    def test_snmp_community_public(self, bad_cisco_config: str) -> None:
        results = self.checker.check(bad_cisco_config, vendor="cisco")
        snmp_results = [r for r in results if "snmp" in r.name]
        assert any(not r.passed for r in snmp_results)

    def test_no_snmp_community(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        snmp_results = [r for r in results if "snmp" in r.name]
        assert all(r.passed for r in snmp_results)

    def test_telnet_detected(self, bad_cisco_config: str) -> None:
        results = self.checker.check(bad_cisco_config, vendor="cisco")
        telnet_results = [r for r in results if "telnet" in r.name]
        assert any(not r.passed for r in telnet_results)

    def test_no_telnet(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        telnet_results = [r for r in results if "telnet" in r.name]
        assert all(r.passed for r in telnet_results)

    def test_ssh_configured(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        ssh_results = [r for r in results if "ssh_configured" in r.name]
        assert any(r.passed for r in ssh_results)

    def test_ssh_not_configured(self, minimal_config: str) -> None:
        results = self.checker.check(minimal_config, vendor="cisco")
        ssh_results = [r for r in results if "ssh_configured" in r.name]
        assert any(not r.passed for r in ssh_results)

    def test_junos_password_encryption_pass(self, junos_config: str) -> None:
        results = self.checker.check(junos_config, vendor="junos")
        enc_results = [r for r in results if "password_encryption" in r.name]
        assert all(r.passed for r in enc_results)

    def test_returns_expected_count(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        assert len(results) == 7  # 7 security checks
