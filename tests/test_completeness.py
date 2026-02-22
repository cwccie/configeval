"""Tests for completeness checks."""

from __future__ import annotations

from configeval.checks.completeness import CompletenessChecker


class TestCompletenessChecker:
    """Test missing element detection."""

    def setup_method(self) -> None:
        self.checker = CompletenessChecker()

    def test_good_config_has_hostname(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        hostname_results = [r for r in results if "hostname" in r.name]
        assert any(r.passed for r in hostname_results)

    def test_minimal_config_no_hostname(self, minimal_config: str) -> None:
        results = self.checker.check(minimal_config, vendor="cisco")
        hostname_results = [r for r in results if "hostname" in r.name]
        assert any(not r.passed for r in hostname_results)

    def test_good_config_has_logging(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        logging_results = [r for r in results if "logging" in r.name]
        assert any(r.passed for r in logging_results)

    def test_minimal_config_no_logging(self, minimal_config: str) -> None:
        results = self.checker.check(minimal_config, vendor="cisco")
        logging_results = [r for r in results if "logging" in r.name]
        assert any(not r.passed for r in logging_results)

    def test_good_config_has_ntp(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        ntp_results = [r for r in results if "ntp" in r.name]
        assert any(r.passed for r in ntp_results)

    def test_minimal_config_no_ntp(self, minimal_config: str) -> None:
        results = self.checker.check(minimal_config, vendor="cisco")
        ntp_results = [r for r in results if "ntp" in r.name]
        assert any(not r.passed for r in ntp_results)

    def test_good_config_has_banner(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        banner_results = [r for r in results if "banner" in r.name]
        assert any(r.passed for r in banner_results)

    def test_minimal_config_no_banner(self, minimal_config: str) -> None:
        results = self.checker.check(minimal_config, vendor="cisco")
        banner_results = [r for r in results if "banner" in r.name]
        assert any(not r.passed for r in banner_results)

    def test_good_config_has_aaa(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        aaa_results = [r for r in results if "aaa" in r.name]
        assert any(r.passed for r in aaa_results)

    def test_minimal_config_no_aaa(self, minimal_config: str) -> None:
        results = self.checker.check(minimal_config, vendor="cisco")
        aaa_results = [r for r in results if "aaa" in r.name]
        assert any(not r.passed for r in aaa_results)

    def test_good_config_has_line_password(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        line_results = [r for r in results if "line_password" in r.name]
        assert any(r.passed for r in line_results)

    def test_minimal_config_no_line_password(self, minimal_config: str) -> None:
        results = self.checker.check(minimal_config, vendor="cisco")
        line_results = [r for r in results if "line_password" in r.name]
        assert any(not r.passed for r in line_results)

    def test_junos_hostname(self, junos_config: str) -> None:
        results = self.checker.check(junos_config, vendor="junos")
        hostname_results = [r for r in results if "hostname" in r.name]
        assert any(r.passed for r in hostname_results)

    def test_junos_logging(self, junos_config: str) -> None:
        results = self.checker.check(junos_config, vendor="junos")
        logging_results = [r for r in results if "logging" in r.name]
        assert any(r.passed for r in logging_results)

    def test_junos_ntp(self, junos_config: str) -> None:
        results = self.checker.check(junos_config, vendor="junos")
        ntp_results = [r for r in results if "ntp" in r.name]
        assert any(r.passed for r in ntp_results)

    def test_junos_banner(self, junos_config: str) -> None:
        results = self.checker.check(junos_config, vendor="junos")
        banner_results = [r for r in results if "banner" in r.name]
        assert any(r.passed for r in banner_results)

    def test_returns_six_checks(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        assert len(results) == 6
