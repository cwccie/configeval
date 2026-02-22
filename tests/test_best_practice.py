"""Tests for best practice checks."""

from __future__ import annotations

from configeval.checks.best_practice import BestPracticeChecker


class TestBestPracticeChecker:
    """Test best practice validation."""

    def setup_method(self) -> None:
        self.checker = BestPracticeChecker()

    def test_good_config_has_copp(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        copp_results = [r for r in results if "control_plane" in r.name]
        assert any(r.passed for r in copp_results)

    def test_minimal_config_no_copp(self, minimal_config: str) -> None:
        results = self.checker.check(minimal_config, vendor="cisco")
        copp_results = [r for r in results if "control_plane" in r.name]
        assert any(not r.passed for r in copp_results)

    def test_unused_interfaces_shutdown(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        intf_results = [r for r in results if "unused_interfaces" in r.name]
        assert any(r.passed for r in intf_results)

    def test_bad_config_unused_interfaces(self, bad_cisco_config: str) -> None:
        results = self.checker.check(bad_cisco_config, vendor="cisco")
        intf_results = [r for r in results if "unused_interfaces" in r.name]
        assert any(not r.passed for r in intf_results)

    def test_good_config_logging_buffer(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        log_results = [r for r in results if "logging_buffer" in r.name]
        assert any(r.passed for r in log_results)

    def test_small_logging_buffer(self) -> None:
        config = "hostname test\nlogging buffered 4096\n"
        results = self.checker.check(config, vendor="cisco")
        log_results = [r for r in results if "logging_buffer" in r.name]
        assert any(not r.passed for r in log_results)

    def test_no_logging_buffer(self, minimal_config: str) -> None:
        results = self.checker.check(minimal_config, vendor="cisco")
        log_results = [r for r in results if "logging_buffer" in r.name]
        assert any(not r.passed for r in log_results)

    def test_good_config_vty_acl(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        vty_results = [r for r in results if "vty_acl" in r.name]
        assert any(r.passed for r in vty_results)

    def test_bad_config_no_vty_acl(self, bad_cisco_config: str) -> None:
        results = self.checker.check(bad_cisco_config, vendor="cisco")
        vty_results = [r for r in results if "vty_acl" in r.name]
        assert any(not r.passed for r in vty_results)

    def test_returns_four_checks(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        assert len(results) == 4

    def test_junos_copp(self, junos_config: str) -> None:
        results = self.checker.check(junos_config, vendor="junos")
        copp_results = [r for r in results if "control_plane" in r.name]
        assert len(copp_results) > 0

    def test_junos_logging_buffer_na(self, junos_config: str) -> None:
        results = self.checker.check(junos_config, vendor="junos")
        log_results = [r for r in results if "logging_buffer" in r.name]
        assert all(r.passed for r in log_results)
